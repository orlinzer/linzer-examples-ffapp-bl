import {
  BadRequestException,
  ForbiddenException,
  HttpException,
  HttpStatus,
  Inject,
  Injectable,
  NotFoundException,
  Optional,
} from '@nestjs/common';
import type {
  AcceptInviteResponse,
  AdminAuditLogDto,
  AdminAuditVerifyResponse,
  ChangelogEntry,
  CreateCommentRequest,
  CreateImportRequest,
  CreateItemRequest,
  CreateSavedSearchRequest,
  CreateWorkspaceRequest,
  FollowStatusResponse,
  ImportJobDto,
  ItemActivityDto,
  ItemCommentDto,
  ItemDto,
  ItemKind,
  ItemListResponse,
  ItemReactionSummary,
  ItemStatus,
  MediaAssetDto,
  MediaPresignRequest,
  MediaPresignResponse,
  MediaScanStatus,
  PublicWorkspaceHub,
  RbacAction,
  SavedSearchDto,
  SearchItemsQuery,
  ToggleReactionRequest,
  TrashEmptyResponse,
  UpdateItemRequest,
  UpdateWorkspaceRequest,
  Visibility,
  WorkspaceDto,
  WorkspaceInviteRequest,
  WorkspaceInviteResponse,
  WorkspaceRole,
} from '@ffapp/contracts';
import { and, desc, eq, inArray, isNotNull, isNull, or, sql } from 'drizzle-orm';
import crypto from 'node:crypto';
import type { NodePgDatabase } from 'drizzle-orm/node-postgres';
import { evaluateRbacPermission } from '../../domain/auth/rbac.policy';
import { decodeCursor, encodeCursor } from '../../domain/items/cursor.policy';
import { extractMentions, renderSafeMarkdown } from '../../domain/items/markdown.policy';
import { generateItemPdfBuffer } from '../../domain/items/pdf.policy';
import {
  CACHE_PUBSUB,
  OBJECT_STORE,
  SYSTEM_REPOSITORY,
  type CachePubSubPort,
  type ObjectStore,
  type SystemRepository,
} from '../../ports';
import { AuditLogService } from '../audit/audit-log.service';
import { AiRagService } from '../ai/ai-rag.service';
import { BillingService } from '../billing/billing.service';
import type { PostgresSystemRepository } from '../db/client';
import * as schema from '../db/schema';
import { Stage3WorkersAdapter } from '../queue/stage3-workers.adapter';
import type { MinioObjectStoreAdapter } from '../storage/minio.adapter';

function hashToken(raw: string): Buffer {
  return crypto.createHash('sha256').update(raw, 'utf8').digest();
}

function slugify(input: string): string {
  return input
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 40);
}

const CHANGELOG_DATA: ChangelogEntry[] = [
  {
    version: 'v0.3.0',
    date: '2026-12-06',
    title: 'Stage 3 — Core Workspace UX, Multi-Tenancy, Media & Real-Time',
    highlights: [
      'Multi-tenant workspaces, expiring invites & PostgreSQL RLS tenant isolation',
      'Rich Markdown items with @mentions, XSS sanitization, ETag 412 optimistic locking & Recycle Bin undo',
      'Postgres tsvector full-text search, saved search presets, cursor pagination & CSV/JSON bulk imports',
      'Quarantined MinIO media pipeline with magic-byte validation, EXIF stripping, BlurHash & EICAR AV scanning',
      'Live WebSocket (/ws) events & presence + monthly partitioned SHA-256 hash-chained audit logs',
    ],
  },
  {
    version: 'v0.2.0',
    date: '2026-12-05',
    title: 'Stage 2 — Identity, Sessions, RBAC & Account Lifecycle',
    highlights: [
      'Argon2id passwords, lockout, Ed25519 JWKS rotation, rotating refresh token families & CSRF',
      'TOTP MFA + recovery codes, Mock OIDC PKCE, Guest migration & BullMQ GDPR export',
    ],
  },
  {
    version: 'v0.1.0',
    date: '2026-12-04',
    title: 'Stage 1 — Walking Skeleton & Core DevEx',
    highlights: ['Split Gateway (-gw) & Hexagonal Business Logic (-bl) with shared @ffapp/* packages'],
  },
];

@Injectable()
export class WorkspaceService {
  constructor(
    @Inject(SYSTEM_REPOSITORY) private readonly repo: SystemRepository,
    @Inject(CACHE_PUBSUB) private readonly pubsub: CachePubSubPort,
    @Inject(OBJECT_STORE) private readonly objectStore: ObjectStore,
    @Inject(AuditLogService) private readonly audit: AuditLogService,
    @Inject(Stage3WorkersAdapter) private readonly workers: Stage3WorkersAdapter,
    @Optional() @Inject(BillingService) private readonly billing?: BillingService,
    @Optional() @Inject(AiRagService) private readonly aiRag?: AiRagService,
  ) {}

  private get db(): NodePgDatabase<typeof schema> {
    return (this.repo as PostgresSystemRepository).getDatabase();
  }

  private get minio(): MinioObjectStoreAdapter {
    return this.objectStore as MinioObjectStoreAdapter;
  }

  private async withTenantTx<T>(
    wid: string,
    fn: (tx: NodePgDatabase<typeof schema>) => Promise<T>,
  ): Promise<T> {
    return this.db.transaction(async (tx) => {
      await tx.execute(sql`SELECT set_config('app.current_tenant_id', ${wid}, true)`);
      return fn(tx as unknown as NodePgDatabase<typeof schema>);
    });
  }

  private async assertPermission(
    userId: string,
    isSystemAdmin: boolean,
    wid: string,
    action: RbacAction,
    isResourceOwner = false,
  ): Promise<WorkspaceRole | 'system_admin'> {
    const [ws] = await this.db
      .select()
      .from(schema.workspaces)
      .where(and(eq(schema.workspaces.id, wid), isNull(schema.workspaces.deletedAt)))
      .limit(1);
    if (!ws) {
      throw new NotFoundException('Workspace not found.');
    }
    const [mem] = await this.db
      .select()
      .from(schema.workspaceMembers)
      .where(and(eq(schema.workspaceMembers.workspaceId, wid), eq(schema.workspaceMembers.userId, userId)))
      .limit(1);

    const role = (mem?.role as WorkspaceRole | undefined) ?? null;
    const verdict = evaluateRbacPermission({
      isSystemAdmin,
      workspaceRole: role,
      action,
      isResourceOwner,
    });
    if (!verdict.allowed) {
      throw new ForbiddenException(verdict.reason ?? 'Insufficient workspace permissions.');
    }
    return isSystemAdmin ? 'system_admin' : (role ?? 'viewer');
  }

  private mapItemDto(row: typeof schema.items.$inferSelect, authorName?: string): ItemDto {
    return {
      id: row.id,
      tenant_id: row.tenantId,
      author_id: row.authorId,
      author_name: authorName,
      kind: row.kind as ItemKind,
      title: row.title,
      body_markdown: row.bodyMarkdown,
      body_html_sanitized: row.bodyHtmlSanitized,
      visibility: row.visibility as Visibility,
      status: row.status as ItemStatus,
      tags: row.tags ?? [],
      version: row.version,
      etag: `"v${row.version}"`,
      deleted_at: row.deletedAt ? row.deletedAt.toISOString() : null,
      created_at: row.createdAt.toISOString(),
      updated_at: row.updatedAt.toISOString(),
    };
  }

  private mapAssetDto(row: typeof schema.mediaAssets.$inferSelect): MediaAssetDto {
    return {
      id: row.id,
      tenant_id: row.tenantId,
      uploader_id: row.uploaderId,
      item_id: row.itemId,
      object_key: row.objectKey,
      filename: row.filename,
      mime_type: row.mimeType,
      size_bytes: Number(row.sizeBytes),
      blurhash: row.blurhash,
      scan_status: row.scanStatus as MediaScanStatus,
      exif_stripped: row.exifStripped,
      created_at: row.createdAt.toISOString(),
    };
  }

  async listWorkspaces(userId: string, isSystemAdmin: boolean): Promise<WorkspaceDto[]> {
    const memberships = await this.db
      .select({
        workspaceId: schema.workspaceMembers.workspaceId,
        role: schema.workspaceMembers.role,
      })
      .from(schema.workspaceMembers)
      .where(eq(schema.workspaceMembers.userId, userId));

    const roleMap = new Map(memberships.map((m) => [m.workspaceId, m.role as WorkspaceRole]));
    const rows = isSystemAdmin
      ? await this.db.select().from(schema.workspaces).where(isNull(schema.workspaces.deletedAt))
      : memberships.length === 0
        ? []
        : await this.db
            .select()
            .from(schema.workspaces)
            .where(
              and(
                isNull(schema.workspaces.deletedAt),
                inArray(
                  schema.workspaces.id,
                  memberships.map((m) => m.workspaceId),
                ),
              ),
            );

    return rows.map((w) => ({
      id: w.id,
      slug: w.slug,
      name: w.name,
      description: w.description,
      is_public_hub: w.isPublicHub,
      owner_user_id: w.ownerUserId,
      role: roleMap.get(w.id) ?? (isSystemAdmin ? 'admin' : 'viewer'),
      created_at: w.createdAt.toISOString(),
    }));
  }

  async createWorkspace(userId: string, body: CreateWorkspaceRequest, traceId?: string): Promise<WorkspaceDto> {
    const baseSlug = body.slug ?? `${slugify(body.name)}-${crypto.randomBytes(2).toString('hex')}`;
    const wid = crypto.randomUUID();
    const [existing] = await this.db
      .select({ id: schema.workspaces.id })
      .from(schema.workspaces)
      .where(eq(schema.workspaces.slug, baseSlug))
      .limit(1);
    if (existing) {
      throw new HttpException('Workspace slug already exists.', HttpStatus.CONFLICT);
    }

    const [created] = await this.db
      .insert(schema.workspaces)
      .values({
        id: wid,
        slug: baseSlug,
        name: body.name,
        description: body.description ?? '',
        isPublicHub: body.is_public_hub ?? false,
        ownerUserId: userId,
      })
      .returning();

    await this.db.insert(schema.workspaceMembers).values({
      workspaceId: wid,
      userId,
      role: 'owner',
    });

    const [freePlan] = await this.db
      .select()
      .from(schema.billingPlans)
      .where(eq(schema.billingPlans.code, 'free'))
      .limit(1);
    if (freePlan) {
      await this.db.insert(schema.workspaceSubscriptions).values({
        id: crypto.randomUUID(),
        tenantId: wid,
        planId: freePlan.id,
        provider: 'local_sim',
        status: 'free',
        adFree: false,
      });
    }

    await this.audit.append({
      tenantId: wid,
      userId,
      action: 'workspace.created',
      targetType: 'workspace',
      targetId: wid,
      metadata: { slug: created!.slug },
      traceId,
    });

    return {
      id: created!.id,
      slug: created!.slug,
      name: created!.name,
      description: created!.description,
      is_public_hub: created!.isPublicHub,
      owner_user_id: created!.ownerUserId,
      role: 'owner',
      created_at: created!.createdAt.toISOString(),
    };
  }

  async updateWorkspace(
    userId: string,
    isSystemAdmin: boolean,
    wid: string,
    body: UpdateWorkspaceRequest,
  ): Promise<WorkspaceDto> {
    const role = await this.assertPermission(userId, isSystemAdmin, wid, 'workspace:manage');
    const [updated] = await this.db
      .update(schema.workspaces)
      .set({
        ...(body.name !== undefined ? { name: body.name } : {}),
        ...(body.description !== undefined ? { description: body.description } : {}),
        ...(body.is_public_hub !== undefined ? { isPublicHub: body.is_public_hub } : {}),
      })
      .where(eq(schema.workspaces.id, wid))
      .returning();
    if (!updated) {
      throw new NotFoundException('Workspace not found.');
    }
    return {
      id: updated.id,
      slug: updated.slug,
      name: updated.name,
      description: updated.description,
      is_public_hub: updated.isPublicHub,
      owner_user_id: updated.ownerUserId,
      role: role === 'system_admin' ? 'admin' : role,
      created_at: updated.createdAt.toISOString(),
    };
  }

  async deleteWorkspace(userId: string, isSystemAdmin: boolean, wid: string, traceId?: string): Promise<{ deleted: true }> {
    await this.assertPermission(userId, isSystemAdmin, wid, 'workspace:manage');
    await this.db.update(schema.workspaces).set({ deletedAt: new Date() }).where(eq(schema.workspaces.id, wid));
    await this.audit.append({
      tenantId: wid,
      userId,
      action: 'workspace.deleted',
      targetType: 'workspace',
      targetId: wid,
      traceId,
    });
    return { deleted: true };
  }

  async inviteMember(
    userId: string,
    isSystemAdmin: boolean,
    wid: string,
    body: WorkspaceInviteRequest,
    traceId?: string,
  ): Promise<WorkspaceInviteResponse> {
    await this.assertPermission(userId, isSystemAdmin, wid, 'member:invite');
    const rawToken = crypto.randomBytes(24).toString('base64url');
    const inviteId = crypto.randomUUID();
    const expiresAt = new Date(Date.now() + 72 * 3600 * 1000);

    const [created] = await this.db
      .insert(schema.workspaceInvites)
      .values({
        id: inviteId,
        workspaceId: wid,
        email: body.email.trim().toLowerCase(),
        role: body.role ?? 'member',
        tokenHash: hashToken(rawToken),
        invitedBy: userId,
        expiresAt,
      })
      .returning();

    await this.audit.append({
      tenantId: wid,
      userId,
      action: 'workspace.invite.created',
      targetType: 'workspace_invite',
      targetId: inviteId,
      metadata: { role: created!.role },
      traceId,
    });

    return {
      id: created!.id,
      workspace_id: created!.workspaceId,
      email: created!.email,
      role: created!.role as WorkspaceRole,
      expires_at: created!.expiresAt.toISOString(),
      dev_invite_token: rawToken,
    };
  }

  async acceptInvite(userId: string, token: string, traceId?: string): Promise<AcceptInviteResponse> {
    const tokenHash = hashToken(token);
    const [invite] = await this.db
      .select()
      .from(schema.workspaceInvites)
      .where(eq(schema.workspaceInvites.tokenHash, tokenHash))
      .limit(1);

    if (!invite || invite.acceptedAt || invite.expiresAt.getTime() < Date.now()) {
      throw new BadRequestException('Workspace invite token is invalid or expired.');
    }

    const [user] = await this.db.select().from(schema.users).where(eq(schema.users.id, userId)).limit(1);
    if (!user || user.email.toLowerCase() !== invite.email.toLowerCase()) {
      throw new ForbiddenException('Invite token belongs to another email address.');
    }

    if (this.billing) {
      await this.billing.enforceQuota(invite.workspaceId, 'seats', 1);
    }

    await this.db
      .insert(schema.workspaceMembers)
      .values({
        workspaceId: invite.workspaceId,
        userId,
        role: invite.role,
      })
      .onConflictDoUpdate({
        target: [schema.workspaceMembers.workspaceId, schema.workspaceMembers.userId],
        set: { role: invite.role },
      });

    await this.db
      .update(schema.workspaceInvites)
      .set({ acceptedAt: new Date() })
      .where(eq(schema.workspaceInvites.id, invite.id));

    const [ws] = await this.db
      .select()
      .from(schema.workspaces)
      .where(eq(schema.workspaces.id, invite.workspaceId))
      .limit(1);

    await this.audit.append({
      tenantId: invite.workspaceId,
      userId,
      action: 'workspace.invite.accepted',
      targetType: 'workspace',
      targetId: invite.workspaceId,
      traceId,
    });

    return {
      accepted: true,
      workspace: {
        id: ws!.id,
        slug: ws!.slug,
        name: ws!.name,
        description: ws!.description,
        is_public_hub: ws!.isPublicHub,
        owner_user_id: ws!.ownerUserId,
        role: invite.role as WorkspaceRole,
        created_at: ws!.createdAt.toISOString(),
      },
      role: invite.role as WorkspaceRole,
    };
  }

  async listItems(
    userId: string,
    isSystemAdmin: boolean,
    wid: string,
    query: SearchItemsQuery,
  ): Promise<ItemListResponse> {
    await this.assertPermission(userId, isSystemAdmin, wid, 'workspace:read');
    const decoded = decodeCursor(query.cursor);
    const limit = query.limit ?? 25;

    return this.withTenantTx(wid, async (tx) => {
      const follows = await tx
        .select({ followeeId: schema.userFollows.followeeId })
        .from(schema.userFollows)
        .where(eq(schema.userFollows.followerId, userId));
      const followedIds = follows.map((f) => f.followeeId);

      const conditions = [eq(schema.items.tenantId, wid), isNull(schema.items.deletedAt)];
      if (query.kind) conditions.push(eq(schema.items.kind, query.kind));
      if (query.visibility) conditions.push(eq(schema.items.visibility, query.visibility));
      if (query.tag) conditions.push(sql`${query.tag} = ANY(${schema.items.tags})`);
      if (query.q?.trim()) {
        const term = query.q.trim();
        conditions.push(
          sql`(search_vector @@ plainto_tsquery('english', ${term}) OR title ILIKE ${'%' + term + '%'} OR body_markdown ILIKE ${'%' + term + '%'})`,
        );
      }
      if (decoded) {
        const cDate = new Date(decoded.updatedAtIso);
        conditions.push(
          sql`(${schema.items.updatedAt} < ${cDate} OR (${schema.items.updatedAt} = ${cDate} AND ${schema.items.id} < ${decoded.id}))`,
        );
      }

      if (!isSystemAdmin) {
        const followerFilter =
          followedIds.length > 0
            ? and(eq(schema.items.visibility, 'followers'), inArray(schema.items.authorId, followedIds))
            : sql`false`;
        conditions.push(
          or(
            eq(schema.items.authorId, userId),
            eq(schema.items.visibility, 'public'),
            eq(schema.items.visibility, 'unlisted'),
            followerFilter,
          )!,
        );
      }

      const rows = await tx
        .select({ item: schema.items, authorName: schema.users.displayName })
        .from(schema.items)
        .leftJoin(schema.users, eq(schema.items.authorId, schema.users.id))
        .where(and(...conditions))
        .orderBy(desc(schema.items.updatedAt), desc(schema.items.id))
        .limit(limit + 1);

      const hasMore = rows.length > limit;
      const slice = hasMore ? rows.slice(0, limit) : rows;
      const last = slice[slice.length - 1]?.item;

      return {
        data: slice.map((r) => this.mapItemDto(r.item, r.authorName ?? undefined)),
        page: {
          has_more: hasMore,
          next_cursor: hasMore && last ? encodeCursor(last.updatedAt, last.id) : null,
        },
      };
    });
  }

  async createItem(
    userId: string,
    isSystemAdmin: boolean,
    wid: string,
    body: CreateItemRequest,
    traceId?: string,
  ): Promise<ItemDto> {
    await this.assertPermission(userId, isSystemAdmin, wid, 'item:write', true);
    if (this.billing) {
      await this.billing.enforceQuota(wid, 'items', 1);
    }
    const id = crypto.randomUUID();
    const html = renderSafeMarkdown(body.body_markdown ?? '');
    const mentions = extractMentions(body.body_markdown ?? '');

    const created = await this.withTenantTx(wid, async (tx) => {
      const [row] = await tx
        .insert(schema.items)
        .values({
          id,
          tenantId: wid,
          authorId: userId,
          kind: body.kind ?? 'doc',
          title: body.title,
          bodyMarkdown: body.body_markdown ?? '',
          bodyHtmlSanitized: html,
          visibility: body.visibility ?? 'private',
          status: body.status ?? 'open',
          tags: body.tags ?? [],
          version: 1,
        })
        .returning();

      await tx.insert(schema.itemActivities).values({
        id: crypto.randomUUID(),
        tenantId: wid,
        itemId: id,
        actorId: userId,
        action: 'item.created',
        diffSummary: { title: body.title, mentions },
      });

      return row!;
    });

    await this.audit.append({
      tenantId: wid,
      userId,
      action: 'item.created',
      targetType: 'item',
      targetId: id,
      metadata: { kind: created.kind, visibility: created.visibility },
      traceId,
    });

    await this.pubsub.publishTenantEvent({
      event_id: crypto.randomUUID(),
      type: 'item.created',
      tenant_id: wid,
      timestamp: new Date().toISOString(),
      payload: { item_id: id, title: created.title },
    });

    if (this.aiRag) {
      await this.aiRag
        .indexItemChunks(wid, id, created.visibility, userId, created.title, created.bodyMarkdown)
        .catch(() => undefined);
    }

    return this.mapItemDto(created);
  }

  async getItem(userId: string, isSystemAdmin: boolean, wid: string, itemId: string): Promise<ItemDto> {
    await this.assertPermission(userId, isSystemAdmin, wid, 'workspace:read');
    return this.withTenantTx(wid, async (tx) => {
      const [row] = await tx
        .select({ item: schema.items, authorName: schema.users.displayName })
        .from(schema.items)
        .leftJoin(schema.users, eq(schema.items.authorId, schema.users.id))
        .where(and(eq(schema.items.tenantId, wid), eq(schema.items.id, itemId)))
        .limit(1);

      if (!row || row.item.deletedAt) {
        throw new NotFoundException('Item not found.');
      }
      return this.mapItemDto(row.item, row.authorName ?? undefined);
    });
  }

  async updateItem(
    userId: string,
    isSystemAdmin: boolean,
    wid: string,
    itemId: string,
    body: UpdateItemRequest,
    ifMatchHeader?: string,
    traceId?: string,
  ): Promise<ItemDto> {
    return this.withTenantTx(wid, async (tx) => {
      const [existing] = await tx
        .select()
        .from(schema.items)
        .where(and(eq(schema.items.tenantId, wid), eq(schema.items.id, itemId), isNull(schema.items.deletedAt)))
        .limit(1);
      if (!existing) {
        throw new NotFoundException('Item not found.');
      }

      await this.assertPermission(userId, isSystemAdmin, wid, 'item:write', existing.authorId === userId);

      if (ifMatchHeader) {
        const expectedEtag = `"v${existing.version}"`;
        const cleanMatch = ifMatchHeader.trim();
        if (cleanMatch !== expectedEtag && cleanMatch !== `v${existing.version}`) {
          throw new HttpException(
            {
              message: `ETag mismatch: expected ${expectedEtag}, got ${cleanMatch}.`,
              error_code: 'PRECONDITION_FAILED',
            },
            HttpStatus.PRECONDITION_FAILED,
          );
        }
      }

      const nextMd = body.body_markdown ?? existing.bodyMarkdown;
      const [updated] = await tx
        .update(schema.items)
        .set({
          ...(body.kind !== undefined ? { kind: body.kind } : {}),
          ...(body.title !== undefined ? { title: body.title } : {}),
          ...(body.body_markdown !== undefined
            ? { bodyMarkdown: nextMd, bodyHtmlSanitized: renderSafeMarkdown(nextMd) }
            : {}),
          ...(body.visibility !== undefined ? { visibility: body.visibility } : {}),
          ...(body.status !== undefined ? { status: body.status } : {}),
          ...(body.tags !== undefined ? { tags: body.tags } : {}),
          version: existing.version + 1,
          updatedAt: new Date(),
        })
        .where(eq(schema.items.id, itemId))
        .returning();

      await tx.insert(schema.itemActivities).values({
        id: crypto.randomUUID(),
        tenantId: wid,
        itemId,
        actorId: userId,
        action: 'item.updated',
        diffSummary: { version: updated!.version },
      });

      await this.audit.append({
        tenantId: wid,
        userId,
        action: 'item.updated',
        targetType: 'item',
        targetId: itemId,
        metadata: { version: updated!.version },
        traceId,
      });

      await this.pubsub.publishTenantEvent({
        event_id: crypto.randomUUID(),
        type: 'item.updated',
        tenant_id: wid,
        timestamp: new Date().toISOString(),
        payload: { item_id: itemId, version: updated!.version },
      });

      if (this.aiRag) {
        await this.aiRag
          .indexItemChunks(wid, itemId, updated!.visibility, userId, updated!.title, updated!.bodyMarkdown)
          .catch(() => undefined);
      }

      return this.mapItemDto(updated!);
    });
  }

  async softDeleteItem(
    userId: string,
    isSystemAdmin: boolean,
    wid: string,
    itemId: string,
    traceId?: string,
  ): Promise<{ deleted: true }> {
    await this.withTenantTx(wid, async (tx) => {
      const [existing] = await tx
        .select()
        .from(schema.items)
        .where(and(eq(schema.items.tenantId, wid), eq(schema.items.id, itemId)))
        .limit(1);
      if (!existing) {
        throw new NotFoundException('Item not found.');
      }
      await this.assertPermission(userId, isSystemAdmin, wid, 'item:write', existing.authorId === userId);
      await tx.update(schema.items).set({ deletedAt: new Date(), updatedAt: new Date() }).where(eq(schema.items.id, itemId));
      await tx.insert(schema.itemActivities).values({
        id: crypto.randomUUID(),
        tenantId: wid,
        itemId,
        actorId: userId,
        action: 'item.trashed',
        diffSummary: {},
      });
    });

    await this.audit.append({
      tenantId: wid,
      userId,
      action: 'item.trashed',
      targetType: 'item',
      targetId: itemId,
      traceId,
    });
    await this.pubsub.publishTenantEvent({
      event_id: crypto.randomUUID(),
      type: 'item.deleted',
      tenant_id: wid,
      timestamp: new Date().toISOString(),
      payload: { item_id: itemId },
    });
    return { deleted: true };
  }

  async listTrash(userId: string, isSystemAdmin: boolean, wid: string): Promise<ItemDto[]> {
    await this.assertPermission(userId, isSystemAdmin, wid, 'workspace:read');
    return this.withTenantTx(wid, async (tx) => {
      const rows = await tx
        .select()
        .from(schema.items)
        .where(and(eq(schema.items.tenantId, wid), isNotNull(schema.items.deletedAt)))
        .orderBy(desc(schema.items.deletedAt));
      return rows.map((r) => this.mapItemDto(r));
    });
  }

  async restoreItem(userId: string, isSystemAdmin: boolean, wid: string, itemId: string): Promise<ItemDto> {
    return this.withTenantTx(wid, async (tx) => {
      const [existing] = await tx
        .select()
        .from(schema.items)
        .where(and(eq(schema.items.tenantId, wid), eq(schema.items.id, itemId)))
        .limit(1);
      if (!existing) {
        throw new NotFoundException('Trashed item not found.');
      }
      await this.assertPermission(userId, isSystemAdmin, wid, 'item:write', existing.authorId === userId);
      const [restored] = await tx
        .update(schema.items)
        .set({ deletedAt: null, updatedAt: new Date() })
        .where(eq(schema.items.id, itemId))
        .returning();
      return this.mapItemDto(restored!);
    });
  }

  async emptyTrash(userId: string, isSystemAdmin: boolean, wid: string, traceId?: string): Promise<TrashEmptyResponse> {
    await this.assertPermission(userId, isSystemAdmin, wid, 'workspace:manage');
    const deleted = await this.withTenantTx(wid, async (tx) =>
      tx
        .delete(schema.items)
        .where(and(eq(schema.items.tenantId, wid), isNotNull(schema.items.deletedAt)))
        .returning({ id: schema.items.id }),
    );
    await this.audit.append({
      tenantId: wid,
      userId,
      action: 'workspace.trash.emptied',
      targetType: 'workspace',
      targetId: wid,
      metadata: { purged_count: deleted.length },
      traceId,
    });
    return { purged_count: deleted.length };
  }

  async listSavedSearches(userId: string, isSystemAdmin: boolean, wid: string): Promise<SavedSearchDto[]> {
    await this.assertPermission(userId, isSystemAdmin, wid, 'workspace:read');
    const rows = await this.db
      .select()
      .from(schema.savedSearches)
      .where(and(eq(schema.savedSearches.tenantId, wid), eq(schema.savedSearches.userId, userId)))
      .orderBy(desc(schema.savedSearches.createdAt));
    return rows.map((r) => ({
      id: r.id,
      tenant_id: r.tenantId,
      user_id: r.userId,
      name: r.name,
      query_params: r.queryParams,
      created_at: r.createdAt.toISOString(),
    }));
  }

  async createSavedSearch(
    userId: string,
    isSystemAdmin: boolean,
    wid: string,
    body: CreateSavedSearchRequest,
  ): Promise<SavedSearchDto> {
    await this.assertPermission(userId, isSystemAdmin, wid, 'workspace:read');
    const [row] = await this.db
      .insert(schema.savedSearches)
      .values({
        id: crypto.randomUUID(),
        tenantId: wid,
        userId,
        name: body.name,
        queryParams: body.query_params,
      })
      .returning();
    return {
      id: row!.id,
      tenant_id: row!.tenantId,
      user_id: row!.userId,
      name: row!.name,
      query_params: row!.queryParams,
      created_at: row!.createdAt.toISOString(),
    };
  }

  async deleteSavedSearch(userId: string, isSystemAdmin: boolean, wid: string, sid: string): Promise<{ deleted: true }> {
    await this.assertPermission(userId, isSystemAdmin, wid, 'workspace:read');
    await this.db
      .delete(schema.savedSearches)
      .where(
        and(
          eq(schema.savedSearches.id, sid),
          eq(schema.savedSearches.tenantId, wid),
          eq(schema.savedSearches.userId, userId),
        ),
      );
    return { deleted: true };
  }

  async listComments(userId: string, isSystemAdmin: boolean, wid: string, itemId: string): Promise<ItemCommentDto[]> {
    await this.assertPermission(userId, isSystemAdmin, wid, 'workspace:read');
    const rows = await this.db
      .select({ comment: schema.itemComments, authorName: schema.users.displayName })
      .from(schema.itemComments)
      .leftJoin(schema.users, eq(schema.itemComments.authorId, schema.users.id))
      .where(
        and(
          eq(schema.itemComments.tenantId, wid),
          eq(schema.itemComments.itemId, itemId),
          isNull(schema.itemComments.deletedAt),
        ),
      )
      .orderBy(schema.itemComments.createdAt);

    return rows.map((r) => ({
      id: r.comment.id,
      tenant_id: r.comment.tenantId,
      item_id: r.comment.itemId,
      parent_comment_id: r.comment.parentCommentId,
      author_id: r.comment.authorId,
      author_name: r.authorName ?? 'Member',
      body_markdown: r.comment.bodyMarkdown,
      body_html_sanitized: r.comment.bodyHtmlSanitized,
      created_at: r.comment.createdAt.toISOString(),
      edited_at: r.comment.editedAt ? r.comment.editedAt.toISOString() : null,
    }));
  }

  async createComment(
    userId: string,
    isSystemAdmin: boolean,
    wid: string,
    itemId: string,
    body: CreateCommentRequest,
  ): Promise<ItemCommentDto> {
    await this.assertPermission(userId, isSystemAdmin, wid, 'item:write', true);
    const id = crypto.randomUUID();
    const html = renderSafeMarkdown(body.body_markdown);
    const [row] = await this.db
      .insert(schema.itemComments)
      .values({
        id,
        tenantId: wid,
        itemId,
        parentCommentId: body.parent_comment_id ?? null,
        authorId: userId,
        bodyMarkdown: body.body_markdown,
        bodyHtmlSanitized: html,
      })
      .returning();

    const [user] = await this.db
      .select({ displayName: schema.users.displayName })
      .from(schema.users)
      .where(eq(schema.users.id, userId))
      .limit(1);

    await this.db.insert(schema.itemActivities).values({
      id: crypto.randomUUID(),
      tenantId: wid,
      itemId,
      actorId: userId,
      action: 'comment.created',
      diffSummary: { comment_id: id },
    });

    await this.pubsub.publishTenantEvent({
      event_id: crypto.randomUUID(),
      type: 'comment.created',
      tenant_id: wid,
      timestamp: new Date().toISOString(),
      payload: { item_id: itemId, comment_id: id },
    });

    return {
      id: row!.id,
      tenant_id: row!.tenantId,
      item_id: row!.itemId,
      parent_comment_id: row!.parentCommentId,
      author_id: row!.authorId,
      author_name: user?.displayName ?? 'Member',
      body_markdown: row!.bodyMarkdown,
      body_html_sanitized: row!.bodyHtmlSanitized,
      created_at: row!.createdAt.toISOString(),
      edited_at: null,
    };
  }

  async listReactions(
    userId: string,
    isSystemAdmin: boolean,
    wid: string,
    itemId: string,
  ): Promise<ItemReactionSummary[]> {
    await this.assertPermission(userId, isSystemAdmin, wid, 'workspace:read');
    const rows = await this.db
      .select()
      .from(schema.itemReactions)
      .where(and(eq(schema.itemReactions.tenantId, wid), eq(schema.itemReactions.itemId, itemId)));

    const grouped = new Map<string, { count: number; viewerReacted: boolean }>();
    for (const r of rows) {
      const cur = grouped.get(r.emoji) ?? { count: 0, viewerReacted: false };
      cur.count += 1;
      if (r.userId === userId) cur.viewerReacted = true;
      grouped.set(r.emoji, cur);
    }
    return [...grouped.entries()].map(([emoji, info]) => ({
      emoji,
      count: info.count,
      viewer_reacted: info.viewerReacted,
    }));
  }

  async toggleReaction(
    userId: string,
    isSystemAdmin: boolean,
    wid: string,
    itemId: string,
    body: ToggleReactionRequest,
  ): Promise<ItemReactionSummary[]> {
    await this.assertPermission(userId, isSystemAdmin, wid, 'item:write', true);
    const commentId = body.comment_id ?? '00000000-0000-0000-0000-000000000000';
    const [existing] = await this.db
      .select()
      .from(schema.itemReactions)
      .where(
        and(
          eq(schema.itemReactions.tenantId, wid),
          eq(schema.itemReactions.itemId, itemId),
          eq(schema.itemReactions.commentId, commentId),
          eq(schema.itemReactions.userId, userId),
          eq(schema.itemReactions.emoji, body.emoji),
        ),
      )
      .limit(1);

    if (existing) {
      await this.db
        .delete(schema.itemReactions)
        .where(
          and(
            eq(schema.itemReactions.tenantId, wid),
            eq(schema.itemReactions.itemId, itemId),
            eq(schema.itemReactions.commentId, commentId),
            eq(schema.itemReactions.userId, userId),
            eq(schema.itemReactions.emoji, body.emoji),
          ),
        );
    } else {
      await this.db.insert(schema.itemReactions).values({
        tenantId: wid,
        itemId,
        commentId,
        userId,
        emoji: body.emoji,
      });
    }
    return this.listReactions(userId, isSystemAdmin, wid, itemId);
  }

  async listActivities(
    userId: string,
    isSystemAdmin: boolean,
    wid: string,
    itemId: string,
  ): Promise<ItemActivityDto[]> {
    await this.assertPermission(userId, isSystemAdmin, wid, 'workspace:read');
    const rows = await this.db
      .select({ act: schema.itemActivities, actorName: schema.users.displayName })
      .from(schema.itemActivities)
      .leftJoin(schema.users, eq(schema.itemActivities.actorId, schema.users.id))
      .where(and(eq(schema.itemActivities.tenantId, wid), eq(schema.itemActivities.itemId, itemId)))
      .orderBy(desc(schema.itemActivities.createdAt))
      .limit(30);

    return rows.map((r) => ({
      id: r.act.id,
      action: r.act.action,
      actor_id: r.act.actorId,
      actor_name: r.actorName ?? undefined,
      diff_summary: r.act.diffSummary,
      created_at: r.act.createdAt.toISOString(),
    }));
  }

  async exportItemPdf(userId: string, isSystemAdmin: boolean, wid: string, itemId: string): Promise<Buffer> {
    const item = await this.getItem(userId, isSystemAdmin, wid, itemId);
    return generateItemPdfBuffer({
      title: item.title,
      kind: item.kind,
      visibility: item.visibility,
      authorName: item.author_name ?? item.author_id,
      updatedAt: item.updated_at,
      bodyMarkdown: item.body_markdown,
    });
  }

  async toggleFollow(userId: string, targetUserId: string, follow: boolean): Promise<FollowStatusResponse> {
    if (userId === targetUserId) {
      throw new BadRequestException('Cannot follow yourself.');
    }
    if (follow) {
      await this.db
        .insert(schema.userFollows)
        .values({ followerId: userId, followeeId: targetUserId })
        .onConflictDoNothing();
    } else {
      await this.db
        .delete(schema.userFollows)
        .where(and(eq(schema.userFollows.followerId, userId), eq(schema.userFollows.followeeId, targetUserId)));
    }
    return { following: follow, follower_id: userId, followee_id: targetUserId };
  }

  async getPublicHub(slug: string): Promise<PublicWorkspaceHub> {
    const [ws] = await this.db
      .select()
      .from(schema.workspaces)
      .where(and(eq(schema.workspaces.slug, slug), eq(schema.workspaces.isPublicHub, true), isNull(schema.workspaces.deletedAt)))
      .limit(1);
    if (!ws) {
      throw new NotFoundException('Public workspace hub not found.');
    }
    const pubItems = await this.withTenantTx(ws.id, async (tx) =>
      tx
        .select({ item: schema.items, authorName: schema.users.displayName })
        .from(schema.items)
        .leftJoin(schema.users, eq(schema.items.authorId, schema.users.id))
        .where(and(eq(schema.items.tenantId, ws.id), eq(schema.items.visibility, 'public'), isNull(schema.items.deletedAt)))
        .orderBy(desc(schema.items.updatedAt))
        .limit(20),
    );
    return {
      workspace: {
        id: ws.id,
        slug: ws.slug,
        name: ws.name,
        description: ws.description,
        is_public_hub: ws.isPublicHub,
        owner_user_id: ws.ownerUserId,
        created_at: ws.createdAt.toISOString(),
      },
      items: pubItems.map((r) => this.mapItemDto(r.item, r.authorName ?? undefined)),
    };
  }

  async presignMedia(
    userId: string,
    isSystemAdmin: boolean,
    wid: string,
    body: MediaPresignRequest,
  ): Promise<MediaPresignResponse> {
    await this.assertPermission(userId, isSystemAdmin, wid, 'item:write', true);
    if (this.billing) {
      await this.billing.enforceQuota(wid, 'storage_bytes', body.size_bytes);
    }
    const id = crypto.randomUUID();
    const cleanName = body.filename.replace(/[^a-zA-Z0-9._-]/g, '_').slice(0, 120);
    const objectKey = `${wid}/${id}/${cleanName}`;

    const [created] = await this.db
      .insert(schema.mediaAssets)
      .values({
        id,
        tenantId: wid,
        uploaderId: userId,
        itemId: body.item_id ?? null,
        objectKey,
        filename: cleanName,
        mimeType: body.mime_type,
        sizeBytes: body.size_bytes,
        scanStatus: 'quarantined',
        exifStripped: false,
      })
      .returning();

    return {
      asset: this.mapAssetDto(created!),
      upload_path: `/api/v1/workspaces/${wid}/media/${id}/upload`,
      expires_in_sec: 300,
    };
  }

  async uploadMediaBytes(
    userId: string,
    isSystemAdmin: boolean,
    wid: string,
    assetId: string,
    bytes: Buffer,
    contentType: string,
  ): Promise<MediaAssetDto> {
    await this.assertPermission(userId, isSystemAdmin, wid, 'item:write', true);
    const [asset] = await this.db
      .select()
      .from(schema.mediaAssets)
      .where(and(eq(schema.mediaAssets.id, assetId), eq(schema.mediaAssets.tenantId, wid)))
      .limit(1);
    if (!asset) {
      throw new NotFoundException('Media asset not found.');
    }

    await this.minio.putObjectBuffer('ffapp-quarantine', asset.objectKey, bytes, contentType || asset.mimeType);
    const [updated] = await this.db
      .update(schema.mediaAssets)
      .set({ sizeBytes: bytes.length })
      .where(eq(schema.mediaAssets.id, assetId))
      .returning();

    return this.mapAssetDto(updated!);
  }

  async completeMediaScan(
    userId: string,
    isSystemAdmin: boolean,
    wid: string,
    assetId: string,
  ): Promise<MediaAssetDto> {
    await this.assertPermission(userId, isSystemAdmin, wid, 'item:write', true);
    const [asset] = await this.db
      .select()
      .from(schema.mediaAssets)
      .where(and(eq(schema.mediaAssets.id, assetId), eq(schema.mediaAssets.tenantId, wid)))
      .limit(1);
    if (!asset) {
      throw new NotFoundException('Media asset not found.');
    }

    await this.workers.enqueueOrProcessMedia(assetId);
    const [refreshed] = await this.db
      .select()
      .from(schema.mediaAssets)
      .where(eq(schema.mediaAssets.id, assetId))
      .limit(1);

    return this.mapAssetDto(refreshed!);
  }

  async listMediaAssets(
    userId: string,
    isSystemAdmin: boolean,
    wid: string,
    itemId?: string,
  ): Promise<MediaAssetDto[]> {
    await this.assertPermission(userId, isSystemAdmin, wid, 'workspace:read');
    const conds = [eq(schema.mediaAssets.tenantId, wid)];
    if (itemId) conds.push(eq(schema.mediaAssets.itemId, itemId));
    const rows = await this.db
      .select()
      .from(schema.mediaAssets)
      .where(and(...conds))
      .orderBy(desc(schema.mediaAssets.createdAt))
      .limit(50);
    return rows.map((r) => this.mapAssetDto(r));
  }

  async downloadMedia(
    userId: string,
    isSystemAdmin: boolean,
    wid: string,
    assetId: string,
  ): Promise<{ buffer: Buffer; mimeType: string; filename: string }> {
    await this.assertPermission(userId, isSystemAdmin, wid, 'workspace:read');
    const [asset] = await this.db
      .select()
      .from(schema.mediaAssets)
      .where(and(eq(schema.mediaAssets.id, assetId), eq(schema.mediaAssets.tenantId, wid)))
      .limit(1);
    if (!asset) {
      throw new NotFoundException('Media asset not found.');
    }
    if (asset.scanStatus !== 'available') {
      throw new ForbiddenException(`Media asset blocked by security policy (status: ${asset.scanStatus}).`);
    }
    const buffer = await this.minio.getObjectBuffer('ffapp-media', asset.objectKey);
    return { buffer, mimeType: asset.mimeType, filename: asset.filename };
  }

  async createImportJob(
    userId: string,
    isSystemAdmin: boolean,
    wid: string,
    body: CreateImportRequest,
    traceId?: string,
  ): Promise<ImportJobDto> {
    await this.assertPermission(userId, isSystemAdmin, wid, 'item:write', true);
    const jobId = crypto.randomUUID();
    const [created] = await this.db
      .insert(schema.importExportJobs)
      .values({
        id: jobId,
        userId,
        tenantId: wid,
        kind: `import_${body.format}`,
        status: 'queued',
        progressPct: 0,
        createdItems: 0,
      })
      .returning();

    await this.workers.enqueueImport({
      jobId,
      tenantId: wid,
      userId,
      format: body.format,
      payload: body.payload,
    });

    await this.audit.append({
      tenantId: wid,
      userId,
      action: 'workspace.import.queued',
      targetType: 'job',
      targetId: jobId,
      metadata: { format: body.format },
      traceId,
    });

    return {
      id: created!.id,
      tenant_id: wid,
      kind: created!.kind,
      status: created!.status as ImportJobDto['status'],
      progress_pct: created!.progressPct,
      created_items: created!.createdItems,
      error_detail: created!.errorDetail,
      created_at: created!.createdAt.toISOString(),
    };
  }

  async getJob(userId: string, jobId: string): Promise<ImportJobDto> {
    const [job] = await this.db
      .select()
      .from(schema.importExportJobs)
      .where(and(eq(schema.importExportJobs.id, jobId), eq(schema.importExportJobs.userId, userId)))
      .limit(1);
    if (!job) {
      throw new NotFoundException('Job not found.');
    }
    return {
      id: job.id,
      tenant_id: job.tenantId ?? '00000000-0000-0000-0000-000000000000',
      kind: job.kind,
      status: job.status as ImportJobDto['status'],
      progress_pct: job.progressPct,
      created_items: job.createdItems,
      error_detail: job.errorDetail,
      created_at: job.createdAt.toISOString(),
    };
  }

  getChangelog(): ChangelogEntry[] {
    return CHANGELOG_DATA;
  }

  async adminListUsers(isSystemAdmin: boolean) {
    if (!isSystemAdmin) throw new ForbiddenException('System admin access required.');
    const rows = await this.db
      .select({
        id: schema.users.id,
        email: schema.users.email,
        display_name: schema.users.displayName,
        is_system_admin: schema.users.isSystemAdmin,
        created_at: schema.users.createdAt,
      })
      .from(schema.users)
      .where(isNull(schema.users.deletedAt))
      .orderBy(desc(schema.users.createdAt))
      .limit(100);
    return rows.map((r) => ({ ...r, created_at: r.created_at.toISOString() }));
  }

  async adminListWorkspaces(isSystemAdmin: boolean): Promise<WorkspaceDto[]> {
    if (!isSystemAdmin) throw new ForbiddenException('System admin access required.');
    const rows = await this.db
      .select()
      .from(schema.workspaces)
      .where(isNull(schema.workspaces.deletedAt))
      .orderBy(desc(schema.workspaces.createdAt))
      .limit(100);
    return rows.map((w) => ({
      id: w.id,
      slug: w.slug,
      name: w.name,
      description: w.description,
      is_public_hub: w.isPublicHub,
      owner_user_id: w.ownerUserId,
      created_at: w.createdAt.toISOString(),
    }));
  }

  async adminListAuditLogs(isSystemAdmin: boolean): Promise<AdminAuditLogDto[]> {
    if (!isSystemAdmin) throw new ForbiddenException('System admin access required.');
    return this.audit.listRecent(100);
  }

  async adminVerifyAuditChain(isSystemAdmin: boolean): Promise<AdminAuditVerifyResponse> {
    if (!isSystemAdmin) throw new ForbiddenException('System admin access required.');
    return this.audit.verifyChain();
  }
}

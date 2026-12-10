import type {
  CalendarIcsRequest,
  CalendarIcsResponse,
  DeferredAttributionClaimRequest,
  DeferredAttributionCreateRequest,
  DeferredAttributionResponse,
  GeoLocationTagRequest,
  GeoNearbyItemDto,
  VoiceTranscribeRequest,
  VoiceTranscribeResponse,
} from '@ffapp/contracts';
import { ForbiddenException, Inject, Injectable, NotFoundException } from '@nestjs/common';
import { and, eq, isNull, sql } from 'drizzle-orm';
import type { NodePgDatabase } from 'drizzle-orm/node-postgres';
import crypto from 'node:crypto';
import type { BlEnv } from '../../config/env.schema';
import { evaluateRbacPermission } from '../../domain/auth/rbac.policy';
import { buildRfc5545Ics } from '../../domain/extensions/extensions.policy';
import { SYSTEM_REPOSITORY, type SystemRepository } from '../../ports';
import { AuditLogService } from '../audit/audit-log.service';
import { BL_ENV_CONFIG } from '../auth/auth.service';
import type { PostgresSystemRepository } from '../db/client';
import * as schema from '../db/schema';

@Injectable()
export class ExtensionsService {
  constructor(
    @Inject(SYSTEM_REPOSITORY) private readonly repo: SystemRepository,
    @Inject(AuditLogService) private readonly audit: AuditLogService,
    @Inject(BL_ENV_CONFIG) private readonly env: BlEnv,
  ) {}

  private get db(): NodePgDatabase<typeof schema> {
    return (this.repo as PostgresSystemRepository).getDatabase();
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

  private async assertWorkspaceAccess(
    userId: string,
    isAdmin: boolean,
    wid: string,
    action: 'workspace:read' | 'item:write',
  ): Promise<void> {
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
    const verdict = evaluateRbacPermission({
      isSystemAdmin: isAdmin,
      workspaceRole: (mem?.role as never) ?? null,
      action,
    });
    if (!verdict.allowed) {
      throw new ForbiddenException(verdict.reason || 'Workspace membership required.');
    }
  }

  async tagItemLocation(
    userId: string,
    isAdmin: boolean,
    wid: string,
    itemId: string,
    body: GeoLocationTagRequest,
    traceId: string,
  ): Promise<{ item_id: string; geo_label: string | null; lat: number; lng: number }> {
    await this.assertWorkspaceAccess(userId, isAdmin, wid, 'item:write');

    const updated = await this.withTenantTx(wid, async (tx) => {
      const [found] = await tx
        .select({ id: schema.items.id })
        .from(schema.items)
        .where(and(eq(schema.items.id, itemId), eq(schema.items.tenantId, wid), isNull(schema.items.deletedAt)))
        .limit(1);
      if (!found) {
        throw new NotFoundException('Workspace item not found.');
      }

      const label = body.label ?? `${body.lat.toFixed(4)}, ${body.lng.toFixed(4)}`;
      await tx.execute(sql`
        UPDATE items
        SET geo_label = ${label},
            geo_location = ST_SetSRID(ST_MakePoint(${body.lng}, ${body.lat}), 4326)::geography,
            updated_at = now()
        WHERE id = ${itemId}::uuid AND tenant_id = ${wid}::uuid
      `);
      return { item_id: itemId, geo_label: label, lat: body.lat, lng: body.lng };
    });

    await this.audit.append({
      tenantId: wid,
      userId,
      action: 'item.location.tagged',
      targetType: 'item',
      targetId: itemId,
      metadata: { lat: body.lat, lng: body.lng },
      traceId,
    });
    return updated;
  }

  async findNearbyItems(
    userId: string,
    isAdmin: boolean,
    wid: string,
    lat: number,
    lng: number,
    radiusKm: number,
  ): Promise<GeoNearbyItemDto[]> {
    await this.assertWorkspaceAccess(userId, isAdmin, wid, 'workspace:read');
    const radiusMeters = Math.max(100, Math.min(radiusKm * 1000, 200_000));

    return this.withTenantTx(wid, async (tx) => {
      const rows = await tx.execute<{
        item_id: string;
        title: string;
        geo_label: string | null;
        lat: number;
        lng: number;
        distance_meters: number;
      }>(sql`
        SELECT
          id AS item_id,
          title,
          geo_label,
          ST_Y(geo_location::geometry) AS lat,
          ST_X(geo_location::geometry) AS lng,
          ST_Distance(
            geo_location,
            ST_SetSRID(ST_MakePoint(${lng}, ${lat}), 4326)::geography
          ) AS distance_meters
        FROM items
        WHERE tenant_id = ${wid}::uuid
          AND deleted_at IS NULL
          AND geo_location IS NOT NULL
          AND ST_DWithin(
            geo_location,
            ST_SetSRID(ST_MakePoint(${lng}, ${lat}), 4326)::geography,
            ${radiusMeters}
          )
        ORDER BY distance_meters ASC
        LIMIT 25
      `);

      return rows.rows.map((r) => ({
        item_id: r.item_id,
        title: r.title,
        geo_label: r.geo_label,
        lat: Number(r.lat),
        lng: Number(r.lng),
        distance_meters: Number(r.distance_meters),
      }));
    });
  }

  async generateCalendarIcs(
    userId: string,
    isAdmin: boolean,
    wid: string,
    body: CalendarIcsRequest,
  ): Promise<CalendarIcsResponse> {
    await this.assertWorkspaceAccess(userId, isAdmin, wid, 'workspace:read');
    return buildRfc5545Ics(body);
  }

  async transcribeVoiceNote(
    userId: string,
    isAdmin: boolean,
    wid: string,
    body: VoiceTranscribeRequest,
  ): Promise<VoiceTranscribeResponse> {
    await this.assertWorkspaceAccess(userId, isAdmin, wid, 'workspace:read');
    const started = Date.now();
    if (this.env.WHISPER_BASE_URL) {
      try {
        const res = await fetch(`${this.env.WHISPER_BASE_URL.replace(/\/$/, '')}/v1/audio/transcriptions`, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ audio_base64: body.audio_base64 ?? '', language: body.language }),
          signal: AbortSignal.timeout(this.env.OUTBOUND_HTTP_TIMEOUT_MS),
        });
        if (res.ok) {
          const parsed = (await res.json()) as { text?: string };
          if (parsed.text) {
            return {
              text: parsed.text,
              language: body.language,
              provider: 'local_whisper',
              duration_ms: Math.max(1, Date.now() - started),
            };
          }
        }
      } catch {
        // Fallback to deterministic local sandbox STT below
      }
    }

    const transcript =
      body.hint_text?.trim() ||
      (body.audio_base64 ? `[Voice memo decoded: ${body.audio_base64.length} base64 chars]` : 'Voice note captured.');

    return {
      text: transcript,
      language: body.language,
      provider: 'sandbox_stt',
      duration_ms: Math.max(1, Date.now() - started),
    };
  }

  async createDeferredAttribution(
    userId: string,
    body: DeferredAttributionCreateRequest,
  ): Promise<DeferredAttributionResponse> {
    const token = `attr_${crypto.randomBytes(12).toString('hex')}`;
    const [row] = await this.db
      .insert(schema.deferredAttributions)
      .values({
        token,
        workspaceId: body.workspace_id ?? null,
        createdByUserId: userId,
        deepLinkPath: body.deep_link_path,
      })
      .returning();

    return {
      token: row!.token,
      deep_link_path: row!.deepLinkPath,
      claimed: false,
      claimed_at: null,
    };
  }

  async claimDeferredAttribution(
    userId: string | undefined,
    body: DeferredAttributionClaimRequest,
  ): Promise<DeferredAttributionResponse> {
    const [found] = await this.db
      .select()
      .from(schema.deferredAttributions)
      .where(eq(schema.deferredAttributions.token, body.token))
      .limit(1);
    if (!found) {
      throw new NotFoundException('Deferred attribution token not found.');
    }

    if (found.claimedAt) {
      return {
        token: found.token,
        deep_link_path: found.deepLinkPath,
        claimed: true,
        claimed_at: found.claimedAt.toISOString(),
      };
    }

    const now = new Date();
    const [updated] = await this.db
      .update(schema.deferredAttributions)
      .set({
        claimedByUserId: userId ?? null,
        claimedPlatform: body.platform,
        claimedAt: now,
      })
      .where(eq(schema.deferredAttributions.token, body.token))
      .returning();

    return {
      token: updated!.token,
      deep_link_path: updated!.deepLinkPath,
      claimed: true,
      claimed_at: now.toISOString(),
    };
  }
}

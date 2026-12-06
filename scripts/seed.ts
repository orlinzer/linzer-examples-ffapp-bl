import { hash } from '@node-rs/argon2';
import { sql } from 'drizzle-orm';
import { drizzle } from 'drizzle-orm/node-postgres';
import { Pool } from 'pg';
import * as schema from '../src/adapters/db/schema';
import { computeActorHash, computeAuditRowHash, GENESIS_AUDIT_HASH } from '../src/domain/audit/audit-chain.policy';
import { ARGON2ID_PARAMS } from '../src/domain/auth/password.policy';
import { renderSafeMarkdown } from '../src/domain/items/markdown.policy';

const PLAN_IDS = {
  free: '00000000-0000-7000-8000-000000000101',
  proMonthly: '00000000-0000-7000-8000-000000000102',
  proYearly: '00000000-0000-7000-8000-000000000103',
} as const;

const PERSONAS = [
  {
    id: '00000000-0000-7000-8000-000000000001',
    email: 'free@linzerhub.local',
    displayName: 'Free Owner Persona',
    isSystemAdmin: false,
  },
  {
    id: '00000000-0000-7000-8000-000000000002',
    email: 'trial@linzerhub.local',
    displayName: 'Trial Owner Persona',
    isSystemAdmin: false,
  },
  {
    id: '00000000-0000-7000-8000-000000000003',
    email: 'pro@linzerhub.local',
    displayName: 'Pro Owner Persona',
    isSystemAdmin: false,
  },
  {
    id: '00000000-0000-7000-8000-000000000004',
    email: 'grace@linzerhub.local',
    displayName: 'Grace Period Persona',
    isSystemAdmin: false,
  },
  {
    id: '00000000-0000-7000-8000-000000000005',
    email: 'admin@linzerhub.local',
    displayName: 'System Admin Persona',
    isSystemAdmin: true,
  },
  {
    id: '00000000-0000-7000-8000-000000000006',
    email: 'reviewer@linzerhub.local',
    displayName: 'Store Reviewer Persona',
    isSystemAdmin: false,
  },
] as const;

const WORKSPACES = [
  {
    id: '00000000-0000-7000-8000-000000000201',
    slug: 'linzer-public-showcase',
    name: 'Linzer Hub Public Showcase',
    description: 'Public collaborative workspace demonstrating SSR/SEO, docs, and operational ops.',
    isPublicHub: true,
    ownerUserId: PERSONAS[2].id,
    planId: PLAN_IDS.proMonthly,
    status: 'active',
    adFree: true,
  },
  {
    id: '00000000-0000-7000-8000-000000000202',
    slug: 'starter-team-ops',
    name: 'Starter Team Ops',
    description: 'Free-tier starter workspace for multi-tenant collaboration.',
    isPublicHub: false,
    ownerUserId: PERSONAS[0].id,
    planId: PLAN_IDS.free,
    status: 'free',
    adFree: false,
  },
] as const;

async function main() {
  const databaseUrl = process.env['DATABASE_URL'];
  if (!databaseUrl) {
    throw new Error('DATABASE_URL must be set to run seed.');
  }

  const pool = new Pool({ connectionString: databaseUrl });
  const db = drizzle(pool, { schema });

  try {
    const passwordHash = await hash('Password123!', {
      algorithm: 2, // Argon2id
      memoryCost: ARGON2ID_PARAMS.memoryCost,
      timeCost: ARGON2ID_PARAMS.timeCost,
      parallelism: ARGON2ID_PARAMS.parallelism,
    });

    await db
      .insert(schema.billingPlans)
      .values([
        {
          id: PLAN_IDS.free,
          code: 'free',
          name: 'Free',
          priceCents: 0,
          currency: 'USD',
          interval: 'month',
          trialDays: 0,
          quotas: { max_seats: 3, max_items: 50, max_storage_bytes: 52428800, max_ai_tokens_monthly: 5000 },
        },
        {
          id: PLAN_IDS.proMonthly,
          code: 'pro_monthly',
          name: 'Pro Monthly',
          priceCents: 1500,
          currency: 'USD',
          interval: 'month',
          trialDays: 14,
          quotas: { max_seats: 25, max_items: 5000, max_storage_bytes: 5368709120, max_ai_tokens_monthly: 250000 },
        },
        {
          id: PLAN_IDS.proYearly,
          code: 'pro_yearly',
          name: 'Pro Yearly',
          priceCents: 14400,
          currency: 'USD',
          interval: 'year',
          trialDays: 14,
          quotas: { max_seats: 25, max_items: 5000, max_storage_bytes: 5368709120, max_ai_tokens_monthly: 250000 },
        },
      ])
      .onConflictDoNothing({ target: schema.billingPlans.code });

    for (const p of PERSONAS) {
      await db
        .insert(schema.users)
        .values({
          id: p.id,
          email: p.email,
          emailVerifiedAt: new Date(),
          passwordHash,
          displayName: p.displayName,
          locale: 'en',
          timezone: 'UTC',
          regionalPrefs: { unit_system: 'metric', clock: '24h', week_start: 'mon', currency: 'USD' },
          isGuest: false,
          isSystemAdmin: p.isSystemAdmin,
        })
        .onConflictDoNothing({ target: schema.users.email });
    }

    for (const w of WORKSPACES) {
      await db
        .insert(schema.workspaces)
        .values({
          id: w.id,
          slug: w.slug,
          name: w.name,
          description: w.description,
          isPublicHub: w.isPublicHub,
          ownerUserId: w.ownerUserId,
        })
        .onConflictDoNothing({ target: schema.workspaces.slug });

      await db
        .insert(schema.workspaceMembers)
        .values({
          workspaceId: w.id,
          userId: w.ownerUserId,
          role: 'owner',
        })
        .onConflictDoNothing();

      await db
        .insert(schema.workspaceSubscriptions)
        .values({
          id: w.id,
          tenantId: w.id,
          planId: w.planId,
          provider: 'local_sim',
          status: w.status,
          adFree: w.adFree,
        })
        .onConflictDoNothing({ target: schema.workspaceSubscriptions.tenantId });
    }

    await db
      .insert(schema.featureFlags)
      .values([
        { key: 'maintenance_mode', enabled: false, rolloutPct: 100 },
        { key: 'billing_enabled', enabled: false, rolloutPct: 0 },
        { key: 'ai_rag_enabled', enabled: false, rolloutPct: 0 },
        { key: 'rtc_calls_enabled', enabled: false, rolloutPct: 0 },
      ])
      .onConflictDoNothing({ target: schema.featureFlags.key });

    await db
      .insert(schema.legalDocuments)
      .values([
        {
          id: '00000000-0000-7000-8000-000000000301',
          docType: 'terms',
          version: '1.0.0',
          contentMd: '# Linzer Hub Terms of Service (v1.0.0)\nReference standalone terms for Stage 1+.',
          requiresReacceptance: false,
        },
        {
          id: '00000000-0000-7000-8000-000000000302',
          docType: 'privacy',
          version: '1.0.0',
          contentMd: '# Linzer Hub Privacy Policy (v1.0.0)\nDefault-off analytics & GDPR portability commitments.',
          requiresReacceptance: false,
        },
      ])
      .onConflictDoNothing();

    // Seed starter Stage 3 workspace items under strict PostgreSQL RLS context (ARC-006)
    const starterItems = [
      {
        id: '00000000-0000-7000-8000-000000000401',
        tenantId: WORKSPACES[0].id,
        authorId: PERSONAS[2].id,
        kind: 'doc',
        title: 'Linzer Hub Stage 3 Architecture Runbook',
        bodyMarkdown: '# Linzer Hub\n\nCollaborate with @pro and @admin. Multi-tenant RLS & hash-chained audit logs active.',
        visibility: 'public',
        status: 'open',
        tags: ['architecture', 'runbook'],
      },
      {
        id: '00000000-0000-7000-8000-000000000402',
        tenantId: WORKSPACES[0].id,
        authorId: PERSONAS[2].id,
        kind: 'task',
        title: 'Review EXIF Stripper & EICAR Quarantine Flow',
        bodyMarkdown: 'Upload images via **Attach Media** to verify EXIF stripping and BlurHash placeholders.',
        visibility: 'private',
        status: 'in_progress',
        tags: ['security', 'media'],
      },
      {
        id: '00000000-0000-7000-8000-000000000403',
        tenantId: WORKSPACES[1].id,
        authorId: PERSONAS[0].id,
        kind: 'note',
        title: 'Starter Team Onboarding Checklist',
        bodyMarkdown: 'Welcome @free! Try full-text search, saved searches, and CSV bulk import.',
        visibility: 'private',
        status: 'open',
        tags: ['onboarding'],
      },
    ];

    for (const item of starterItems) {
      await db.transaction(async (tx) => {
        await tx.execute(sql`SELECT set_config('app.current_tenant_id', ${item.tenantId}, true)`);
        await tx
          .insert(schema.items)
          .values({
            ...item,
            bodyHtmlSanitized: renderSafeMarkdown(item.bodyMarkdown),
          })
          .onConflictDoNothing();
      });
    }

    await db
      .insert(schema.itemComments)
      .values({
        id: '00000000-0000-7000-8000-000000000501',
        tenantId: WORKSPACES[0].id,
        itemId: '00000000-0000-7000-8000-000000000401',
        authorId: PERSONAS[4].id,
        bodyMarkdown: 'Looks great @pro — audit hash chain verified!',
        bodyHtmlSanitized: renderSafeMarkdown('Looks great @pro — audit hash chain verified!'),
      })
      .onConflictDoNothing();

    const auditCountRows = await db
      .select({ count: sql<number>`count(*)::int` })
      .from(schema.auditLogs);
    if (Number(auditCountRows[0]?.count ?? 0) === 0) {
      const genesisId = '00000000-0000-7000-8000-000000000601';
      const createdAt = new Date();
      const actorHash = computeActorHash(PERSONAS[4].id, process.env['AUDIT_HMAC_SECRET'] || 'linzer-ffapp-audit-hmac-dev-only');
      const rowHash = computeAuditRowHash({
        prevHash: GENESIS_AUDIT_HASH,
        id: genesisId,
        createdAtIso: createdAt.toISOString(),
        tenantId: WORKSPACES[0].id,
        actorHash,
        action: 'system.seed',
        targetType: 'workspace',
        targetId: WORKSPACES[0].id,
      });
      await db.insert(schema.auditLogs).values({
        id: genesisId,
        createdAt,
        tenantId: WORKSPACES[0].id,
        actorHash,
        action: 'system.seed',
        targetType: 'workspace',
        targetId: WORKSPACES[0].id,
        metadata: { stage: 'stage-3' },
        traceId: 'seed-genesis',
        prevHash: GENESIS_AUDIT_HASH,
        rowHash,
      });
    }

    console.log(`Seed complete: ${PERSONAS.length} personas and ${WORKSPACES.length} workspaces verified idempotently.`);
  } finally {
    await pool.end();
  }
}

void main();

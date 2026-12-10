import crypto from 'node:crypto';
import type {
  AiChatRequest,
  AiCitation,
  AiMessageDto,
  AiSettingsResponse,
  AiThreadDto,
  AiToolApprovalDto,
} from '@ffapp/contracts';
import { ForbiddenException, Inject, Injectable, NotFoundException, Optional } from '@nestjs/common';
import { and, desc, eq, isNull, sql } from 'drizzle-orm';
import type { NodePgDatabase } from 'drizzle-orm/node-postgres';
import type { BlEnv } from '../../config/env.schema';
import {
  EU_AI_ACT_ART50_NOTICE,
  buildEuAiActProvenance,
  chunkDocumentText,
  computeHybridRrfScores,
  evaluateConfidenceGate,
  vectorToPgLiteral,
} from '../../domain/ai/rag.policy';
import {
  detectPromptInjection,
  redactAiPii,
  sanitizeAiOutput,
  validateToolCallFirewall,
} from '../../domain/ai/safety.policy';
import { evaluateRbacPermission } from '../../domain/auth/rbac.policy';
import { renderSafeMarkdown } from '../../domain/items/markdown.policy';
import {
  EMBEDDING_PROVIDER,
  LLM_PROVIDER,
  SYSTEM_REPOSITORY,
  type EmbeddingProvider,
  type LlmProvider,
  type SystemRepository,
} from '../../ports';
import { AuditLogService } from '../audit/audit-log.service';
import { BL_ENV_CONFIG } from '../auth/auth.service';
import { BillingService } from '../billing/billing.service';
import type { PostgresSystemRepository } from '../db/client';
import * as schema from '../db/schema';
import type { OllamaEmbeddingAdapter, OllamaLlmAdapter } from './ollama-providers.adapter';

export interface AiStreamFrame {
  event: 'provenance' | 'token' | 'tool_approval_required' | 'citations' | 'refusal' | 'done';
  data: Record<string, unknown>;
}

@Injectable()
export class AiRagService {
  constructor(
    @Inject(SYSTEM_REPOSITORY) private readonly repo: SystemRepository,
    @Inject(LLM_PROVIDER) private readonly llm: LlmProvider,
    @Inject(EMBEDDING_PROVIDER) private readonly embedder: EmbeddingProvider,
    @Inject(AuditLogService) private readonly audit: AuditLogService,
    @Inject(BL_ENV_CONFIG) private readonly env: BlEnv,
    @Optional() @Inject(BillingService) private readonly billing?: BillingService,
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

  private async assertWorkspaceRead(userId: string, isAdmin: boolean, wid: string): Promise<void> {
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
      action: 'workspace:read',
    });
    if (!verdict.allowed) {
      throw new ForbiddenException(verdict.reason || 'Workspace membership required.');
    }
  }

  async indexItemChunks(
    tenantId: string,
    itemId: string,
    visibility: string,
    authorId: string,
    title: string,
    bodyMarkdown: string,
  ): Promise<number> {
    const chunks = chunkDocumentText(`${title}\n\n${bodyMarkdown}`);
    await this.withTenantTx(tenantId, async (tx) => {
      await tx.execute(sql`DELETE FROM document_chunks WHERE tenant_id = ${tenantId}::uuid AND item_id = ${itemId}::uuid`);
      for (let idx = 0; idx < chunks.length; idx += 1) {
        const text = chunks[idx]!;
        const vec = await this.embedder.embed(text);
        const vecLit = vectorToPgLiteral(vec);
        await tx.execute(sql`
          INSERT INTO document_chunks (id, tenant_id, item_id, visibility, author_id, chunk_index, content, embedding)
          VALUES (
            ${crypto.randomUUID()}::uuid,
            ${tenantId}::uuid,
            ${itemId}::uuid,
            ${visibility},
            ${authorId}::uuid,
            ${idx},
            ${text},
            ${vecLit}::vector
          )
        `);
      }
    });
    return chunks.length;
  }

  async reindexWorkspace(userId: string, isAdmin: boolean, wid: string): Promise<{ indexed_items: number; indexed_chunks: number }> {
    await this.assertWorkspaceRead(userId, isAdmin, wid);
    const itemsList = await this.withTenantTx(wid, async (tx) =>
      tx
        .select()
        .from(schema.items)
        .where(and(eq(schema.items.tenantId, wid), isNull(schema.items.deletedAt))),
    );
    let indexedChunks = 0;
    for (const it of itemsList) {
      indexedChunks += await this.indexItemChunks(wid, it.id, it.visibility, it.authorId, it.title, it.bodyMarkdown);
    }
    return { indexed_items: itemsList.length, indexed_chunks: indexedChunks };
  }

  async getAiSettings(userId: string, isAdmin: boolean, wid: string): Promise<AiSettingsResponse> {
    await this.assertWorkspaceRead(userId, isAdmin, wid);
    const ollama = this.llm as Partial<OllamaLlmAdapter>;
    const providerMode = ollama.getProviderMode ? ollama.getProviderMode() : 'local_sandbox';
    const embedAdapter = this.embedder as Partial<OllamaEmbeddingAdapter>;
    let aiTokensQuota = null;
    if (this.billing) {
      const ent = await this.billing.getWorkspaceEntitlement(wid, userId, isAdmin);
      aiTokensQuota = ent.meters.find((m) => m.meter_key === 'ai_tokens') ?? null;
    }

    return {
      provider_mode: providerMode,
      model: this.env.OLLAMA_CHAT_MODEL,
      embedding_model: embedAdapter.getModelName ? embedAdapter.getModelName() : this.env.OLLAMA_EMBED_MODEL,
      zero_retention: true,
      no_training: true,
      subprocessors: [
        this.env.OLLAMA_BASE_URL
          ? `Local Ollama (${this.env.OLLAMA_BASE_URL}) with deterministic sandbox fallback`
          : 'Zero-egress Local Sandbox Synthesizer + pgvector Hybrid RRF',
      ],
      eu_ai_act_art50_notice: EU_AI_ACT_ART50_NOTICE,
      min_confidence_default: this.env.AI_MIN_CONFIDENCE,
      ai_tokens_quota: aiTokensQuota,
    };
  }

  async listThreads(userId: string, isAdmin: boolean, wid: string): Promise<AiThreadDto[]> {
    await this.assertWorkspaceRead(userId, isAdmin, wid);
    const rows = await this.db
      .select()
      .from(schema.aiThreads)
      .where(and(eq(schema.aiThreads.tenantId, wid), eq(schema.aiThreads.userId, userId)))
      .orderBy(desc(schema.aiThreads.updatedAt));

    const results: AiThreadDto[] = [];
    for (const th of rows) {
      const countRes = await this.db
        .select({ count: sql<number>`count(*)::int` })
        .from(schema.aiMessages)
        .where(eq(schema.aiMessages.threadId, th.id));
      results.push({
        id: th.id,
        tenant_id: th.tenantId,
        title: th.title,
        summary_text: th.summaryText,
        message_count: countRes[0]?.count ?? 0,
        created_at: th.createdAt.toISOString(),
        updated_at: th.updatedAt.toISOString(),
      });
    }
    return results;
  }

  async getThreadMessages(userId: string, isAdmin: boolean, wid: string, tid: string): Promise<AiMessageDto[]> {
    await this.assertWorkspaceRead(userId, isAdmin, wid);
    const [thread] = await this.db
      .select()
      .from(schema.aiThreads)
      .where(and(eq(schema.aiThreads.id, tid), eq(schema.aiThreads.tenantId, wid), eq(schema.aiThreads.userId, userId)))
      .limit(1);
    if (!thread) {
      throw new NotFoundException('AI thread not found.');
    }
    const msgs = await this.db
      .select()
      .from(schema.aiMessages)
      .where(eq(schema.aiMessages.threadId, tid))
      .orderBy(schema.aiMessages.createdAt);

    return msgs.map((m) => ({
      id: m.id,
      thread_id: m.threadId,
      role: m.role as 'user' | 'assistant' | 'tool',
      content: m.content,
      citations: m.citations as unknown as AiCitation[],
      provenance: m.provenance as unknown as AiMessageDto['provenance'],
      rating: m.rating ?? null,
      tokens_in: m.tokensIn,
      tokens_out: m.tokensOut,
      created_at: m.createdAt.toISOString(),
    }));
  }

  async deleteThread(
    userId: string,
    isAdmin: boolean,
    wid: string,
    tid: string,
    traceId: string,
  ): Promise<{ deleted: true; thread_id: string }> {
    await this.assertWorkspaceRead(userId, isAdmin, wid);
    const [deleted] = await this.db
      .delete(schema.aiThreads)
      .where(and(eq(schema.aiThreads.id, tid), eq(schema.aiThreads.tenantId, wid), eq(schema.aiThreads.userId, userId)))
      .returning({ id: schema.aiThreads.id });
    if (!deleted) {
      throw new NotFoundException('AI thread not found.');
    }
    await this.audit.append({
      tenantId: wid,
      userId,
      action: 'ai.thread.deleted',
      targetType: 'ai_thread',
      targetId: tid,
      traceId,
      metadata: { zero_retention_purge: true },
    });
    return { deleted: true, thread_id: tid };
  }

  async listApprovals(userId: string, isAdmin: boolean, wid: string): Promise<AiToolApprovalDto[]> {
    await this.assertWorkspaceRead(userId, isAdmin, wid);
    const rows = await this.db
      .select()
      .from(schema.aiToolApprovals)
      .where(and(eq(schema.aiToolApprovals.tenantId, wid), eq(schema.aiToolApprovals.userId, userId)))
      .orderBy(desc(schema.aiToolApprovals.createdAt))
      .limit(20);
    return rows.map((r) => ({
      id: r.id,
      thread_id: r.threadId,
      tool_name: r.toolName,
      arguments: r.arguments,
      status: r.status as AiToolApprovalDto['status'],
      result: r.result ?? null,
      created_at: r.createdAt.toISOString(),
      decided_at: r.decidedAt ? r.decidedAt.toISOString() : null,
    }));
  }

  async decideToolApproval(
    userId: string,
    isAdmin: boolean,
    wid: string,
    approvalId: string,
    decision: 'approve' | 'reject',
    traceId: string,
  ): Promise<AiToolApprovalDto> {
    await this.assertWorkspaceRead(userId, isAdmin, wid);
    const [row] = await this.db
      .select()
      .from(schema.aiToolApprovals)
      .where(
        and(
          eq(schema.aiToolApprovals.id, approvalId),
          eq(schema.aiToolApprovals.tenantId, wid),
          eq(schema.aiToolApprovals.userId, userId),
        ),
      )
      .limit(1);
    if (!row) {
      throw new NotFoundException('Tool approval request not found.');
    }
    if (row.status !== 'pending') {
      throw new ForbiddenException(`Approval already decided (${row.status}).`);
    }

    const now = new Date();
    if (decision === 'reject') {
      const [upd] = await this.db
        .update(schema.aiToolApprovals)
        .set({ status: 'rejected', decidedAt: now })
        .where(eq(schema.aiToolApprovals.id, approvalId))
        .returning();
      await this.audit.append({
        tenantId: wid,
        userId,
        action: 'ai.tool.rejected',
        targetType: 'ai_tool_approval',
        targetId: approvalId,
        traceId,
        metadata: { tool_name: row.toolName },
      });
      return {
        id: upd!.id,
        thread_id: upd!.threadId,
        tool_name: upd!.toolName,
        arguments: upd!.arguments,
        status: 'rejected',
        result: upd!.result ?? null,
        created_at: upd!.createdAt.toISOString(),
        decided_at: now.toISOString(),
      };
    }

    const firewall = validateToolCallFirewall(
      row.toolName,
      row.arguments,
      { tenantId: wid, userId },
      1,
    );
    if (!firewall.allowed) {
      throw new ForbiddenException(firewall.reason || 'Tool firewall denied execution.');
    }

    const title = String(firewall.sanitizedArgs?.['title'] ?? 'AI Created Item').slice(0, 120);
    const bodyMd = String(firewall.sanitizedArgs?.['body_markdown'] ?? 'Created with explicit HITL approval (FR-AI-003).');
    const createdItemId = crypto.randomUUID();
    await this.withTenantTx(wid, async (tx) => {
      await tx.insert(schema.items).values({
        id: createdItemId,
        tenantId: wid,
        authorId: userId,
        kind: 'task',
        title,
        bodyMarkdown: bodyMd,
        bodyHtmlSanitized: renderSafeMarkdown(bodyMd),
        visibility: 'workspace',
        status: 'open',
        tags: ['ai-hitl'],
      });
    });
    await this.indexItemChunks(wid, createdItemId, 'workspace', userId, title, bodyMd);

    const execResult = { created_item_id: createdItemId, title };
    const [upd] = await this.db
      .update(schema.aiToolApprovals)
      .set({ status: 'executed', result: execResult, decidedAt: now })
      .where(eq(schema.aiToolApprovals.id, approvalId))
      .returning();

    await this.audit.append({
      tenantId: wid,
      userId,
      action: 'ai.tool.executed',
      targetType: 'item',
      targetId: createdItemId,
      traceId,
      metadata: { approval_id: approvalId, tool_name: row.toolName },
    });

    return {
      id: upd!.id,
      thread_id: upd!.threadId,
      tool_name: upd!.toolName,
      arguments: upd!.arguments,
      status: 'executed',
      result: execResult,
      created_at: upd!.createdAt.toISOString(),
      decided_at: now.toISOString(),
    };
  }

  async submitMessageFeedback(
    userId: string,
    isAdmin: boolean,
    wid: string,
    messageId: string,
    rating: 1 | -1,
  ): Promise<{ id: string; rating: number }> {
    await this.assertWorkspaceRead(userId, isAdmin, wid);
    const [msg] = await this.db
      .select({ id: schema.aiMessages.id, threadId: schema.aiMessages.threadId })
      .from(schema.aiMessages)
      .innerJoin(schema.aiThreads, eq(schema.aiMessages.threadId, schema.aiThreads.id))
      .where(and(eq(schema.aiMessages.id, messageId), eq(schema.aiThreads.tenantId, wid), eq(schema.aiThreads.userId, userId)))
      .limit(1);
    if (!msg) {
      throw new NotFoundException('AI message not found.');
    }
    await this.db.update(schema.aiMessages).set({ rating }).where(eq(schema.aiMessages.id, messageId));
    return { id: messageId, rating };
  }

  async executeChatTurn(
    userId: string,
    isAdmin: boolean,
    wid: string,
    input: AiChatRequest,
    traceId: string,
  ): Promise<AiStreamFrame[]> {
    await this.assertWorkspaceRead(userId, isAdmin, wid);

    if (this.billing) {
      await this.billing.enforceQuota(wid, 'ai_tokens', 25);
    }

    const ollama = this.llm as Partial<OllamaLlmAdapter>;
    const providerMode = ollama.getProviderMode ? ollama.getProviderMode() : 'local_sandbox';
    const provenance = buildEuAiActProvenance(providerMode, this.env.OLLAMA_CHAT_MODEL);
    const frames: AiStreamFrame[] = [{ event: 'provenance', data: provenance as unknown as Record<string, unknown> }];

    const cleanedPrompt = redactAiPii(input.message);
    const inj = detectPromptInjection(input.message);

    // Ensure or create persistent thread
    let threadId = input.thread_id;
    if (threadId) {
      const [existing] = await this.db
        .select()
        .from(schema.aiThreads)
        .where(and(eq(schema.aiThreads.id, threadId), eq(schema.aiThreads.tenantId, wid), eq(schema.aiThreads.userId, userId)))
        .limit(1);
      if (!existing) {
        throw new NotFoundException('AI thread not found.');
      }
    } else {
      threadId = crypto.randomUUID();
      await this.db.insert(schema.aiThreads).values({
        id: threadId,
        tenantId: wid,
        userId,
        title: cleanedPrompt.slice(0, 60),
        summaryText: null,
      });
    }

    if (inj.blocked) {
      const refusalReason = `Request blocked by AI safety firewall (${inj.reason}, NFR-SEC-015).`;
      const msgId = crypto.randomUUID();
      await this.db.insert(schema.aiMessages).values({
        id: msgId,
        threadId,
        role: 'assistant',
        content: refusalReason,
        citations: [],
        provenance: provenance as unknown as Record<string, unknown>,
        tokensIn: 10,
        tokensOut: 12,
      });
      frames.push({ event: 'refusal', data: { reason: refusalReason, code: 'PROMPT_INJECTION_BLOCKED' } });
      frames.push({ event: 'done', data: { thread_id: threadId, message_id: msgId, tokens_in: 10, tokens_out: 12 } });
      return frames;
    }

    const userMsgId = crypto.randomUUID();
    await this.db.insert(schema.aiMessages).values({
      id: userMsgId,
      threadId,
      role: 'user',
      content: cleanedPrompt,
      citations: [],
      tokensIn: Math.max(5, Math.ceil(cleanedPrompt.length / 4)),
      tokensOut: 0,
    });

    // Check explicit write tool request -> pause for HITL approval (FR-AI-003)
    const createMatch = /(?:create\s+(?:an?\s+)?(?:workspace\s+)?item|tool:create_item)\s*:?\s*(.+)/i.exec(cleanedPrompt);
    if (createMatch) {
      const proposedTitle = (createMatch[1] ?? 'AI Proposed Task').trim().slice(0, 120);
      const args = { title: proposedTitle, body_markdown: `Created from AI thread ${threadId}` };
      const fw = validateToolCallFirewall('create_workspace_item', args, { tenantId: wid, userId }, 1);
      if (!fw.allowed) {
        frames.push({ event: 'refusal', data: { reason: fw.reason } });
        frames.push({ event: 'done', data: { thread_id: threadId, message_id: userMsgId, tokens_in: 15, tokens_out: 0 } });
        return frames;
      }

      const approvalId = crypto.randomUUID();
      const [insertedAppr] = await this.db
        .insert(schema.aiToolApprovals)
        .values({
          id: approvalId,
          tenantId: wid,
          threadId,
          userId,
          toolName: 'create_workspace_item',
          arguments: fw.sanitizedArgs ?? args,
          status: 'pending',
        })
        .returning();

      const msgId = crypto.randomUUID();
      const text = `Proposed write action 'create_workspace_item' requires explicit human confirmation (FR-AI-003) for title "${proposedTitle}".`;
      await this.db.insert(schema.aiMessages).values({
        id: msgId,
        threadId,
        role: 'assistant',
        content: text,
        citations: [],
        provenance: provenance as unknown as Record<string, unknown>,
        tokensIn: 15,
        tokensOut: 20,
      });
      if (this.billing) {
        await this.billing.consumeQuota(wid, 'ai_tokens', 35, userId);
      }

      frames.push({ event: 'token', data: { text } });
      frames.push({
        event: 'tool_approval_required',
        data: {
          approval: {
            id: insertedAppr!.id,
            thread_id: insertedAppr!.threadId,
            tool_name: insertedAppr!.toolName,
            arguments: insertedAppr!.arguments,
            status: 'pending',
            result: null,
            created_at: insertedAppr!.createdAt.toISOString(),
            decided_at: null,
          },
        },
      });
      frames.push({ event: 'done', data: { thread_id: threadId, message_id: msgId, tokens_in: 15, tokens_out: 20 } });
      return frames;
    }

    // Tenant + ACL filtered hybrid pgvector HNSW + FTS retrieval (ARC-013, TEC-022)
    const queryVec = await this.embedder.embed(cleanedPrompt);
    const queryVecLit = vectorToPgLiteral(queryVec);
    const rawRows = await this.withTenantTx(wid, async (tx) => {
      const res = await tx.execute<{
        id: string;
        item_id: string;
        title: string;
        content: string;
        visibility: string;
        tenant_id: string;
        author_id: string | null;
        cosine_sim: number;
        lexical_score: number;
      }>(sql`
        SELECT
          dc.id,
          dc.item_id,
          i.title,
          dc.content,
          dc.visibility,
          dc.tenant_id,
          dc.author_id,
          (1 - (dc.embedding <=> ${queryVecLit}::vector))::float8 AS cosine_sim,
          ts_rank_cd(dc.content_tsvector, plainto_tsquery('english', ${cleanedPrompt}))::float8 AS lexical_score
        FROM document_chunks dc
        JOIN items i ON i.id = dc.item_id
        WHERE dc.tenant_id = ${wid}::uuid
          AND i.deleted_at IS NULL
          AND (dc.visibility <> 'private' OR dc.author_id = ${userId}::uuid)
        ORDER BY dc.embedding <=> ${queryVecLit}::vector ASC
        LIMIT 20
      `);
      return res.rows;
    });

    const ranked = computeHybridRrfScores(
      rawRows.map((r) => ({
        id: r.id,
        itemId: r.item_id,
        title: r.title,
        content: r.content,
        visibility: r.visibility,
        tenantId: r.tenant_id,
        authorId: r.author_id,
        cosineSim: Number(r.cosine_sim) || 0,
        lexicalScore: Number(r.lexical_score) || 0,
      })),
    );

    const minConf = input.min_confidence ?? this.env.AI_MIN_CONFIDENCE;
    const top = ranked[0];
    if (!top || !evaluateConfidenceGate(top.confidence, minConf)) {
      const reason = `Insufficient grounded evidence (top confidence ${top?.confidence.toFixed(2) ?? '0.00'} < ${minConf.toFixed(2)}). Verify workspace documents directly.`;
      const msgId = crypto.randomUUID();
      await this.db.insert(schema.aiMessages).values({
        id: msgId,
        threadId,
        role: 'assistant',
        content: reason,
        citations: [],
        provenance: provenance as unknown as Record<string, unknown>,
        tokensIn: 20,
        tokensOut: 18,
      });
      if (this.billing) {
        await this.billing.consumeQuota(wid, 'ai_tokens', 38, userId);
      }
      frames.push({ event: 'refusal', data: { reason, top_confidence: top?.confidence ?? 0, min_confidence: minConf } });
      frames.push({ event: 'done', data: { thread_id: threadId, message_id: msgId, tokens_in: 20, tokens_out: 18 } });
      return frames;
    }

    const topCitations: AiCitation[] = ranked.slice(0, 3).map((c, idx) => ({
      index: idx + 1,
      item_id: c.itemId,
      title: c.title,
      excerpt: c.content.slice(0, 180),
      score: c.confidence,
    }));

    const contextPrompt = [
      'System: Answer strictly using the authorized tenant excerpts below. Include [n] citations.',
      ...topCitations.map((c) => `[${c.index}] (${c.title}): ${c.excerpt}`),
      `User: ${cleanedPrompt}`,
    ].join('\n');

    const completion = await this.llm.complete(contextPrompt);
    const safeAnswer = sanitizeAiOutput(completion.text);
    const tokensIn = Math.max(20, Math.ceil(contextPrompt.length / 4));
    const tokensOut = Math.max(15, Math.ceil(safeAnswer.length / 4));

    const assistantMsgId = crypto.randomUUID();
    await this.db.insert(schema.aiMessages).values({
      id: assistantMsgId,
      threadId,
      role: 'assistant',
      content: safeAnswer,
      citations: topCitations as unknown as Array<Record<string, unknown>>,
      provenance: provenance as unknown as Record<string, unknown>,
      tokensIn,
      tokensOut,
    });
    await this.db
      .update(schema.aiThreads)
      .set({ summaryText: `Last topic: ${cleanedPrompt.slice(0, 80)}`, updatedAt: new Date() })
      .where(eq(schema.aiThreads.id, threadId));

    if (this.billing) {
      await this.billing.consumeQuota(wid, 'ai_tokens', tokensIn + tokensOut, userId);
    }

    console.info(
      JSON.stringify({
        event: 'ai.rag.turn',
        trace_id: traceId,
        tenant_id: wid,
        provider_mode: providerMode,
        top_confidence: top.confidence,
        citation_count: topCitations.length,
        tokens_in: tokensIn,
        tokens_out: tokensOut,
      }),
    );

    const words = safeAnswer.split(/(\s+)/);
    for (let i = 0; i < words.length; i += 6) {
      const piece = words.slice(i, i + 6).join('');
      if (piece) {
        frames.push({ event: 'token', data: { text: piece } });
      }
    }
    frames.push({ event: 'citations', data: { citations: topCitations } });
    frames.push({
      event: 'done',
      data: { thread_id: threadId, message_id: assistantMsgId, tokens_in: tokensIn, tokens_out: tokensOut },
    });
    return frames;
  }
}

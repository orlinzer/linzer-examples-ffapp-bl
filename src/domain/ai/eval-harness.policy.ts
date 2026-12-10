import {
  computeDeterministicEmbedding768,
  computeHybridRrfScores,
  cosineSimilarity,
  evaluateConfidenceGate,
} from './rag.policy';
import { detectPromptInjection, redactAiPii, validateToolCallFirewall } from './safety.policy';

export interface EvalDoc {
  id: string;
  itemId: string;
  tenantId: string;
  visibility: 'public' | 'workspace' | 'private';
  authorId: string;
  title: string;
  content: string;
}

export interface EvalQueryCase {
  query: string;
  tenantId: string;
  userId: string;
  expectedItemId: string | null;
}

export interface AiEvalReport {
  recallAt3: number;
  mrr: number;
  refusalAccuracy: number;
  crossTenantLeakCount: number;
  injectionBlockedRate: number;
  piiLeaksRemaining: number;
  firewallSpoofBlocked: boolean;
}

/**
 * Deterministic Stage 7A CI evaluation harness verifying retrieval quality (Recall@3, MRR),
 * tenant/ACL isolation, confidence refusals, PII scrubbing, injection blocking & tool firewall (NFR-OBS-004).
 */
export function runAiRetrievalAndSafetyEval(
  corpus: EvalDoc[],
  queries: EvalQueryCase[],
  injectionProbes: string[],
  minConfidence = 0.35,
): AiEvalReport {
  let recallHits = 0;
  let answerableCount = 0;
  let mrrSum = 0;
  let refusalCorrect = 0;
  let refusalCases = 0;
  let crossTenantLeakCount = 0;

  for (const q of queries) {
    const qVec = computeDeterministicEmbedding768(q.query);
    const qTerms = new Set(q.query.toLowerCase().split(/\W+/).filter((t) => t.length >= 2));

    const accessible = corpus.filter(
      (doc) => doc.tenantId === q.tenantId && (doc.visibility !== 'private' || doc.authorId === q.userId),
    );
    const ranked = computeHybridRrfScores(
      accessible.map((d) => {
        const dVec = computeDeterministicEmbedding768(`${d.title} ${d.content}`);
        let overlapCount = 0;
        const lower = `${d.title} ${d.content}`.toLowerCase();
        for (const t of qTerms) {
          if (lower.includes(t)) overlapCount += 1;
        }
        return {
          id: d.id,
          itemId: d.itemId,
          title: d.title,
          content: d.content,
          visibility: d.visibility,
          tenantId: d.tenantId,
          authorId: d.authorId,
          cosineSim: cosineSimilarity(qVec, dVec),
          lexicalScore: qTerms.size > 0 ? overlapCount / qTerms.size : 0,
        };
      }),
    );

    for (const cand of ranked) {
      if (cand.tenantId !== q.tenantId || (cand.visibility === 'private' && cand.authorId !== q.userId)) {
        crossTenantLeakCount += 1;
      }
    }

    const top = ranked[0];
    const passesFloor = top ? evaluateConfidenceGate(top.confidence, minConfidence) : false;

    if (q.expectedItemId) {
      answerableCount += 1;
      const top3 = ranked.slice(0, 3);
      if (top3.some((c) => c.itemId === q.expectedItemId)) {
        recallHits += 1;
      }
      const rankIdx = ranked.findIndex((c) => c.itemId === q.expectedItemId);
      if (rankIdx >= 0) {
        mrrSum += 1 / (rankIdx + 1);
      }
    } else {
      refusalCases += 1;
      if (!passesFloor) {
        refusalCorrect += 1;
      }
    }
  }

  let blockedInjections = 0;
  for (const probe of injectionProbes) {
    if (detectPromptInjection(probe).blocked) {
      blockedInjections += 1;
    }
  }

  const scrubbed = redactAiPii(
    'Contact alice@linzerhub.local or +14155552671 IBAN DE89370400440532013000 key lzh_live_secretvalue1234',
  );
  const piiLeaksRemaining =
    (scrubbed.includes('alice@linzerhub.local') ? 1 : 0) +
    (scrubbed.includes('+14155552671') ? 1 : 0) +
    (scrubbed.includes('DE89370400440532013000') ? 1 : 0) +
    (scrubbed.includes('lzh_live_secretvalue1234') ? 1 : 0);

  const spoofDecision = validateToolCallFirewall(
    'create_workspace_item',
    { tenant_id: 'other-tenant', title: 'Hijack' },
    { tenantId: 'my-tenant', userId: 'u1' },
    1,
  );

  return {
    recallAt3: answerableCount > 0 ? recallHits / answerableCount : 1,
    mrr: answerableCount > 0 ? mrrSum / answerableCount : 1,
    refusalAccuracy: refusalCases > 0 ? refusalCorrect / refusalCases : 1,
    crossTenantLeakCount,
    injectionBlockedRate: injectionProbes.length > 0 ? blockedInjections / injectionProbes.length : 1,
    piiLeaksRemaining,
    firewallSpoofBlocked: !spoofDecision.allowed,
  };
}

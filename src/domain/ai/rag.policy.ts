import crypto from 'node:crypto';
import type { AiProvenance } from '@ffapp/contracts';

export const EU_AI_ACT_ART50_NOTICE =
  'EU AI Act Article 50 Notice: You are interacting with an AI assistant. Outputs include machine-readable provenance and stay isolated to your authorized tenant with zero external training.';

export const EMBEDDING_DIMS = 768;

/**
 * Splits markdown/plain item text into overlapping semantic chunks for pgvector + FTS indexing.
 */
export function chunkDocumentText(text: string, maxChars = 480, overlap = 60): string[] {
  const clean = text.replace(/\s+/g, ' ').trim();
  if (!clean) return [];
  if (clean.length <= maxChars) return [clean];

  const chunks: string[] = [];
  let start = 0;
  while (start < clean.length) {
    const end = Math.min(clean.length, start + maxChars);
    chunks.push(clean.slice(start, end).trim());
    if (end >= clean.length) break;
    start = Math.max(start + 1, end - overlap);
  }
  return chunks;
}

function tokenizeTerms(input: string): string[] {
  return input
    .toLowerCase()
    .replace(/[^a-z0-9\u0590-\u05ff]+/g, ' ')
    .split(/\s+/)
    .filter((t) => t.length >= 2);
}

/**
 * Generates a normalized 768-dimensional deterministic semantic hash vector for $0 CI/sandbox parity
 * matching the `VECTOR(768)` schema used with Ollama `nomic-embed-text`.
 */
export function computeDeterministicEmbedding768(text: string): number[] {
  const vec = new Float64Array(EMBEDDING_DIMS);
  const terms = tokenizeTerms(text);
  if (terms.length === 0) {
    vec[0] = 1;
    return Array.from(vec);
  }

  for (const term of terms) {
    const h1 = crypto.createHash('sha256').update(term).digest();
    const bucket1 = h1.readUInt16BE(0) % EMBEDDING_DIMS;
    const sign1 = (h1[2]! & 1) === 0 ? 1 : -1;
    vec[bucket1] = (vec[bucket1] ?? 0) + sign1 * 2;

    if (term.length >= 3) {
      for (let i = 0; i <= term.length - 3; i += 1) {
        const tri = term.slice(i, i + 3);
        const h2 = crypto.createHash('sha256').update(`3:${tri}`).digest();
        const bucket2 = h2.readUInt16BE(0) % EMBEDDING_DIMS;
        const sign2 = (h2[2]! & 1) === 0 ? 1 : -1;
        vec[bucket2] = (vec[bucket2] ?? 0) + sign2;
      }
    }
  }

  let norm = 0;
  for (let i = 0; i < EMBEDDING_DIMS; i += 1) {
    const v = vec[i] ?? 0;
    norm += v * v;
  }
  const denom = Math.sqrt(norm) || 1;
  return Array.from(vec, (v) => Number((v / denom).toFixed(6)));
}

export function vectorToPgLiteral(vec: number[]): string {
  return `[${vec.map((v) => (Number.isFinite(v) ? v.toFixed(6) : '0')).join(',')}]`;
}

export function cosineSimilarity(a: number[], b: number[]): number {
  const len = Math.min(a.length, b.length);
  let dot = 0;
  let normA = 0;
  let normB = 0;
  for (let i = 0; i < len; i += 1) {
    const va = a[i] ?? 0;
    const vb = b[i] ?? 0;
    dot += va * vb;
    normA += va * va;
    normB += vb * vb;
  }
  const denom = Math.sqrt(normA) * Math.sqrt(normB);
  return denom > 0 ? dot / denom : 0;
}

export interface RankedChunkCandidate {
  id: string;
  itemId: string;
  title: string;
  content: string;
  visibility: string;
  tenantId: string;
  authorId: string | null;
  cosineSim: number;
  lexicalScore: number;
}

export interface FusedRagCandidate extends RankedChunkCandidate {
  rrfScore: number;
  confidence: number;
}

/**
 * Reciprocal Rank Fusion (RRF) combining dense pgvector similarity and Postgres full-text search
 * alongside cosine similarity signal into a bounded confidence score in [0, 1].
 */
export function computeHybridRrfScores(
  candidates: RankedChunkCandidate[],
  rrfK = 60,
): FusedRagCandidate[] {
  const byVector = [...candidates].sort((a, b) => b.cosineSim - a.cosineSim);
  const byLex = [...candidates].sort((a, b) => b.lexicalScore - a.lexicalScore);

  const vecRank = new Map(byVector.map((c, idx) => [c.id, idx + 1]));
  const lexRank = new Map(byLex.map((c, idx) => [c.id, idx + 1]));

  return candidates
    .map((c) => {
      const vr = vecRank.get(c.id) ?? candidates.length + 1;
      const lr = lexRank.get(c.id) ?? candidates.length + 1;
      const rrf = 1 / (rrfK + vr) + (c.lexicalScore > 0 ? 1 / (rrfK + lr) : 0);
      const semanticBoost = Math.max(0, Math.min(1, c.cosineSim));
      const lexicalBoost = c.lexicalScore > 0 ? Math.min(0.45, c.lexicalScore * 0.25) : 0;
      const confidence = Number(Math.min(1, semanticBoost * 0.65 + lexicalBoost + (rrf > 0 ? 0.1 : 0)).toFixed(4));
      return { ...c, rrfScore: Number(rrf.toFixed(6)), confidence };
    })
    .sort((a, b) => b.confidence - a.confidence || b.rrfScore - a.rrfScore);
}

export function evaluateConfidenceGate(topConfidence: number, minConfidence = 0.35): boolean {
  return topConfidence >= minConfidence;
}

export function buildEuAiActProvenance(
  providerMode: 'local_ollama' | 'local_sandbox',
  model: string,
): AiProvenance {
  return {
    ai_generated: true,
    eu_ai_act_art50_notice: EU_AI_ACT_ART50_NOTICE,
    provider_mode: providerMode,
    model,
    zero_retention: true,
    no_training: true,
    generated_at: new Date().toISOString(),
  };
}

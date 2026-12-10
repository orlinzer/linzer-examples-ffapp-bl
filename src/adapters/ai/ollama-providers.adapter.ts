import { computeDeterministicEmbedding768 } from '../../domain/ai/rag.policy';
import { CircuitBreaker, executeWithResilientRetry } from '../../domain/resilience/circuit-breaker.policy';
import type { EmbeddingProvider, LlmProvider } from '../../ports';

/**
 * Local Ollama LLM adapter protected by timeout + circuit breaker (NFR-REL-002),
 * falling back deterministically to zero-egress local grounded synthesis when Ollama profile is off.
 */
export class OllamaLlmAdapter implements LlmProvider {
  private readonly breaker = new CircuitBreaker({ failureThreshold: 5, resetTimeoutMs: 30_000 });

  constructor(
    private readonly baseUrl?: string,
    private readonly model = 'qwen2.5:1.5b',
    private readonly timeoutMs = 5000,
  ) {}

  getProviderMode(): 'local_ollama' | 'local_sandbox' {
    return this.baseUrl && this.breaker.getState() !== 'open' ? 'local_ollama' : 'local_sandbox';
  }

  getModelName(): string {
    return this.model;
  }

  async complete(prompt: string): Promise<{ text: string; model: string }> {
    if (this.baseUrl && this.breaker.getState() !== 'open') {
      try {
        const res = await executeWithResilientRetry(
          async () => {
            const r = await fetch(`${this.baseUrl!.replace(/\/$/, '')}/api/generate`, {
              method: 'POST',
              headers: { 'content-type': 'application/json' },
              signal: AbortSignal.timeout(this.timeoutMs),
              body: JSON.stringify({ model: this.model, prompt, stream: false }),
            });
            if (!r.ok) {
              throw new Error(`Ollama generate HTTP ${r.status}`);
            }
            return (await r.json()) as { response?: string };
          },
          { breaker: this.breaker, timeoutMs: this.timeoutMs, maxAttempts: 2, baseDelayMs: 50 },
        );
        if (res.response && res.response.trim().length > 0) {
          return { text: res.response.trim(), model: this.model };
        }
      } catch {
        // Fallback to deterministic local grounded synthesis below when --profile ai is inactive
      }
    }

    const lines = prompt
      .split('\n')
      .filter((l) => l.startsWith('[') && l.includes(']'))
      .slice(0, 3);
    const synthesis =
      lines.length > 0
        ? `Based on authorized workspace documents: ${lines.join(' ')}`
        : 'Unable to locate sufficient grounded context in this workspace.';
    return { text: synthesis, model: `${this.model} (local_sandbox)` };
  }
}

export class OllamaEmbeddingAdapter implements EmbeddingProvider {
  private readonly breaker = new CircuitBreaker({ failureThreshold: 5, resetTimeoutMs: 30_000 });

  constructor(
    private readonly baseUrl?: string,
    private readonly model = 'nomic-embed-text',
    private readonly timeoutMs = 5000,
  ) {}

  getModelName(): string {
    return this.model;
  }

  async embed(text: string): Promise<number[]> {
    if (this.baseUrl && this.breaker.getState() !== 'open') {
      try {
        const res = await executeWithResilientRetry(
          async () => {
            const r = await fetch(`${this.baseUrl!.replace(/\/$/, '')}/api/embeddings`, {
              method: 'POST',
              headers: { 'content-type': 'application/json' },
              signal: AbortSignal.timeout(this.timeoutMs),
              body: JSON.stringify({ model: this.model, prompt: text }),
            });
            if (!r.ok) {
              throw new Error(`Ollama embeddings HTTP ${r.status}`);
            }
            return (await r.json()) as { embedding?: number[] };
          },
          { breaker: this.breaker, timeoutMs: this.timeoutMs, maxAttempts: 2, baseDelayMs: 50 },
        );
        if (Array.isArray(res.embedding) && res.embedding.length === 768) {
          return res.embedding;
        }
      } catch {
        // Deterministic 768-dim fallback matching pgvector VECTOR(768)
      }
    }
    return computeDeterministicEmbedding768(text);
  }
}

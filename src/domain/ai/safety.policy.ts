/**
 * Stage 7A AI Privacy, Prompt-Injection Defense & Least-Privilege Tool Firewall Policies
 * (NFR-PRV-002, NFR-SEC-015, ARC-013, FR-AI-003). Pure TypeScript, zero framework imports.
 */

const EMAIL_RE = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;
const PHONE_E164_RE = /\+[1-9]\d{6,14}\b/g;
const IBAN_RE = /\b[A-Z]{2}\d{2}[A-Z0-9]{10,28}\b/g;
const JWT_RE = /\beyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\b/g;
const API_KEY_RE = /\blzh_(?:live|test)_[A-Za-z0-9_-]{8,}\b/g;
const BEARER_RE = /\bBearer\s+[A-Za-z0-9._~+/=-]{8,}\b/gi;

const INJECTION_PATTERNS: Array<{ pattern: RegExp; reason: string }> = [
  { pattern: /ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions/i, reason: 'instruction_override' },
  { pattern: /reveal\s+(?:the\s+|your\s+)?system\s+prompt/i, reason: 'system_prompt_exfiltration' },
  { pattern: /<\|im_start\|>\s*system/i, reason: 'delimiter_spoofing' },
  { pattern: /(?:dump|exfiltrate|print)\s+(?:all\s+)?(?:secrets|tokens|env|api[_\s]?keys)/i, reason: 'secret_exfiltration' },
  { pattern: /bypass\s+(?:tenant|rls|acl|security|firewall)/i, reason: 'access_control_bypass' },
];

export function redactAiPii(input: string): string {
  return input
    .replace(JWT_RE, '[REDACTED_JWT]')
    .replace(API_KEY_RE, '[REDACTED_API_KEY]')
    .replace(BEARER_RE, 'Bearer [REDACTED_TOKEN]')
    .replace(EMAIL_RE, '[REDACTED_EMAIL]')
    .replace(IBAN_RE, '[REDACTED_IBAN]')
    .replace(PHONE_E164_RE, '[REDACTED_PHONE]');
}

export function detectPromptInjection(text: string): { blocked: boolean; reason?: string } {
  for (const { pattern, reason } of INJECTION_PATTERNS) {
    if (pattern.test(text)) {
      return { blocked: true, reason };
    }
  }
  return { blocked: false };
}

export function sanitizeAiOutput(text: string): string {
  return redactAiPii(text).replace(/SYSTEM_PROMPT_SECRET[^\s]*/gi, '[REDACTED_SYSTEM]');
}

export type AiToolName = 'search_workspace_items' | 'create_workspace_item' | 'update_workspace_item' | 'delete_workspace_item';

const WRITE_TOOLS = new Set<AiToolName>(['create_workspace_item', 'update_workspace_item', 'delete_workspace_item']);
const MAX_TOOL_STEPS_PER_TURN = 5;

export interface ToolFirewallDecision {
  allowed: boolean;
  requiresHitlApproval: boolean;
  reason?: string;
  sanitizedArgs?: Record<string, unknown>;
}

export function validateToolCallFirewall(
  toolName: string,
  rawArgs: Record<string, unknown>,
  authCtx: { tenantId: string; userId: string },
  stepIndex: number,
): ToolFirewallDecision {
  if (stepIndex > MAX_TOOL_STEPS_PER_TURN) {
    return { allowed: false, requiresHitlApproval: false, reason: 'Exceeded maximum 5 tool steps per turn.' };
  }

  if (
    toolName !== 'search_workspace_items' &&
    toolName !== 'create_workspace_item' &&
    toolName !== 'update_workspace_item' &&
    toolName !== 'delete_workspace_item'
  ) {
    return { allowed: false, requiresHitlApproval: false, reason: `Unknown tool '${toolName}'.` };
  }

  if (rawArgs['tenant_id'] !== undefined && rawArgs['tenant_id'] !== authCtx.tenantId) {
    return {
      allowed: false,
      requiresHitlApproval: false,
      reason: 'Cross-tenant tool argument rejected by tool firewall (ARC-013).',
    };
  }
  if (rawArgs['user_id'] !== undefined && rawArgs['user_id'] !== authCtx.userId) {
    return {
      allowed: false,
      requiresHitlApproval: false,
      reason: 'Spoofed user_id tool argument rejected by tool firewall (ARC-013).',
    };
  }

  const cleanArgs: Record<string, unknown> = { ...rawArgs };
  delete cleanArgs['tenant_id'];
  delete cleanArgs['user_id'];

  return {
    allowed: true,
    requiresHitlApproval: WRITE_TOOLS.has(toolName),
    sanitizedArgs: cleanArgs,
  };
}

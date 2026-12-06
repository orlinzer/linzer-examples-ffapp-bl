/** Pure TypeScript Markdown renderer & strict XSS sanitizer (FR-UX-017, NFR-SEC-005). */

const DANGEROUS_TAG_BLOCK_RE = /<\s*(script|iframe|object|embed|style|svg|math|form|input|button)\b[^>]*>[\s\S]*?<\s*\/\s*\1\s*>/gi;
const DANGEROUS_SINGLE_TAG_RE = /<\s*(script|iframe|object|embed|meta|link|base)\b[^>]*\/?>/gi;
const EVENT_HANDLER_RE = /\son[a-z]+\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+)/gi;
const DANGEROUS_URI_RE = /\b(href|src)\s*=\s*(?:"\s*(?:javascript|vbscript|data)\s*:[^"]*"|'\s*(?:javascript|vbscript|data)\s*:[^']*')/gi;

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function sanitizeHtmlFragment(rawHtml: string): string {
  return rawHtml
    .replace(DANGEROUS_TAG_BLOCK_RE, '')
    .replace(DANGEROUS_SINGLE_TAG_RE, '')
    .replace(EVENT_HANDLER_RE, '')
    .replace(DANGEROUS_URI_RE, '');
}

export function extractMentions(markdown: string): string[] {
  const matches = markdown.match(/@([a-zA-Z0-9._-]{2,40})/g) ?? [];
  return [...new Set(matches.map((m) => m.slice(1).toLowerCase()))];
}

export function renderSafeMarkdown(markdown: string): string {
  // First remove active script/iframe blocks even inside raw markdown, then render safe inline/block constructs
  const preCleaned = sanitizeHtmlFragment(markdown);
  const lines = preCleaned.split(/\r?\n/);
  const renderedLines = lines.map((line) => {
    const escaped = escapeHtml(line);
    const withMentions = escaped.replace(
      /@([a-zA-Z0-9._-]{2,40})/g,
      '<span class="ff-mention" data-mention="$1">@$1</span>',
    );
    const withBoldItalic = withMentions
      .replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>')
      .replace(/`([^`]+)`/g, '<code>$1</code>');

    if (withBoldItalic.startsWith('### ')) {
      return `<h3>${withBoldItalic.slice(4)}</h3>`;
    }
    if (withBoldItalic.startsWith('## ')) {
      return `<h2>${withBoldItalic.slice(3)}</h2>`;
    }
    if (withBoldItalic.startsWith('# ')) {
      return `<h1>${withBoldItalic.slice(2)}</h1>`;
    }
    if (withBoldItalic.startsWith('- ')) {
      return `<li>${withBoldItalic.slice(2)}</li>`;
    }
    return withBoldItalic.trim() ? `<p>${withBoldItalic}</p>` : '';
  });

  return sanitizeHtmlFragment(renderedLines.filter(Boolean).join('\n'));
}

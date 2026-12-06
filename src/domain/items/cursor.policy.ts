import type { ItemKind, Visibility } from '@ffapp/contracts';

/** Cursor pagination encoding & CSV/JSON bulk-import parser (FR-UX-005, FR-UX-010). */

export interface CursorPair {
  updatedAtIso: string;
  id: string;
}

export function encodeCursor(updatedAt: Date | string, id: string): string {
  const iso = updatedAt instanceof Date ? updatedAt.toISOString() : updatedAt;
  return Buffer.from(JSON.stringify({ u: iso, i: id }), 'utf8').toString('base64url');
}

export function decodeCursor(cursor?: string): CursorPair | null {
  if (!cursor) {
    return null;
  }
  try {
    const parsed = JSON.parse(Buffer.from(cursor, 'base64url').toString('utf8')) as { u?: string; i?: string };
    if (typeof parsed.u === 'string' && typeof parsed.i === 'string') {
      return { updatedAtIso: parsed.u, id: parsed.i };
    }
    return null;
  } catch {
    return null;
  }
}

export interface ParsedImportRow {
  kind: ItemKind;
  title: string;
  body_markdown: string;
  visibility: Visibility;
}

const VALID_KINDS = new Set<ItemKind>(['doc', 'note', 'task', 'event']);
const VALID_VIS = new Set<Visibility>(['private', 'unlisted', 'followers', 'public']);

function normalizeRow(raw: Record<string, unknown>, idx: number): ParsedImportRow {
  const kindRaw = String(raw['kind'] ?? 'doc').trim().toLowerCase() as ItemKind;
  const visRaw = String(raw['visibility'] ?? 'private').trim().toLowerCase() as Visibility;
  const title = String(raw['title'] ?? '').trim();
  if (!title) {
    throw new Error(`Import row ${idx + 1} is missing a title.`);
  }
  return {
    kind: VALID_KINDS.has(kindRaw) ? kindRaw : 'doc',
    title: title.slice(0, 200),
    body_markdown: String(raw['body_markdown'] ?? '').slice(0, 50_000),
    visibility: VALID_VIS.has(visRaw) ? visRaw : 'private',
  };
}

export function parseImportPayload(format: 'csv' | 'json', payload: string): ParsedImportRow[] {
  if (format === 'json') {
    const arr = JSON.parse(payload) as unknown;
    if (!Array.isArray(arr) || arr.length === 0) {
      throw new Error('JSON import payload must be a non-empty array.');
    }
    return arr.slice(0, 100).map((item, idx) => normalizeRow(item as Record<string, unknown>, idx));
  }

  const lines = payload
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);
  if (lines.length < 2) {
    throw new Error('CSV import must include a header row and at least one item row.');
  }
  const headers = lines[0]!.split(',').map((h) => h.trim().toLowerCase());
  const rows: ParsedImportRow[] = [];
  for (let i = 1; i < Math.min(lines.length, 101); i += 1) {
    const cols = lines[i]!.split(',').map((c) => c.trim());
    const obj: Record<string, string> = {};
    headers.forEach((h, colIdx) => {
      obj[h] = cols[colIdx] ?? '';
    });
    rows.push(normalizeRow(obj, i - 1));
  }
  return rows;
}

import { describe, expect, it } from 'vitest';
import {
  computeActorHash,
  computeAuditRowHash,
  GENESIS_AUDIT_HASH,
  verifyAuditHashChain,
} from '../src/domain/audit/audit-chain.policy';
import { decodeCursor, encodeCursor, parseImportPayload } from '../src/domain/items/cursor.policy';
import { extractMentions, renderSafeMarkdown } from '../src/domain/items/markdown.policy';
import {
  computeDeterministicBlurHash,
  containsEicarSignature,
  detectMagicMime,
  stripImageMetadata,
} from '../src/domain/items/media.policy';
import { generateItemPdfBuffer } from '../src/domain/items/pdf.policy';

describe('Stage 3 BL Pure Domain Policies', () => {
  it('sanitizes XSS payloads in Markdown while rendering @mentions and headings (FR-UX-017, NFR-SEC-005)', () => {
    const html = renderSafeMarkdown('# Architecture\nHello @pro!\n<script>alert(1)</script><iframe src="javascript:evil()"></iframe>');
    expect(html).toContain('<h1>Architecture</h1>');
    expect(html).toContain('data-mention="pro"');
    expect(html.toLowerCase()).not.toContain('<script');
    expect(html.toLowerCase()).not.toContain('<iframe');
    expect(extractMentions('Ping @pro and @admin and @pro')).toEqual(['pro', 'admin']);
  });

  it('sniffs magic bytes, strips JPEG EXIF/APP1 metadata, computes BlurHash, and detects EICAR (FR-UX-003/004, NFR-PRV-005)', () => {
    const fakeExifPayload = Buffer.from('Exif\0\0GPS_LAT_32_LON_34');
    const app1Len = Buffer.alloc(2);
    app1Len.writeUInt16BE(2 + fakeExifPayload.length, 0);
    const jpegWithExif = Buffer.concat([
      Buffer.from([0xff, 0xd8]), // SOI
      Buffer.from([0xff, 0xe1]),
      app1Len,
      fakeExifPayload,
      Buffer.from([0xff, 0xda, 0x00, 0x08, 0x01, 0x02, 0x03, 0x04, 0xff, 0xd9]), // SOS + EOI
    ]);

    expect(detectMagicMime(jpegWithExif)).toBe('image/jpeg');
    const stripped = stripImageMetadata(jpegWithExif, 'image/jpeg');
    expect(stripped.stripped).toBe(true);
    expect(Buffer.from(stripped.cleanBytes).toString('utf8')).not.toContain('Exif');
    expect(computeDeterministicBlurHash(stripped.cleanBytes).length).toBeGreaterThanOrEqual(16);

    const eicar = Buffer.from('X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*');
    expect(containsEicarSignature(eicar)).toBe(true);
  });

  it('generates valid ISO-32000 PDF 1.4 bytes ending in %%EOF (FR-UX-012)', () => {
    const pdf = generateItemPdfBuffer({
      title: 'Runbook Export',
      kind: 'doc',
      visibility: 'public',
      authorName: 'Pro Persona',
      updatedAt: '2026-12-06T00:00:00.000Z',
      bodyMarkdown: '# Hello\nLine two',
    });
    const txt = pdf.toString('utf8');
    expect(txt.startsWith('%PDF-1.4\n')).toBe(true);
    expect(txt).toContain('xref\n');
    expect(txt.trimEnd().endsWith('%%EOF')).toBe(true);
  });

  it('encodes/decodes cursor pairs and parses CSV/JSON import payloads (FR-UX-005, FR-UX-010)', () => {
    const token = encodeCursor('2026-12-06T00:00:00.000Z', '00000000-0000-7000-8000-000000000401');
    expect(decodeCursor(token)).toEqual({
      updatedAtIso: '2026-12-06T00:00:00.000Z',
      id: '00000000-0000-7000-8000-000000000401',
    });
    const rows = parseImportPayload('csv', 'kind,title,body_markdown\ntask,Audit Check,Verify RLS');
    expect(rows).toHaveLength(1);
    expect(rows[0]!.title).toBe('Audit Check');
  });

  it('builds and verifies SHA-256 audit hash chains and detects tampering (FR-TEN-002)', () => {
    const actorHash = computeActorHash('u1', 'linzer-ffapp-audit-hmac-dev-only');
    const row1 = {
      id: '00000000-0000-7000-8000-000000000601',
      createdAtIso: '2026-12-06T00:00:00.000Z',
      tenantId: 't1',
      actorHash,
      action: 'workspace.created',
      targetType: 'workspace',
      targetId: 't1',
      prevHash: GENESIS_AUDIT_HASH,
      rowHash: '',
    };
    row1.rowHash = computeAuditRowHash(row1);

    const row2 = {
      id: '00000000-0000-7000-8000-000000000602',
      createdAtIso: '2026-12-06T00:01:00.000Z',
      tenantId: 't1',
      actorHash,
      action: 'item.created',
      targetType: 'item',
      targetId: 'i1',
      prevHash: row1.rowHash,
      rowHash: '',
    };
    row2.rowHash = computeAuditRowHash(row2);

    expect(verifyAuditHashChain([row1, row2])).toEqual({ valid: true, checkedRows: 2, brokenAtId: null });
    expect(verifyAuditHashChain([row1, { ...row2, action: 'tampered' }]).valid).toBe(false);
  });
});

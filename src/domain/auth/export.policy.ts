/**
 * Pure domain GDPR portability CSV serializer (RFC 4180 escaping, FR-ACCT-005).
 */
export interface GdprExportDocument {
  exported_at: string;
  user: {
    id: string;
    email: string;
    display_name: string;
    locale: string;
    timezone: string;
    is_guest: boolean;
    created_at: string;
  };
  workspaces: Array<{ id: string; slug: string; name: string; role: string }>;
  sessions: Array<{ id: string; device_name: string; ip_address: string; last_active_at: string }>;
  linked_identities: Array<{ provider: string; provider_subject: string; provider_email: string | null }>;
}

function escapeCsvCell(raw: unknown): string {
  const str = raw === null || raw === undefined ? '' : String(raw);
  if (/[",\r\n]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

export function serializeUserExportCsv(doc: GdprExportDocument): string {
  const rows: string[] = ['section,key,value'];
  const pushRow = (section: string, key: string, value: unknown) => {
    rows.push([section, key, value].map(escapeCsvCell).join(','));
  };

  pushRow('meta', 'exported_at', doc.exported_at);
  pushRow('user', 'id', doc.user.id);
  pushRow('user', 'email', doc.user.email);
  pushRow('user', 'display_name', doc.user.display_name);
  pushRow('user', 'locale', doc.user.locale);
  pushRow('user', 'timezone', doc.user.timezone);
  pushRow('user', 'is_guest', doc.user.is_guest);
  pushRow('user', 'created_at', doc.user.created_at);

  for (const ws of doc.workspaces) {
    pushRow('workspace', ws.slug, `${ws.name} (${ws.role})`);
  }
  for (const s of doc.sessions) {
    pushRow('session', s.id, `${s.device_name} | ${s.ip_address} | ${s.last_active_at}`);
  }
  for (const ident of doc.linked_identities) {
    pushRow('identity', ident.provider, `${ident.provider_subject} (${ident.provider_email ?? ''})`);
  }

  return `${rows.join('\n')}\n`;
}

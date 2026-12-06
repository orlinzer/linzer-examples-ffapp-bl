-- Stage 3 additive schema migration: Multi-tenancy, Items/Search/Trash, Collaboration,
-- Media Quarantine, Monthly Partitioned Hash-Chained Audit Logs & RLS (TEC-005 / ARC-006 / DES-DAT-003..004)

ALTER TABLE import_export_jobs ADD COLUMN IF NOT EXISTS tenant_id uuid REFERENCES workspaces(id) ON DELETE CASCADE;
ALTER TABLE import_export_jobs ADD COLUMN IF NOT EXISTS created_items int NOT NULL DEFAULT 0;

CREATE TABLE IF NOT EXISTS workspace_invites (
  id uuid PRIMARY KEY,
  workspace_id uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  email text NOT NULL,
  role text NOT NULL DEFAULT 'member',
  token_hash bytea NOT NULL UNIQUE,
  invited_by uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  expires_at timestamptz NOT NULL,
  accepted_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_workspace_invites_ws_email ON workspace_invites (workspace_id, email) WHERE accepted_at IS NULL;

CREATE TABLE IF NOT EXISTS items (
  id uuid PRIMARY KEY,
  tenant_id uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  author_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  kind text NOT NULL DEFAULT 'doc',
  title text NOT NULL,
  body_markdown text NOT NULL DEFAULT '',
  body_html_sanitized text NOT NULL DEFAULT '',
  visibility text NOT NULL DEFAULT 'private',
  status text NOT NULL DEFAULT 'open',
  tags text[] NOT NULL DEFAULT '{}'::text[],
  version int NOT NULL DEFAULT 1,
  search_vector tsvector GENERATED ALWAYS AS (
    setweight(to_tsvector('english', coalesce(title, '')), 'A') ||
    setweight(to_tsvector('english', coalesce(body_markdown, '')), 'B')
  ) STORED,
  deleted_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_items_search_vector ON items USING GIN (search_vector);
CREATE INDEX IF NOT EXISTS idx_items_tags ON items USING GIN (tags);
CREATE INDEX IF NOT EXISTS idx_items_tenant_cursor ON items (tenant_id, deleted_at, updated_at DESC, id DESC);

CREATE TABLE IF NOT EXISTS item_comments (
  id uuid PRIMARY KEY,
  tenant_id uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  item_id uuid NOT NULL REFERENCES items(id) ON DELETE CASCADE,
  parent_comment_id uuid,
  author_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  body_markdown text NOT NULL,
  body_html_sanitized text NOT NULL,
  edited_at timestamptz,
  deleted_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_item_comments_item ON item_comments (tenant_id, item_id, created_at ASC);

CREATE TABLE IF NOT EXISTS item_reactions (
  tenant_id uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  item_id uuid NOT NULL REFERENCES items(id) ON DELETE CASCADE,
  comment_id uuid NOT NULL DEFAULT '00000000-0000-0000-0000-000000000000',
  user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  emoji text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, item_id, comment_id, user_id, emoji)
);

CREATE TABLE IF NOT EXISTS item_activities (
  id uuid PRIMARY KEY,
  tenant_id uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  item_id uuid NOT NULL REFERENCES items(id) ON DELETE CASCADE,
  actor_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  action text NOT NULL,
  diff_summary jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_item_activities_item ON item_activities (tenant_id, item_id, created_at DESC);

CREATE TABLE IF NOT EXISTS media_assets (
  id uuid PRIMARY KEY,
  tenant_id uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  uploader_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  item_id uuid REFERENCES items(id) ON DELETE SET NULL,
  object_key text NOT NULL UNIQUE,
  filename text NOT NULL DEFAULT 'upload.bin',
  mime_type text NOT NULL,
  size_bytes bigint NOT NULL,
  blurhash text,
  scan_status text NOT NULL DEFAULT 'quarantined',
  exif_stripped boolean NOT NULL DEFAULT false,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_media_assets_tenant_status ON media_assets (tenant_id, scan_status);

CREATE TABLE IF NOT EXISTS saved_searches (
  id uuid PRIMARY KEY,
  tenant_id uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name text NOT NULL,
  query_params jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_saved_searches_tenant_user ON saved_searches (tenant_id, user_id);

CREATE TABLE IF NOT EXISTS user_follows (
  follower_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  followee_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (follower_id, followee_id)
);

CREATE TABLE IF NOT EXISTS audit_logs (
  id uuid NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  tenant_id uuid,
  actor_hash text NOT NULL,
  action text NOT NULL,
  target_type text NOT NULL,
  target_id text NOT NULL,
  metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
  trace_id text NOT NULL,
  prev_hash text NOT NULL,
  row_hash text NOT NULL,
  PRIMARY KEY (created_at, id)
) PARTITION BY RANGE (created_at);

DO $$
DECLARE
  m int;
  y int;
  start_date date;
  end_date date;
  part_name text;
BEGIN
  FOR y IN 2026..2027 LOOP
    FOR m IN 1..12 LOOP
      start_date := make_date(y, m, 1);
      end_date := (start_date + interval '1 month')::date;
      part_name := format('audit_logs_%s_%s', y, lpad(m::text, 2, '0'));
      EXECUTE format(
        'CREATE TABLE IF NOT EXISTS %I PARTITION OF audit_logs FOR VALUES FROM (%L) TO (%L)',
        part_name,
        start_date::timestamptz,
        end_date::timestamptz
      );
    END LOOP;
  END LOOP;
END
$$;

CREATE TABLE IF NOT EXISTS audit_logs_default PARTITION OF audit_logs DEFAULT;
CREATE INDEX IF NOT EXISTS idx_audit_logs_created ON audit_logs (created_at ASC, id ASC);

-- Least-privilege role enforcement & PostgreSQL Row-Level Security (ARC-006, FR-TEN-002, NFR-SEC-012)
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO ffapp_app;
REVOKE UPDATE, DELETE, TRUNCATE ON audit_logs FROM ffapp_app;
DO $$
DECLARE
  rec record;
BEGIN
  FOR rec IN
    SELECT relname FROM pg_class c
    JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p') AND relname LIKE 'audit_logs\_%' ESCAPE '\'
  LOOP
    EXECUTE format('REVOKE UPDATE, DELETE, TRUNCATE ON %I FROM ffapp_app', rec.relname);
  END LOOP;
END
$$;
GRANT SELECT ON ALL TABLES IN SCHEMA public TO ffapp_retention;

ALTER TABLE items ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON items;
CREATE POLICY tenant_isolation ON items
  USING (
    tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
    OR visibility = 'public'
  )
  WITH CHECK (
    tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
  );

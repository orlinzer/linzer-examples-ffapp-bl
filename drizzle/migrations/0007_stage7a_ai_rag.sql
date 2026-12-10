-- Stage 7A: AI Assistant, Tenant-Isolated RAG (pgvector HNSW + FTS) & HITL Tool Approvals (v1.1.0)

CREATE TABLE IF NOT EXISTS ai_threads (
  id uuid PRIMARY KEY,
  tenant_id uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  title text NOT NULL,
  summary_text text,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_ai_threads_tenant_user ON ai_threads (tenant_id, user_id, updated_at DESC);

CREATE TABLE IF NOT EXISTS ai_messages (
  id uuid PRIMARY KEY,
  thread_id uuid NOT NULL REFERENCES ai_threads(id) ON DELETE CASCADE,
  role text NOT NULL,
  content text NOT NULL,
  citations jsonb NOT NULL DEFAULT '[]'::jsonb,
  provenance jsonb,
  rating smallint,
  tokens_in integer NOT NULL DEFAULT 0,
  tokens_out integer NOT NULL DEFAULT 0,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_ai_messages_thread_created ON ai_messages (thread_id, created_at ASC);

CREATE TABLE IF NOT EXISTS ai_tool_approvals (
  id uuid PRIMARY KEY,
  tenant_id uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  thread_id uuid NOT NULL REFERENCES ai_threads(id) ON DELETE CASCADE,
  user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  tool_name text NOT NULL,
  arguments jsonb NOT NULL DEFAULT '{}'::jsonb,
  status text NOT NULL DEFAULT 'pending',
  result jsonb,
  created_at timestamptz NOT NULL DEFAULT now(),
  decided_at timestamptz
);
CREATE INDEX IF NOT EXISTS idx_ai_tool_approvals_tenant_status ON ai_tool_approvals (tenant_id, user_id, status, created_at DESC);

CREATE TABLE IF NOT EXISTS document_chunks (
  id uuid PRIMARY KEY,
  tenant_id uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  item_id uuid NOT NULL REFERENCES items(id) ON DELETE CASCADE,
  visibility text NOT NULL DEFAULT 'workspace',
  author_id uuid REFERENCES users(id) ON DELETE SET NULL,
  chunk_index integer NOT NULL DEFAULT 0,
  content text NOT NULL,
  content_tsvector tsvector GENERATED ALWAYS AS (to_tsvector('english', content)) STORED,
  embedding vector(768) NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_document_chunks_embedding_hnsw
  ON document_chunks USING hnsw (embedding vector_cosine_ops);
CREATE INDEX IF NOT EXISTS idx_document_chunks_fts
  ON document_chunks USING gin (content_tsvector);
CREATE INDEX IF NOT EXISTS idx_document_chunks_tenant_vis
  ON document_chunks (tenant_id, visibility, author_id);
CREATE INDEX IF NOT EXISTS idx_document_chunks_item
  ON document_chunks (item_id);

ALTER TABLE document_chunks ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON document_chunks;
CREATE POLICY tenant_isolation ON document_chunks
  USING (
    tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
    OR visibility = 'public'
  )
  WITH CHECK (
    tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
  );

GRANT SELECT, INSERT, UPDATE, DELETE ON
  ai_threads,
  ai_messages,
  ai_tool_approvals,
  document_chunks
TO ffapp_app;

GRANT SELECT, DELETE ON
  ai_threads,
  ai_messages,
  ai_tool_approvals
TO ffapp_retention;

GRANT SELECT ON document_chunks TO ffapp_retention;

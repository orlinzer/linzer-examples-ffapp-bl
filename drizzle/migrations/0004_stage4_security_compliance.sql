-- Stage 4: Security Hardening, Notifications, Compliance, Support & Operations (v0.4.0)

ALTER TABLE legal_documents
  ADD COLUMN IF NOT EXISTS effective_at timestamptz NOT NULL DEFAULT now();
ALTER TABLE legal_documents
  ADD COLUMN IF NOT EXISTS requires_reacceptance boolean NOT NULL DEFAULT false;

CREATE TABLE IF NOT EXISTS user_legal_acceptances (
  user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  document_id uuid NOT NULL REFERENCES legal_documents(id) ON DELETE CASCADE,
  accepted_at timestamptz NOT NULL DEFAULT now(),
  ip_hash text NOT NULL,
  PRIMARY KEY (user_id, document_id)
);

CREATE TABLE IF NOT EXISTS user_consents (
  id uuid PRIMARY KEY,
  user_id uuid REFERENCES users(id) ON DELETE CASCADE,
  anon_subject_id text,
  essential boolean NOT NULL DEFAULT true,
  analytics boolean NOT NULL DEFAULT false,
  replay boolean NOT NULL DEFAULT false,
  advertising boolean NOT NULL DEFAULT false,
  att_status text,
  updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_user_consents_user ON user_consents (user_id) WHERE user_id IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS uq_user_consents_anon ON user_consents (anon_subject_id) WHERE anon_subject_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS ugc_reports (
  id uuid PRIMARY KEY,
  tenant_id uuid REFERENCES workspaces(id) ON DELETE SET NULL,
  reporter_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  target_type text NOT NULL,
  target_id text NOT NULL,
  reason text NOT NULL,
  status text NOT NULL DEFAULT 'open',
  moderator_id uuid REFERENCES users(id) ON DELETE SET NULL,
  resolution_note text,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_ugc_reports_status_created ON ugc_reports (status, created_at ASC);

CREATE TABLE IF NOT EXISTS user_blocks (
  blocker_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  blocked_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (blocker_id, blocked_id)
);

CREATE TABLE IF NOT EXISTS support_tickets (
  id uuid PRIMARY KEY,
  user_id uuid REFERENCES users(id) ON DELETE SET NULL,
  email text NOT NULL,
  subject text NOT NULL,
  body text NOT NULL,
  app_version text NOT NULL DEFAULT '0.4.0',
  os_info text NOT NULL DEFAULT 'unknown',
  trace_id text NOT NULL,
  status text NOT NULL DEFAULT 'open',
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS faq_articles (
  id uuid PRIMARY KEY,
  slug text NOT NULL UNIQUE,
  locale text NOT NULL DEFAULT 'en',
  category text NOT NULL,
  title text NOT NULL,
  body_md text NOT NULL,
  search_vector tsvector GENERATED ALWAYS AS (
    to_tsvector('simple', coalesce(title, '') || ' ' || coalesce(body_md, '') || ' ' || coalesce(category, ''))
  ) STORED,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_faq_articles_search ON faq_articles USING GIN (search_vector);

CREATE TABLE IF NOT EXISTS status_incidents (
  id uuid PRIMARY KEY,
  title text NOT NULL,
  severity text NOT NULL DEFAULT 'minor',
  status text NOT NULL DEFAULT 'resolved',
  message text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS api_keys (
  id uuid PRIMARY KEY,
  tenant_id uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  created_by uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name text NOT NULL,
  prefix text NOT NULL,
  key_hash bytea NOT NULL UNIQUE,
  scopes text[] NOT NULL DEFAULT ARRAY['workspace:read']::text[],
  last_used_at timestamptz,
  expires_at timestamptz,
  revoked_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_api_keys_tenant ON api_keys (tenant_id) WHERE revoked_at IS NULL;

CREATE TABLE IF NOT EXISTS outbound_webhooks (
  id uuid PRIMARY KEY,
  tenant_id uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  url text NOT NULL,
  signing_secret_ciphertext text NOT NULL,
  events text[] NOT NULL DEFAULT ARRAY['item.created']::text[],
  is_active boolean NOT NULL DEFAULT true,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS webhook_deliveries (
  id uuid PRIMARY KEY,
  webhook_id uuid NOT NULL REFERENCES outbound_webhooks(id) ON DELETE CASCADE,
  event_id text NOT NULL,
  payload jsonb NOT NULL DEFAULT '{}'::jsonb,
  status text NOT NULL DEFAULT 'queued',
  attempt_count integer NOT NULL DEFAULT 0,
  next_retry_at timestamptz,
  response_status integer,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_webhook_deliveries_status ON webhook_deliveries (status, next_retry_at);

CREATE TABLE IF NOT EXISTS processed_webhook_events (
  provider text NOT NULL,
  event_id text NOT NULL,
  processed_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (provider, event_id)
);

CREATE TABLE IF NOT EXISTS notifications (
  id uuid PRIMARY KEY,
  user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  tenant_id uuid REFERENCES workspaces(id) ON DELETE SET NULL,
  category text NOT NULL DEFAULT 'transactional',
  title text NOT NULL,
  body text NOT NULL,
  deep_link text NOT NULL DEFAULT '/',
  read_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_notifications_user_inbox ON notifications (user_id, read_at, created_at DESC);

CREATE TABLE IF NOT EXISTS notification_preferences (
  user_id uuid PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  channel_rules jsonb NOT NULL DEFAULT '{"push":true,"email":true,"in_app":true,"sms_fallback":false}'::jsonb,
  quiet_start text,
  quiet_end text,
  timezone text NOT NULL DEFAULT 'UTC',
  marketing_unsubscribed boolean NOT NULL DEFAULT false,
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS push_tokens (
  id uuid PRIMARY KEY,
  user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  platform text NOT NULL,
  token text NOT NULL UNIQUE,
  last_seen_at timestamptz NOT NULL DEFAULT now(),
  revoked_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_push_tokens_user_active ON push_tokens (user_id) WHERE revoked_at IS NULL;

CREATE TABLE IF NOT EXISTS email_suppressions (
  email text PRIMARY KEY,
  reason text NOT NULL,
  suppressed_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS dlq_jobs (
  id uuid PRIMARY KEY,
  queue_name text NOT NULL,
  job_type text NOT NULL,
  payload jsonb NOT NULL DEFAULT '{}'::jsonb,
  error_message text NOT NULL,
  attempts integer NOT NULL DEFAULT 1,
  status text NOT NULL DEFAULT 'failed',
  created_at timestamptz NOT NULL DEFAULT now(),
  replayed_at timestamptz
);
CREATE INDEX IF NOT EXISTS idx_dlq_jobs_status ON dlq_jobs (status, created_at DESC);

-- Explicit least-privilege grants on Stage 4 operational tables only (audit_logs stays append-only)
GRANT SELECT, INSERT, UPDATE, DELETE ON
  user_legal_acceptances,
  user_consents,
  ugc_reports,
  user_blocks,
  support_tickets,
  faq_articles,
  status_incidents,
  api_keys,
  outbound_webhooks,
  webhook_deliveries,
  processed_webhook_events,
  notifications,
  notification_preferences,
  push_tokens,
  email_suppressions,
  dlq_jobs
TO ffapp_app;

GRANT SELECT ON
  user_legal_acceptances,
  user_consents,
  ugc_reports,
  user_blocks,
  support_tickets,
  faq_articles,
  status_incidents,
  api_keys,
  outbound_webhooks,
  webhook_deliveries,
  processed_webhook_events,
  notifications,
  notification_preferences,
  push_tokens,
  email_suppressions,
  dlq_jobs
TO ffapp_retention;

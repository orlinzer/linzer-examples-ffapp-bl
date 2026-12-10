-- Stage 6: Observability, Analytics, Session Replays, Force-Update Config & Retention Grants (v1.0.0)

CREATE TABLE IF NOT EXISTS analytics_events (
  id uuid PRIMARY KEY,
  tenant_id uuid REFERENCES workspaces(id) ON DELETE SET NULL,
  user_id uuid REFERENCES users(id) ON DELETE SET NULL,
  event_name text NOT NULL,
  funnel_step text,
  dwell_ms integer NOT NULL DEFAULT 0,
  properties jsonb NOT NULL DEFAULT '{}'::jsonb,
  trace_id text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_analytics_events_created ON analytics_events (created_at DESC);

CREATE TABLE IF NOT EXISTS session_replays (
  id uuid PRIMARY KEY,
  tenant_id uuid REFERENCES workspaces(id) ON DELETE SET NULL,
  user_id uuid REFERENCES users(id) ON DELETE SET NULL,
  route text NOT NULL,
  duration_ms integer NOT NULL DEFAULT 0,
  events_masked jsonb NOT NULL DEFAULT '[]'::jsonb,
  pii_scrubbed boolean NOT NULL DEFAULT true,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_session_replays_created ON session_replays (created_at DESC);

CREATE TABLE IF NOT EXISTS system_config_overrides (
  key text PRIMARY KEY,
  value jsonb NOT NULL DEFAULT '{}'::jsonb,
  updated_at timestamptz NOT NULL DEFAULT now()
);

GRANT SELECT, INSERT, UPDATE, DELETE ON
  analytics_events,
  session_replays,
  system_config_overrides
TO ffapp_app;

GRANT SELECT, DELETE ON
  sessions,
  verification_tokens,
  analytics_events,
  session_replays
TO ffapp_retention;

GRANT SELECT ON
  system_config_overrides,
  feature_flags
TO ffapp_retention;

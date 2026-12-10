-- Stage 7B: WebRTC Real-Time Rooms, Ephemeral TURN/SFU Sessions, Recording Consent & QoS Telemetry (v1.1.0)

CREATE TABLE IF NOT EXISTS rtc_rooms (
  id uuid PRIMARY KEY,
  tenant_id uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  host_user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  title text NOT NULL,
  livekit_room_name text NOT NULL UNIQUE,
  recording_active boolean NOT NULL DEFAULT false,
  transcription_active boolean NOT NULL DEFAULT false,
  started_at timestamptz NOT NULL DEFAULT now(),
  ended_at timestamptz
);
CREATE INDEX IF NOT EXISTS idx_rtc_rooms_tenant_started ON rtc_rooms (tenant_id, started_at DESC);

CREATE TABLE IF NOT EXISTS rtc_room_participants (
  room_id uuid NOT NULL REFERENCES rtc_rooms(id) ON DELETE CASCADE,
  user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  display_name text NOT NULL,
  audio_only boolean NOT NULL DEFAULT false,
  joined_at timestamptz NOT NULL DEFAULT now(),
  left_at timestamptz,
  PRIMARY KEY (room_id, user_id)
);
CREATE INDEX IF NOT EXISTS idx_rtc_participants_active ON rtc_room_participants (room_id, left_at);

CREATE TABLE IF NOT EXISTS rtc_call_consents (
  room_id uuid NOT NULL REFERENCES rtc_rooms(id) ON DELETE CASCADE,
  user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  consent_type text NOT NULL,
  granted boolean NOT NULL DEFAULT false,
  recorded_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (room_id, user_id, consent_type)
);

CREATE TABLE IF NOT EXISTS rtc_qos_samples (
  id uuid PRIMARY KEY,
  tenant_id uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  room_id uuid NOT NULL REFERENCES rtc_rooms(id) ON DELETE CASCADE,
  user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  rtt_ms integer NOT NULL DEFAULT 0,
  jitter_ms double precision NOT NULL DEFAULT 0,
  packet_loss_pct double precision NOT NULL DEFAULT 0,
  bitrate_kbps integer NOT NULL DEFAULT 0,
  active_layer text NOT NULL DEFAULT 'high',
  recommended_layer text NOT NULL DEFAULT 'high',
  ice_restart_count integer NOT NULL DEFAULT 0,
  audio_only boolean NOT NULL DEFAULT false,
  recorded_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_rtc_qos_room_recorded ON rtc_qos_samples (room_id, recorded_at DESC);

ALTER TABLE rtc_rooms ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON rtc_rooms;
CREATE POLICY tenant_isolation ON rtc_rooms
  USING (
    tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
  )
  WITH CHECK (
    tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid
  );

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ffapp_app') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON
      rtc_rooms,
      rtc_room_participants,
      rtc_call_consents,
      rtc_qos_samples
    TO ffapp_app;
  END IF;
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ffapp_retention') THEN
    GRANT SELECT, DELETE ON
      rtc_rooms,
      rtc_room_participants,
      rtc_call_consents,
      rtc_qos_samples
    TO ffapp_retention;
  END IF;
END $$;

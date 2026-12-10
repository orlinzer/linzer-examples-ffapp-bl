-- Stage 8: PostGIS Geolocation Extension & Deferred Attribution / Deep-Link Tracking (v1.2.0)

ALTER TABLE items ADD COLUMN IF NOT EXISTS geo_label text;
ALTER TABLE items ADD COLUMN IF NOT EXISTS geo_location geography(Point, 4326);
CREATE INDEX IF NOT EXISTS idx_items_geo_location ON items USING gist (geo_location);

CREATE TABLE IF NOT EXISTS deferred_attributions (
  token text PRIMARY KEY,
  workspace_id uuid REFERENCES workspaces(id) ON DELETE SET NULL,
  created_by_user_id uuid REFERENCES users(id) ON DELETE SET NULL,
  deep_link_path text NOT NULL,
  claimed_by_user_id uuid REFERENCES users(id) ON DELETE SET NULL,
  claimed_platform text,
  claimed_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_deferred_attributions_created ON deferred_attributions (created_at DESC);

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ffapp_app') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON deferred_attributions TO ffapp_app;
  END IF;
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ffapp_retention') THEN
    GRANT SELECT, DELETE ON deferred_attributions TO ffapp_retention;
  END IF;
END $$;

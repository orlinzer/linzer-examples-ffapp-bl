-- Stage 5: Monetization, Quotas, Referrals & Optional Ad-Policy Reference Flows (v0.5.0)

ALTER TABLE billing_plans
  ADD COLUMN IF NOT EXISTS provider_refs jsonb NOT NULL DEFAULT '{}'::jsonb;

ALTER TABLE workspace_subscriptions
  ADD COLUMN IF NOT EXISTS provider_sub_id text;
ALTER TABLE workspace_subscriptions
  ADD COLUMN IF NOT EXISTS trial_reminder_sent_at timestamptz;
CREATE INDEX IF NOT EXISTS idx_workspace_subs_status_grace
  ON workspace_subscriptions (status, grace_until);

CREATE TABLE IF NOT EXISTS usage_meters (
  id uuid PRIMARY KEY,
  tenant_id uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  meter_key text NOT NULL,
  period_start timestamptz NOT NULL,
  used_value bigint NOT NULL DEFAULT 0,
  limit_value bigint NOT NULL DEFAULT 0,
  warn_80_sent_at timestamptz,
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, meter_key, period_start)
);

CREATE TABLE IF NOT EXISTS promo_codes (
  code text PRIMARY KEY,
  discount_pct integer NOT NULL,
  max_redemptions integer NOT NULL DEFAULT 1000,
  redeemed_count integer NOT NULL DEFAULT 0,
  expires_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS referral_attributions (
  id uuid PRIMARY KEY,
  referrer_user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  referee_user_id uuid NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
  referral_code text NOT NULL,
  campaign text,
  reward_granted boolean NOT NULL DEFAULT true,
  attributed_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS ad_ssv_rewards (
  transaction_id text PRIMARY KEY,
  user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  reward_type text NOT NULL,
  reward_amount integer NOT NULL DEFAULT 1,
  verified_at timestamptz NOT NULL DEFAULT now()
);

GRANT SELECT, INSERT, UPDATE, DELETE ON
  usage_meters,
  promo_codes,
  referral_attributions,
  ad_ssv_rewards
TO ffapp_app;

GRANT SELECT ON
  usage_meters,
  promo_codes,
  referral_attributions,
  ad_ssv_rewards
TO ffapp_retention;

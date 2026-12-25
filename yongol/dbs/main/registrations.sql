-- @func-managed
CREATE TABLE IF NOT EXISTS tongmun.registrations (
    instance      TEXT PRIMARY KEY REFERENCES tongmun.approvals (instance),
    publish       TEXT[] NOT NULL,
    subscribe     TEXT[] NOT NULL,
    subscription_rules JSONB NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(subscription_rules)='object'),
    registered_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

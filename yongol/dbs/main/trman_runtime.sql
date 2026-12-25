-- @func-managed
-- MsgMan이 살아 있을 때만 TRMan이 새 권한을 적용한다.
CREATE TABLE IF NOT EXISTS tongmun.trman_runtime (
    singleton BOOLEAN PRIMARY KEY CHECK (singleton),
    observed_at TIMESTAMPTZ NOT NULL
);

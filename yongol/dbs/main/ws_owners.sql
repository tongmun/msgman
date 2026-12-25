-- @func-managed
-- 접속 상태가 아닌 마지막 입장 세대다. 세션이 닫혀도 세대는 되돌리지 않는다.
CREATE TABLE IF NOT EXISTS tongmun.ws_owners (
    instance TEXT PRIMARY KEY REFERENCES tongmun.approvals (instance) ON DELETE CASCADE,
    generation BIGINT NOT NULL CHECK (generation > 0)
);

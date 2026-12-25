-- @func-managed
-- 연결이 닫혀도 세대는 유지한다. 등록 증거는 승인판과 세대가 같고 임대가 살아 있을 때만 유효하다.
CREATE TABLE IF NOT EXISTS tongmun.ws_owners (
    instance TEXT PRIMARY KEY REFERENCES tongmun.approvals (instance) ON DELETE CASCADE,
    generation BIGINT NOT NULL CHECK (generation > 0),
    approved_revision TEXT, -- @nullable
    connected_at TIMESTAMPTZ, -- @nullable
    registered_until TIMESTAMPTZ -- @nullable
);

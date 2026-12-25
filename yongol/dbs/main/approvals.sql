-- 승인 목록. 살아 있는 신원인지의 기준은 이 표 하나다. https 문의 키도 여기 있다.
-- @func-managed
CREATE TABLE IF NOT EXISTS tongmun.approvals (
    instance   TEXT PRIMARY KEY,
    token_hash TEXT UNIQUE, -- @sensitive @nullable
    cert_uri   TEXT UNIQUE, -- @nullable
    cert_hash  TEXT NOT NULL DEFAULT '', -- @sensitive
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ, -- @nullable
    roleman_managed BOOLEAN NOT NULL DEFAULT false,
    publish    TEXT[] NOT NULL,
    subscribe  TEXT[] NOT NULL,
    file_limit BIGINT NOT NULL DEFAULT 41943040 CHECK (file_limit BETWEEN 0 AND 1073741824),
    owner      TEXT REFERENCES tongmun.users (id), -- @nullable
    CHECK ((token_hash IS NOT NULL) <> (cert_uri IS NOT NULL))
);

-- @func-managed
-- 로그인한 사람. 구글 계정은 (issuer, subject)로 찾는다. 이메일은 바뀔 수 있다.
CREATE TABLE IF NOT EXISTS tongmun.users (
    id         TEXT PRIMARY KEY,
    issuer     TEXT NOT NULL,
    subject    TEXT NOT NULL,
    email      TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (issuer, subject)
);

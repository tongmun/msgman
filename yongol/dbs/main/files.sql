-- 파일의 기록. 내용, 이름, 실제 경로는 두지 않는다. object는 서버가 정한 난수다.
-- owner와 message_id가 파일을 묶은 메시지다. 메시지보다 먼저 생기므로 외래 키가 없다.
-- @func-managed
CREATE TABLE IF NOT EXISTS tongmun.files (
    file       TEXT PRIMARY KEY,
    owner      TEXT NOT NULL REFERENCES tongmun.approvals (instance),
    message_id TEXT NOT NULL,
    size       BIGINT NOT NULL,
    sha256     TEXT NOT NULL,
    store      TEXT NOT NULL CHECK (store IN ('local', 's3')),
    object     TEXT NOT NULL UNIQUE,
    status     TEXT NOT NULL DEFAULT 'uploading' CHECK (status IN ('uploading', 'ready', 'removing', 'removed')),
    started_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    url_until  TIMESTAMPTZ NOT NULL,
    UNIQUE (owner, message_id, sha256)
);
CREATE INDEX IF NOT EXISTS files_kept ON tongmun.files (started_at) WHERE status <> 'removed';

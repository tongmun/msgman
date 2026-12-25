-- fingerprint는 원문을 비운 뒤에도 재발행을 견주는 소금 친 다이제스트다. cleared_at은 subject와 payload를 비운 시각이다.
-- 둘 다 NULL이면 보존 정책이 생기기 전의 메시지이고 아무것도 치우지 않는다.
-- @func-managed
CREATE TABLE IF NOT EXISTS tongmun.messages (
    publisher       TEXT NOT NULL REFERENCES tongmun.approvals (instance),
    id              TEXT NOT NULL,
    seq             BIGINT GENERATED ALWAYS AS IDENTITY UNIQUE,
    topic           TEXT NOT NULL,
    occurred_at     TEXT NOT NULL,
    subject         TEXT NOT NULL,
    payload         TEXT NOT NULL,
    kind            TEXT NOT NULL DEFAULT '' CHECK (kind IN ('','report','command')),
    recipient       TEXT NOT NULL DEFAULT '',
    accepted_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    reply_publisher TEXT, -- @nullable
    reply_id        TEXT, -- @nullable
    fingerprint     TEXT, -- @sensitive @nullable
    cleared_at      TIMESTAMPTZ, -- @nullable
    PRIMARY KEY (publisher, id),
    CHECK ((reply_publisher IS NULL) = (reply_id IS NULL))
);
CREATE INDEX IF NOT EXISTS messages_full ON tongmun.messages (accepted_at) WHERE fingerprint IS NOT NULL AND cleared_at IS NULL;
CREATE INDEX IF NOT EXISTS messages_compared ON tongmun.messages (accepted_at) WHERE fingerprint IS NOT NULL AND cleared_at IS NOT NULL;
CREATE INDEX IF NOT EXISTS messages_past ON tongmun.messages (accepted_at) WHERE fingerprint IS NULL AND cleared_at IS NOT NULL;
CREATE INDEX IF NOT EXISTS messages_reply ON tongmun.messages (reply_publisher, reply_id) WHERE reply_publisher IS NOT NULL;

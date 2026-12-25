package broker

import (
	"context"
	"encoding/json"
	"github.com/jackc/pgx/v5"
	"strings"
)

const filePrefix = "tmf1_"

const filesSchema = `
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
`

// 파일을 올린 사람, 메시지 식별자, 본문 참조가 모두 일치해야 한다.
func filesReady(ctx context.Context, tx pgx.Tx, req frame, limit int64) (bool, error) {
	var fields map[string]json.RawMessage
	if json.Unmarshal(req.Payload, &fields) != nil {
		return false, nil
	}
	var ref string
	for _, k := range []string{"file", "file_id"} {
		raw, ok := fields[k]
		if !ok {
			continue
		}
		var value string
		if json.Unmarshal(raw, &value) != nil || !strings.HasPrefix(value, filePrefix) {
			continue
		}
		if ref != "" {
			return false, nil
		}
		ref = value
		if len(ref) != len(filePrefix)+43 {
			return false, nil
		}
	}
	var ready bool
	err := tx.QueryRow(ctx, `SELECT COALESCE(bool_and(file=$3 AND status='ready' AND store='local' AND size<=$4 AND started_at>clock_timestamp()-interval '1 hour'), $3='')
 FROM tongmun.files WHERE owner=$1 AND message_id=$2 AND status IN ('ready','uploading')`, req.Publisher, req.ID, ref, limit).Scan(&ready)
	return ready, err
}

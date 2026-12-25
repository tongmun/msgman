package broker

import (
	"context"
	"github.com/jackc/pgx/v5"
)

// 원문과 파일 위치를 노출하지 않는 통문 전용 읽기 뷰. 권한은 배포자가 SELECT만 부여한다.
const fileViews = `
CREATE OR REPLACE VIEW tongmun.file_publications WITH (security_barrier=true) AS
SELECT m.publisher,m.id,m.accepted_at,
 EXISTS(SELECT 1 FROM tongmun.deliveries d WHERE d.publisher=m.publisher AND d.id=m.id
   AND d.acked_at IS NULL AND d.expired_at IS NULL) AS unacked
FROM tongmun.messages m
WHERE EXISTS(SELECT 1 FROM tongmun.files f WHERE f.owner=m.publisher AND f.message_id=m.id);
CREATE OR REPLACE VIEW tongmun.file_readers WITH (security_barrier=true) AS
SELECT m.publisher,m.id,m.accepted_at,d.instance,m.topic,
 COALESCE(m.topic=ANY(CASE WHEN a.owner IS NOT NULL AND a.token_hash IS NOT NULL THEN a.subscribe ELSE r.subscribe END),false) AS subscribed,
 d.delivered_at IS NOT NULL AS delivered,d.acked_at IS NULL AS unacked,
 m.reply_publisher IS NOT NULL AS reply,m.reply_publisher IS NOT DISTINCT FROM d.instance AS requester
FROM tongmun.messages m
JOIN tongmun.deliveries d USING (publisher,id)
JOIN tongmun.approvals a ON a.instance=d.instance
LEFT JOIN tongmun.registrations r ON r.instance=d.instance
WHERE m.cleared_at IS NULL AND d.expired_at IS NULL
 AND ` + currentLease + ` AND a.revoked_at IS NULL AND a.expires_at > statement_timestamp() AND m.topic = ANY(a.subscribe)
 AND (m.recipient='' OR m.recipient=d.instance)
 AND (m.reply_publisher IS NULL OR m.reply_publisher=d.instance)
 AND EXISTS(SELECT 1 FROM tongmun.files f WHERE f.owner=m.publisher AND f.message_id=m.id
 AND f.status='ready' AND CASE WHEN pg_input_is_valid(m.payload,'jsonb') THEN
    f.file IN (m.payload::jsonb->>'file',m.payload::jsonb->>'file_id') ELSE false END);
`

func setupFileViews(ctx context.Context, tx pgx.Tx) error {
	var ready bool
	if err := tx.QueryRow(ctx, "SELECT to_regclass('tongmun.file_publications') IS NOT NULL AND to_regclass('tongmun.file_readers') IS NOT NULL").Scan(&ready); err != nil || ready {
		return err
	}
	_, err := tx.Exec(ctx, fileViews)
	return err
}

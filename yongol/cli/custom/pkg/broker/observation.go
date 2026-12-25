package broker

import (
	"context"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	tm "github.com/tangine/tangine/go/pkg/tangine"
	"msgman/internal/tangdown/cli/services/policy"
)

// 본문·신원은 DB 밖으로 가져오지 않는다. 급증 시 최근 4096건만 보며 지연도 같은 한도로 센다.
const healthSQL = `WITH latest AS MATERIALIZED (
 SELECT accepted_at,publisher,reply_publisher,recipient FROM tongmun.messages ORDER BY seq DESC LIMIT 4096
), recent AS MATERIALIZED (
 SELECT publisher,coalesce(reply_publisher,nullif(recipient,'')) AS dest
 FROM latest WHERE accepted_at >= statement_timestamp()-interval '1 minute'
), routes AS (
 SELECT publisher,dest,count(*) AS n FROM recent
 WHERE dest IS NOT NULL AND publisher<>dest GROUP BY publisher,dest
)
SELECT (SELECT count(*) FROM (
    SELECT 1 FROM tongmun.messages m JOIN tongmun.deliveries d USING(publisher,id)
    WHERE m.cleared_at IS NULL AND m.fingerprint IS NOT NULL
      AND m.accepted_at < statement_timestamp()-interval '5 minutes'
      AND d.acked_at IS NULL AND d.expired_at IS NULL LIMIT 4096
 ) AS late),
 coalesce((SELECT max(n) FROM (SELECT count(*) n FROM recent GROUP BY publisher) p),0),
 coalesce((SELECT max(least(a.n,b.n)) FROM routes a JOIN routes b ON a.publisher=b.dest AND b.publisher=a.dest),0)`

var sendFailures atomic.Int64

type health struct{ late, failed, peak, pairs int64 }

func (h health) warn() bool {
	c := tm.NewContext()
	c.Set("health", facts{"late": h.late, "failed": h.failed, "peak": h.peak, "pairs": h.pairs})
	return holds(c, policy.CheckingBaedalJiyeon) || holds(c, policy.CheckingJeonsongJangae) || holds(c, policy.CheckingBalhaengGeupjeung) || holds(c, policy.CheckingSunhwanJinghu)
}

func observe(ctx context.Context, db *pgxpool.Pool, last *int64) {
	c, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	var h health
	if err := db.QueryRow(c, healthSQL).Scan(&h.late, &h.peak, &h.pairs); err != nil {
		if ctx.Err() == nil {
			slog.Warn("소통 집계 미확인")
		}
		return
	}
	h.failed = sendFailures.Swap(0)
	// 같은 지연 건수가 이어지면 첫 경고 이후에는 다른 신호가 있을 때만 알린다.
	check := h
	if *last == h.late {
		check.late = 0
	}
	*last = h.late
	if check.warn() {
		slog.Warn("소통 점검", "delayed", h.late, "send_failures", h.failed, "publisher_peak", h.peak, "reciprocal_min", h.pairs)
	}
}

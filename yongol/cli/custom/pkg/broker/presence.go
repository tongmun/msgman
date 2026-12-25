package broker

import (
	"context"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// 중개 프로세스 신호만으로는 개별 토문이 등록된 것으로 판정하지 않는다.
func heartbeat(ctx context.Context, db *pgxpool.Pool) {
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	failed := false
	for ctx.Err() == nil {
		q, done := context.WithTimeout(ctx, 2*time.Second)
		_, err := db.Exec(q, `INSERT INTO tongmun.trman_runtime(singleton,observed_at) VALUES(true,clock_timestamp())
      ON CONFLICT (singleton) DO UPDATE SET observed_at=clock_timestamp()`)
		done()
		if err != nil && !failed && ctx.Err() == nil {
			slog.Warn("MsgMan 가동 신호 보류")
		}
		failed = err != nil
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// registered 응답이 나간 뒤에만 갱신한다. 재기동이나 단절로 종료 통지가 없어도 6초 뒤 무효다.
func (s *session) presence(connected bool) {
	if !s.credential.direct {
		return
	}
	parent := context.Background()
	if connected {
		parent = s.ctx
	}
	ctx, done := context.WithTimeout(parent, 2*time.Second)
	defer done()
	_, err := s.db.Exec(ctx, `UPDATE tongmun.ws_owners SET registered_until=CASE WHEN $4 THEN LEAST(clock_timestamp()+interval '6 seconds',$5::timestamptz) END
 WHERE instance=$1 AND generation=$2 AND approved_revision=$3`, s.instance, s.credential.generation, s.credential.revision, connected, s.credential.until)
	if err != nil && parent.Err() == nil {
		slog.Warn("토문 연결 증거 갱신 지연")
	}
}

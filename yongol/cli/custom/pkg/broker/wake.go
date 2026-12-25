package broker

import (
	"context"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5"
)

// 발행 트랜잭션 안에서만 실행한다. 채널 이름 이외의 값은 PostgreSQL 알림에 싣지 않는다.
const deliverySignal = "NOTIFY msgman_delivery"

// 저장소 권한, 세대 및 대기 여부를 각 연결의 deliver가 다시 확인한다.
// 여러 신호가 한꺼번에 오면 한 번만 깨운다. 세션별 큐가 더 커지지는 않는다.
func wakeLocal() {
	sessions.Lock()
	defer sessions.Unlock()
	for _, s := range sessions.open {
		select {
		case s.wake <- struct{}{}:
		default:
		}
	}
}

// 한 파드에 한 연결만 LISTEN을 전담한다. 원장의 재조회는 LISTEN 상태와 무관하다.
func follow(ctx context.Context, cfg *pgx.ConnConfig) {
	retry := time.Second
	for ctx.Err() == nil {
		start := time.Now()
		listenOnce(ctx, cfg)
		if ctx.Err() != nil {
			return
		}
		if time.Since(start) > 30*time.Second {
			retry = time.Second
		}
		slog.Warn("전달 신호 연결 끊김. 원장을 계속 조회하며 다시 연결합니다", "retry", retry)
		select {
		case <-ctx.Done():
			return
		case <-time.After(retry):
		}
		retry = min(retry*2, 30*time.Second)
	}
}
func listenOnce(ctx context.Context, cfg *pgx.ConnConfig) {
	start, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	conn, err := pgx.ConnectConfig(start, cfg)
	if err != nil {
		return
	}
	defer func() {
		done, stop := context.WithTimeout(context.Background(), 2*time.Second)
		defer stop()
		_ = conn.Close(done)
	}()
	if _, err = conn.Exec(start, "LISTEN msgman_delivery"); err != nil {
		return
	}
	cancel()
	wakeLocal()
	for ctx.Err() == nil {
		n, err := conn.WaitForNotification(ctx)
		if err != nil {
			return
		}
		if n.Channel == "msgman_delivery" && n.Payload == "" {
			wakeLocal()
		}
	}
}

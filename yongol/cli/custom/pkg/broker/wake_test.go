package broker

import (
	"context"
	"testing"
	"time"
)

// 단순 신호는 배달 증거가 아니다. 커밋된 빈 신호만 연결을 깨운다.
func TestSignal(t *testing.T) {
	db := isolatedPool(t)
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	done := make(chan struct{})
	s := &session{wake: make(chan struct{}, 1)}
	sessions.Lock()
	sessions.open["signal"] = s
	sessions.Unlock()
	go func() { defer close(done); follow(ctx, db.Config().ConnConfig) }()
	defer func() {
		cancel()
		<-done
		sessions.Lock()
		delete(sessions.open, "signal")
		sessions.Unlock()
	}()
	wait := func(expected bool) {
		t.Helper()
		d := 100 * time.Millisecond
		if expected {
			d = 4 * time.Second
		}
		select {
		case <-s.wake:
			if !expected {
				t.Fatal("unexpected wakeup")
			}
		case <-time.After(d):
			if expected {
				t.Fatal("wakeup missing")
			}
		}
	}
	wait(true)
	tx, err := db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, deliverySignal); err != nil {
		t.Fatal(err)
	}
	wait(false)
	if err = tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	wait(false)
	if _, err = db.Exec(ctx, "NOTIFY msgman_delivery, 'untrusted'"); err != nil {
		t.Fatal(err)
	}
	wait(false)
	tx, err = db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, deliverySignal); err != nil {
		t.Fatal(err)
	}
	wait(false)
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	wait(true)
	// 임시 DB에서 이 시험의 LISTEN 연결만 끊어 재구독을 확인한다.
	var stopped bool
	if err = db.QueryRow(ctx, `SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE pid<>pg_backend_pid() AND datname=current_database() AND query='LISTEN msgman_delivery'`).Scan(&stopped); err != nil || !stopped {
		t.Fatalf("listener stop: %v", err)
	}
	wait(true)
	if _, err = db.Exec(ctx, deliverySignal); err != nil {
		t.Fatal(err)
	}
	wait(true)
}

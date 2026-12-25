package broker

import (
	"context"
	"encoding/json"
	"errors"
	tm "github.com/tangine/tangine/go/pkg/tangine"
	service "github.com/tangine/tangstd/go/pkg/errors"
	"msgman/internal/async"
	"sync"
	"time"
)

var pullWaits waits

// 동시에 기다리는 조회의 상한. 하나가 0.5초마다 DB를 보고 연결과 고루틴을 붙든다.
// tongctl은 명령 하나가 조회 하나를 기다리므로 한 키로 열여섯 명령을 함께 돌릴 수 있다.
const (
	maxKeyWaits = 16
	maxWaits    = 128
)

// waits는 기다리는 조회의 수다. 이 프로세스의 것만 센다.
type waits struct {
	mu    sync.Mutex
	total int
	byKey map[string]int
}

func (w *waits) enter(name string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.total >= maxWaits || w.byKey[name] >= maxKeyWaits {
		return false
	}
	if w.byKey == nil {
		w.byKey = map[string]int{}
	}
	w.total++
	w.byKey[name]++
	return true
}

func (w *waits) leave(name string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.total--
	if w.byKey[name]--; w.byKey[name] == 0 {
		delete(w.byKey, name)
	}
}

type pullRequest struct {
	Limit   int    `json:"limit"`
	Wait    int    `json:"wait"`
	ReplyTo string `json:"reply_to_id"`
}

func parsePull(data []byte) (p pullRequest, ok bool) {
	f, obj, typed := decode(data)
	if !typed || f.Type != "pull" || f.Version != 1 || !exact(obj, []string{"type", "version", "limit", "wait"}, "reply_to_id") || json.Unmarshal(data, &p) != nil {
		return p, false
	}
	return p, p.Limit >= 1 && p.Limit <= 100 && p.Wait >= 0 && p.Wait <= 30 && (obj["reply_to_id"] == nil || valid(p.ReplyTo))
}

// Pull은 통문이 위임한 신원 한 개에 대해서만 배달 목록을 조회한다. 대기 중에는 DB 연결을 잡고 있지 않는다.
func Pull(c tm.Context, b tm.Backing) error {
	id, err := tm.Arg[string](c, b, "connection")
	if err != nil {
		return err
	}
	ctx := tm.GoContext(c)
	s := find(id)
	p, ok := parsePull(async.Frame(ctx))
	if !ok || s == nil || !s.credential.delegated || s.delegatedUsed.Swap(true) {
		return service.New(403, invalidFormat, invalidFormat)
	}
	if p.Wait > 0 {
		if !pullWaits.enter(s.instance) {
			return service.New(429, "rate_limit_exceeded", "rate_limit_exceeded")
		}
		defer pullWaits.leave(s.instance)
	}
	deadline := time.Now().Add(time.Duration(p.Wait) * time.Second)
	for {
		query, done := context.WithTimeout(ctx, 5*time.Second)
		found, active, e := backlog(query, s.db, s.instance, s.credential, p.Limit, p.ReplyTo)
		done()
		if e != nil {
			return errors.New("미확인 배달을 조회하지 못했습니다")
		}
		if !active || !s.alive() {
			return service.New(403, unauthenticated, unauthenticated)
		}
		left := time.Until(deadline)
		if len(found) > 0 || left <= 0 {
			list := make([]map[string]any, 0, len(found))
			for _, f := range found {
				v := delivery(f)
				delete(v, "occurred-at")
				delete(v, "reply-to")
				v["occurred_at"] = f.OccurredAt
				if f.ReplyTo != nil {
					v["reply_to"] = f.ReplyTo
				}
				list = append(list, v)
			}
			raw, err := encode(list)
			if err != nil {
				return errors.New("배달 목록 인코딩 실패")
			}
			return b.Set(c, "deliveries", json.RawMessage(raw))
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-s.ctx.Done():
			return s.ctx.Err()
		case <-time.After(min(left, 500*time.Millisecond)):
		}
	}
}

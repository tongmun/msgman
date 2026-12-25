package broker

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	tm "github.com/tangine/tangine/go/pkg/tangine"
	service "github.com/tangine/tangstd/go/pkg/errors"

	"msgman/internal/async"
	relay "msgman/internal/async/cli"
	"msgman/internal/tangdown/cli/services/policy"
)

// 이 파일은 wss 연결 하나의 상태다. 소켓을 열고, 읽고, 쓰고, 닫는 일은 생성된 서버가 한다.

// recheck는 열린 연결의 승인을 다시 보고, 다른 문으로 들어온 발행의 배달을 찾는 간격이다.
const recheck = 500 * time.Millisecond

const (
	invalidFormat   = "요청 형식 오류"
	unauthenticated = "인증 안 됨"
)

// WebSocket의 닫기 코드. 승인을 잃었거나 새 접속에 밀렸으면 1008, 저장소에 닿지 못해 알 수 없으면 1011이다.
const (
	policyViolation = 1008
	internalError   = 1011
)

type session struct {
	id, instance string
	credential   credential
	wake         chan struct{}
	db           *pgxpool.Pool
	ctx          context.Context // 연결이 닫히면 끝난다
	cancel       context.CancelFunc
	over         atomic.Bool // 새 접속에 밀렸거나 닫혔다. 이 뒤로는 저장소를 건드리지 않는다

	// mu는 이 연결의 저장소 작업을 하나씩 하게 한다. 아래 값도 지킨다.
	delegatedUsed   atomic.Bool
	mu              sync.Mutex
	answering       bool // 기록은 끝났고 답은 아직 나가지 않았다. 그동안은 배달하지 않는다
	registered      bool // registered를 보냈고 unregistered는 보내지 않았다
	pending         frame
	recheckPending  time.Time
	refreshPresence time.Time
	request         frame
	reply           frame
}

// sessions에는 이 서버의 열린 연결만 둔다. 계정별 소유권은 DB에서 확인한다.
var sessions = struct {
	sync.Mutex
	open map[string]*session
}{open: map[string]*session{}}

func find(id string) *session {
	sessions.Lock()
	defer sessions.Unlock()
	return sessions.open[id]
}

// begin은 새 연결에 세대를 부여한다. 이전 연결은 다음 권한 검사에서 닫힌다.
// 위임 연결은 세대를 차지하지 않으므로 열려 있는 구독 연결을 밀어내지 않는다.
func begin(db *pgxpool.Pool, c async.Client) {
	s := &session{id: c.ID, db: db, wake: make(chan struct{}, 1)}
	s.instance, _ = c.Facts["instance"].(string)
	s.credential, _ = c.Facts["credential"].(credential)
	s.ctx, s.cancel = context.WithCancel(context.Background())
	ctx, cancel := context.WithTimeout(s.ctx, 5*time.Second)
	defer cancel()
	if !s.credential.delegated {
		if err := claim(ctx, db, s.instance, &s.credential); err != nil {
			s.cancel()
			s.close(internalError, "연결 소유권을 확인하지 못했습니다")
			return
		}
	}
	sessions.Lock()
	sessions.open[s.id] = s
	sessions.Unlock()
	go s.watch()
}

func end(c async.Client) {
	sessions.Lock()
	s := sessions.open[c.ID]
	delete(sessions.open, c.ID)
	sessions.Unlock()
	if s != nil {
		s.over.Store(true)
		s.cancel()
		s.presence(false)
	}
}

func (s *session) close(code int, why string) {
	s.over.Store(true)
	relay.Hub.Close(s.id, code, why)
}

// alive는 접속할 때의 승인이 지금도 유효한지 본다. 아니면 연결을 닫는다.
func (s *session) alive() bool {
	if s.over.Load() {
		return false
	}
	now, err := s.credential.identity(s.ctx, s.db)
	if err == nil && now == s.instance {
		return true
	}
	if err != nil {
		s.close(internalError, "승인을 확인하지 못했습니다")
	} else {
		s.close(policyViolation, "승인이 유효하지 않습니다")
	}
	return false
}

func (s *session) watch() {
	tick := time.NewTicker(recheck)
	defer tick.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-s.wake:
			s.deliver()
		case <-tick.C:
			if !s.alive() {
				return
			}
			s.deliver()
			s.mu.Lock()
			if s.registered && s.credential.direct && time.Now().After(s.refreshPresence) {
				s.presence(true)
				s.refreshPresence = time.Now().Add(2 * time.Second)
			}
			s.mu.Unlock()
		}
	}
}

// receive는 요청 한 건을 판정하고 기록한다. 거절은 type이 error인 frame이다.
func (s *session) receive(ctx context.Context, data []byte) (frame, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.alive() {
		return refused(unauthenticated), nil // OnRefuse가 답 없이 닫는다
	}
	s.answering = true
	req, obj, fields := parse(data)
	// payload는 저장하고 나면 쓰지 않는다. 연결이 쥐고 있지 않게 한다.
	s.request, s.reply = req, frame{}
	s.request.Payload = nil
	s.request.SubscriptionRules = nil
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	registered := s.registered
	if s.credential.delegated {
		var err error
		if registered, err = enrolled(ctx, s.db, s.instance); err != nil {
			return frame{}, err
		}
	}
	c := tm.NewContext()
	// 생성된 서버는 앞 메시지의 답을 쓴 뒤 다음 메시지를 넘긴다.
	c.Set("connection", facts{"authenticated": true, "registered": registered, "idle": true})
	c.Set("message", facts{"text": true, "size": len(data), "json": obj, "type": req.Type, "version": req.Version, "fields": fields})
	if !holds(c, policy.CheckingYocheongBateum) {
		return refused(invalidFormat), nil
	}
	// 위임 연결은 등록을 바꾸지 못한다.
	if s.credential.delegated && req.Type != "publish" && req.Type != "ack" {
		return refused("모르는 종류"), nil
	}
	res, err := handle(ctx, s.db, s.instance, s.credential, registered, req)
	s.reply = res
	return res, err
}

func refused(code string) frame { return frame{Type: "error", Version: 1, Code: code} }

// answered는 답이 나간 뒤의 상태로 옮기고 다음 배달을 보낸다.
func (s *session) answered() {
	s.mu.Lock()
	if s.answering {
		s.answering = false
		switch s.reply.Type {
		case "registered":
			s.registered = true
			s.presence(true)
			s.refreshPresence = time.Now().Add(2 * time.Second)
			if s.pending.ID != "" && !slices.Contains(s.request.Subscribe, s.pending.Topic) {
				s.pending = frame{}
			}
		case "unregistered":
			s.registered, s.pending = false, frame{}
			s.presence(false)
		case "acked":
			if s.reply.ID == s.pending.ID && s.reply.Publisher == s.pending.Publisher {
				s.pending = frame{}
			}
		case "error":
			// 시한이 지난 배달의 확인은 거절된다. 그 배달을 붙들고 있으면 다음 것을 보내지 못한다.
			if s.request.Type == "ack" && s.request.ID == s.pending.ID && s.request.Publisher == s.pending.Publisher {
				s.pending = frame{}
			}
		}
	}
	s.mu.Unlock()
	s.deliver()
}

// deliver는 확인을 기다리는 배달이 없으면 다음 한 건을 보낸다. 위임 연결에는 보내지 않는다.
func (s *session) deliver() {
	if s.credential.delegated {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.over.Load() || s.answering || !s.registered {
		return
	}
	ctx, cancel := context.WithTimeout(s.ctx, 5*time.Second)
	defer cancel()
	if s.pending.ID != "" {
		if time.Now().Before(s.recheckPending) {
			return
		}
		waiting, err := s.waiting(ctx)
		if err != nil {
			s.close(internalError, "미확인 배달 상태를 확인하지 못했습니다")
			return
		}
		if waiting {
			s.recheckPending = time.Now().Add(recheck)
			return
		}
		s.pending = frame{}
	}
	f, err := next(ctx, s.db, s.instance, s.credential)
	if err != nil {
		s.close(internalError, "배달을 꺼내지 못했습니다")
		return
	}
	if f.ID == "" || !s.alive() {
		return
	}
	// 배달을 골라낸 직후에 세대가 바뀔 수 있다. 송신 큐에 넣을 때까지 인수와 같은 잠금을 쓴다.
	sent := false
	err = transact(ctx, s.db, func(tx pgx.Tx) error {
		acl, err := authenticate(ctx, tx, s.instance, s.credential)
		if err != nil || !acl.valid {
			return err
		}
		sent, err = relay.Hub.Send(ctx, s.id, "Deliver", delivery(f))
		return err
	})
	if err != nil || !sent {
		sendFailures.Add(1)
		s.close(internalError, "배달을 보내지 못했습니다")
		return
	}
	f.Payload = nil
	s.pending = f
	s.recheckPending = time.Now().Add(recheck)
}

// ACK 없이 세션이 살아 있어도 보존 기한이 지난 한 건에 나머지가 갇히지 않는다.
func (s *session) waiting(ctx context.Context) (bool, error) {
	var open bool
	err := s.db.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM tongmun.deliveries d JOIN tongmun.messages m USING(publisher,id)
     WHERE d.instance=$1 AND d.publisher=$2 AND d.id=$3 AND d.acked_at IS NULL AND NOT `+late("$4")+`)`,
		s.instance, s.pending.Publisher, s.pending.ID, unackedFor).Scan(&open)
	return open, err
}

func delivery(f frame) map[string]any {
	out := map[string]any{
		"publisher": f.Publisher, "id": f.ID, "topic": f.Topic,
		"occurred-at": f.OccurredAt, "subject": f.Subject, "payload": json.RawMessage(f.Payload),
	}
	if f.Kind != "" {
		out["kind"] = f.Kind
	}
	if f.Recipient != "" {
		out["recipient"] = f.Recipient
	}
	if f.ReplyTo != nil {
		out["reply-to"] = map[string]any{"publisher": f.ReplyTo.Publisher, "id": f.ReplyTo.ID}
	}
	return out
}

// refusal은 연결에 알릴 거절을 정한다. nil이면 답하지 않고 닫는다.
// 저장소 오류처럼 처리했는지 알 수 없는 것에는 답하지 않는다. 토문은 다시 붙어 같은 id로 보낸다.
func refusal(c async.Client, r async.Refusal) *async.Refusal {
	s := find(c.ID)
	if s == nil || r.Status >= 500 || !s.alive() {
		return nil
	}
	if r.Code == "" {
		r.Code = invalidFormat // 업무에 닿기 전에 서버가 거른 형식 오류
	}
	return &r
}

// Receive는 연결에서 온 요청 한 건을 처리한다. 수의 표기와 키 순서를 지키려고 맥락의 값 대신 프레임의 원문을 읽는다.
func Receive(c tm.Context, b tm.Backing) error {
	id, err := tm.Arg[string](c, b, "connection")
	if err != nil {
		return err
	}
	ctx := tm.GoContext(c)
	s, data := find(id), async.Frame(ctx)
	if s != nil && s.credential.delegated && s.delegatedUsed.Swap(true) {
		return service.New(403, invalidFormat, invalidFormat)
	}
	if s == nil || data == nil {
		return errors.New("열린 연결의 메시지가 아닙니다")
	}
	res, err := s.receive(ctx, data)
	if err != nil {
		// 원인에는 자료가 섞일 수 있어 기록에도 내지 않는다.
		return errors.New("메시지를 처리하지 못했습니다")
	}
	if res.Type == "error" {
		return service.New(403, res.Code, res.Code) // 설명은 서버의 기록에만 남는다
	}
	return set(c, b, map[string]any{"instance": res.Instance, "publisher": res.Publisher, "id": res.ID})
}
func set(c tm.Context, b tm.Backing, out map[string]any) error {
	for k, v := range out {
		if err := b.Set(c, k, v); err != nil {
			return err
		}
	}
	return nil
}

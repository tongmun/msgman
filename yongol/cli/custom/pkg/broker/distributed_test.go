package broker

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// distributed는 같은 임시 PostgreSQL을 서로 다른 연결 풀로 쓰는 두 서버를 흉내 낸다.
type distributed struct {
	t    *testing.T
	ctx  context.Context
	a, b *pgxpool.Pool
}

func newDistributed(t *testing.T) *distributed {
	t.Helper()
	a := localPool(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	b, err := pgxpool.NewWithConfig(ctx, a.Config())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(b.Close)
	for _, name := range []string{"sender", "receiver"} {
		if _, err := a.Exec(ctx, `INSERT INTO tongmun.approvals(instance,token_hash,expires_at,publish,subscribe) VALUES ($1,$2,now()+interval '1 hour','{task}','{task}')`, name, digest([]byte(name))); err != nil {
			t.Fatal(err)
		}
	}
	return &distributed{t: t, ctx: ctx, a: a, b: b}
}

// approved는 접속 승인까지만 마친, 아직 소유권이 없는 신원이다.
func (d *distributed) approved(db *pgxpool.Pool, name string) credential {
	d.t.Helper()
	cred := credential{hash: digest([]byte(name))}
	if id, err := cred.identity(d.ctx, db); err != nil || id != name {
		d.t.Fatalf("%s 접속 승인: %q (%v)", name, id, err)
	}
	return cred
}

func (d *distributed) claimed(db *pgxpool.Pool, name string) credential {
	d.t.Helper()
	cred := d.approved(db, name)
	if err := claim(d.ctx, db, name, &cred); err != nil {
		d.t.Fatalf("%s 소유권: %v", name, err)
	}
	return cred
}

// expect는 요청의 답을 본다. code가 비면 거절이 아니어야 한다.
func (d *distributed) expect(db *pgxpool.Pool, name string, cred credential, registered bool, req frame, kind, code string) {
	d.t.Helper()
	got, err := handle(d.ctx, db, name, cred, registered, req)
	if err != nil || got.Type != kind || got.Code != code {
		d.t.Fatalf("%s %s: %s %q, 기대 %s %q (%v)", name, req.Type, got.Type, got.Code, kind, code, err)
	}
}

func (d *distributed) register(db *pgxpool.Pool, name string, cred credential) {
	d.t.Helper()
	d.expect(db, name, cred, false, distributedRegistration(name, "task"), "registered", "")
}

// owner는 identity와 authenticate가 모두 want로 답하는지 본다.
func (d *distributed) owner(db *pgxpool.Pool, name string, cred credential, want bool) {
	d.t.Helper()
	id, err := cred.identity(d.ctx, db)
	if err != nil || (id == name) != want || !want && id != "" {
		d.t.Fatalf("%s 세대 %d identity: %q, 유효 기대 %v (%v)", name, cred.generation, id, want, err)
	}
	var acl approval
	err = transact(d.ctx, db, func(tx pgx.Tx) error {
		var err error
		acl, err = authenticate(d.ctx, tx, name, cred)
		return err
	})
	if err != nil || acl.valid != want {
		d.t.Fatalf("%s 세대 %d authenticate: %v, 기대 %v (%v)", name, cred.generation, acl.valid, want, err)
	}
}

func (d *distributed) next(db *pgxpool.Pool, name string, cred credential, want string) {
	d.t.Helper()
	f, err := next(d.ctx, db, name, cred)
	if err != nil || f.ID != want {
		d.t.Fatalf("%s 세대 %d 배달: %q, 기대 %q (%v)", name, cred.generation, f.ID, want, err)
	}
}

// rows는 메시지와 배달의 행 수를 본다.
func (d *distributed) rows(id string, messages, deliveries int) {
	d.t.Helper()
	var m, n int
	if err := d.a.QueryRow(d.ctx, `
		SELECT (SELECT count(*) FROM tongmun.messages WHERE publisher='sender' AND id=$1),
		       (SELECT count(*) FROM tongmun.deliveries WHERE publisher='sender' AND id=$1)`, id).Scan(&m, &n); err != nil || m != messages || n != deliveries {
		d.t.Fatalf("%s: 메시지 %d 배달 %d, 기대 %d %d (%v)", id, m, n, messages, deliveries, err)
	}
}

func distributedRegistration(name string, subscribe ...string) frame {
	return frame{Type: "register", Version: 1, Instance: name, Publish: []string{"task"}, Subscribe: append([]string{}, subscribe...)}
}

func distributedMessage(id string, n int) frame {
	return frame{Type: "publish", Version: 1, Publisher: "sender", ID: id, Subject: "sample", Topic: "task", OccurredAt: "2026-12-25T00:00:00Z",
		Kind: "command", Recipient: "receiver", Payload: json.RawMessage(fmt.Sprintf(`{"n":%d}`, n))}
}

// together는 n개의 작업을 한꺼번에 출발시키고 모두 끝날 때까지 기다린다.
func together(n int, work func(i int)) {
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			work(i)
		}(i)
	}
	close(start)
	wg.Wait()
}

type distributedAnswer struct {
	frame frame
	err   error
}

func TestDistributedClaim(t *testing.T) {
	d := newDistributed(t)
	d.expect(d.a, "sender", d.approved(d.a, "sender"), false, distributedRegistration("sender"), "error", unauthenticated)
	first := d.claimed(d.a, "sender")
	d.owner(d.a, "sender", first, true)
	d.owner(d.b, "sender", first, true)

	other := d.claimed(d.b, "receiver")
	d.owner(d.a, "sender", first, true) // 다른 이름의 소유권은 영향을 주지 않는다

	second := d.claimed(d.b, "sender")
	if second.generation == first.generation {
		t.Fatalf("세대 중복: %d", second.generation)
	}
	for _, db := range []*pgxpool.Pool{d.a, d.b} {
		d.owner(db, "sender", first, false)
		d.owner(db, "sender", second, true)
		d.owner(db, "receiver", other, true)
	}

	// 동시에 접속해도 세대는 겹치지 않고 마지막 하나만 남는다.
	creds := make([]credential, 8)
	errs := make([]error, len(creds))
	for i := range creds {
		creds[i] = d.approved(d.a, "sender")
	}
	together(len(creds), func(i int) {
		db := d.a
		if i%2 == 1 {
			db = d.b
		}
		errs[i] = claim(d.ctx, db, "sender", &creds[i])
	})
	seen := map[int64]bool{first.generation: true, second.generation: true}
	live := 0
	for i := range creds {
		if errs[i] != nil {
			t.Fatalf("동시 소유권 %d: %v", i, errs[i])
		}
		if seen[creds[i].generation] {
			t.Fatalf("세대 중복: %d", creds[i].generation)
		}
		seen[creds[i].generation] = true
		id, err := creds[i].identity(d.ctx, d.a)
		if err != nil {
			t.Fatal(err)
		}
		d.owner(d.b, "sender", creds[i], id == "sender")
		if id == "sender" {
			live++
		}
	}
	if live != 1 {
		t.Fatalf("유효한 세대 %d개, 기대 1개", live)
	}
	d.owner(d.a, "sender", second, false)
}

func TestDistributedPublishSameGeneration(t *testing.T) {
	d := newDistributed(t)
	receiver := d.claimed(d.b, "receiver")
	d.register(d.b, "receiver", receiver)
	sender := d.claimed(d.a, "sender")
	d.register(d.a, "sender", sender)

	publish := func(id string, body func(i int) int) []distributedAnswer {
		answers := make([]distributedAnswer, 16)
		together(len(answers), func(i int) {
			db := d.a
			if i%2 == 1 {
				db = d.b
			}
			answers[i].frame, answers[i].err = handle(d.ctx, db, "sender", sender, true, distributedMessage(id, body(i)))
		})
		return answers
	}

	for i, got := range publish("same", func(int) int { return 1 }) {
		if got.err != nil || got.frame.Type != "accepted" {
			t.Fatalf("같은 내용 %d: %s %q (%v)", i, got.frame.Type, got.frame.Code, got.err)
		}
	}
	d.rows("same", 1, 1)

	accepted := 0
	for i, got := range publish("conflict", func(i int) int { return i }) {
		switch {
		case got.err == nil && got.frame.Type == "accepted":
			accepted++
		case got.err != nil || got.frame.Code != "발행 내용 충돌":
			t.Fatalf("다른 내용 %d: %s %q (%v)", i, got.frame.Type, got.frame.Code, got.err)
		}
	}
	if accepted != 1 {
		t.Fatalf("다른 내용 접수 %d건, 기대 1건", accepted)
	}
	d.rows("conflict", 1, 1)
}

func TestDistributedPublishAcrossGenerations(t *testing.T) {
	d := newDistributed(t)
	receiver := d.claimed(d.b, "receiver")
	d.register(d.b, "receiver", receiver)
	old := d.claimed(d.a, "sender")
	d.register(d.a, "sender", old)

	// 이전 세대가 발행하는 동안 새 세대가 소유권을 가져가 같은 id를 발행한다.
	for round := 0; round < 10; round++ {
		id := fmt.Sprintf("takeover-%d", round)
		fresh := d.approved(d.b, "sender")
		answers := make([]distributedAnswer, 8)
		together(len(answers), func(i int) {
			got := &answers[i]
			if i > 0 {
				got.frame, got.err = handle(d.ctx, d.a, "sender", old, true, distributedMessage(id, 1))
				return
			}
			if got.err = claim(d.ctx, d.b, "sender", &fresh); got.err != nil {
				return
			}
			got.frame, got.err = handle(d.ctx, d.b, "sender", fresh, false, distributedRegistration("sender", "task"))
			if got.err == nil && got.frame.Type == "registered" {
				got.frame, got.err = handle(d.ctx, d.b, "sender", fresh, true, distributedMessage(id, 1))
			}
		})
		for i, got := range answers {
			refusedOld := i > 0 && got.frame.Type == "error" && got.frame.Code == unauthenticated
			if got.err != nil || got.frame.Type != "accepted" && !refusedOld {
				t.Fatalf("%s 발행 %d: %s %q (%v)", id, i, got.frame.Type, got.frame.Code, got.err)
			}
		}
		d.rows(id, 1, 1)
		d.owner(d.a, "sender", old, false)
		old = fresh
	}

	// 소유권 이전이 끝난 뒤에는 동시에 발행해도 최신 세대만 접수된다.
	latest := d.claimed(d.b, "sender")
	d.register(d.b, "sender", latest)
	answers := make([]distributedAnswer, 16)
	together(len(answers), func(i int) {
		if i%2 == 0 {
			answers[i].frame, answers[i].err = handle(d.ctx, d.a, "sender", old, true, distributedMessage("settled", 1))
		} else {
			answers[i].frame, answers[i].err = handle(d.ctx, d.b, "sender", latest, true, distributedMessage("settled", 1))
		}
	})
	for i, got := range answers {
		kind, code := "accepted", ""
		if i%2 == 0 {
			kind, code = "error", unauthenticated
		}
		if got.err != nil || got.frame.Type != kind || got.frame.Code != code {
			t.Fatalf("발행 %d: %s %q, 기대 %s %q (%v)", i, got.frame.Type, got.frame.Code, kind, code, got.err)
		}
	}
	d.rows("settled", 1, 1)

	d.expect(d.a, "sender", old, true, distributedMessage("stale", 1), "error", unauthenticated)
	d.rows("stale", 0, 0)
}

func TestDistributedRedelivery(t *testing.T) {
	d := newDistributed(t)
	sender := d.claimed(d.a, "sender")
	d.register(d.a, "sender", sender)
	old := d.claimed(d.a, "receiver")
	d.register(d.a, "receiver", old)
	d.expect(d.a, "sender", sender, true, distributedMessage("one", 1), "accepted", "")
	d.next(d.a, "receiver", old, "one")
	d.next(d.a, "receiver", old, "")

	ack := frame{Type: "ack", Version: 1, Publisher: "sender", ID: "one"}
	fresh := d.claimed(d.b, "receiver")
	stale := func() {
		t.Helper()
		d.expect(d.a, "receiver", old, true, ack, "error", unauthenticated)
		d.expect(d.a, "receiver", old, false, distributedRegistration("receiver"), "error", unauthenticated)
		d.next(d.a, "receiver", old, "")
	}
	state := func(want bool) {
		t.Helper()
		var acked bool
		if err := d.a.QueryRow(d.ctx, `SELECT acked_at IS NOT NULL FROM tongmun.deliveries WHERE instance='receiver' AND publisher='sender' AND id='one'`).Scan(&acked); err != nil || acked != want {
			t.Fatalf("확인 기록 %v, 기대 %v (%v)", acked, want, err)
		}
	}

	stale()
	state(false)
	d.register(d.b, "receiver", fresh)
	stale() // 이전 세대는 되살린 배달을 가져가거나 새 등록을 바꾸지 못한다
	state(false)
	var subscribed bool
	if err := d.a.QueryRow(d.ctx, `SELECT 'task' = ANY (subscribe) FROM tongmun.registrations WHERE instance='receiver'`).Scan(&subscribed); err != nil || !subscribed {
		t.Fatalf("이전 세대가 등록을 바꿨다 (%v)", err)
	}

	d.next(d.b, "receiver", fresh, "one")
	d.next(d.b, "receiver", fresh, "")
	d.expect(d.b, "receiver", fresh, true, ack, "acked", "")
	state(true)

	// 확인을 마친 배달은 다시 접속해도, 같은 id를 다시 발행해도 돌아오지 않는다.
	again := d.claimed(d.a, "receiver")
	d.register(d.a, "receiver", again)
	d.next(d.a, "receiver", again, "")
	d.expect(d.a, "sender", sender, true, distributedMessage("one", 1), "accepted", "")
	d.next(d.a, "receiver", again, "")
	d.rows("one", 1, 1)
	d.owner(d.b, "receiver", fresh, false)
}

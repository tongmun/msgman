package broker

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

func TestRoutingFormat(t *testing.T) {
	for _, tc := range []struct {
		args string
		ok   bool
	}{
		{"", true},
		{`,"kind":"report"`, true},
		{`,"kind":"command","recipient":"읽기"`, true},
		{`,"recipient":""`, false},
		{`,"recipient":null`, false},
		{`,"recipient":" a"`, false},
		{`,"recipient":"a","recipient":"b"`, false},
		{`,"kind":"bad"`, false},
		{`,"kind":""`, false},
		{`,"kind":"command","reply_to":{"publisher":"a","id":"1"}`, false},
		{`,"recipient":"b","reply_to":{"publisher":"a","id":"1"}`, false},
		{`,"recipient":"a","reply_to":{"publisher":"a","id":"1"}`, true},
	} {
		data := `{"type":"publish","version":1,"publisher":"s","id":"i","topic":"demo","subject":"ok","occurred_at":"2026-12-25T00:00:00Z","payload":{}` + tc.args + "}"
		_, _, ok := parse([]byte(data))
		if ok != tc.ok {
			t.Errorf("%s: got %v", tc.args, ok)
		}
	}
}

// 임시 디렉터리 안의 Unix 소켓만 열어 실제 사용자 DB와 분리한다.
func isolatedPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	bins, _ := filepath.Glob("/usr/lib/postgresql/*/bin")
	if len(bins) == 0 || os.Geteuid() == 0 {
		t.Skip("일반 사용자와 PostgreSQL 도구 필요")
	}
	bin := bins[len(bins)-1]
	dir := t.TempDir()
	data := filepath.Join(dir, "data")
	run := func(tool string, args ...string) {
		cmd := exec.Command(filepath.Join(bin, tool), args...)
		cmd.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C", "HOME=" + dir}
		if out, e := cmd.CombinedOutput(); e != nil {
			t.Fatalf("%s: %v %s", tool, e, out)
		}
	}
	run("initdb", "-D", data, "-U", "postgres", "-A", "trust", "-E", "UTF8", "--no-sync")
	run("pg_ctl", "-D", data, "-l", filepath.Join(dir, "log"), "-o", "-c listen_addresses='' -k "+dir, "-w", "start")
	t.Cleanup(func() { run("pg_ctl", "-D", data, "-w", "stop", "-m", "fast") })
	for _, env := range os.Environ() {
		key, _, _ := strings.Cut(env, "=")
		if strings.HasPrefix(key, "PG") {
			t.Setenv(key, "")
		}
	}
	db, err := pgxpool.New(context.Background(), "host="+dir+" user=postgres dbname=postgres sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)
	return db
}

func localPool(t *testing.T) *pgxpool.Pool {
	db := isolatedPool(t)
	if err := setup(context.Background(), db); err != nil {
		t.Fatal(err)
	}
	return db
}

func TestRoutingAndRedelivery(t *testing.T) {
	db := localPool(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	creds := map[string]credential{}
	run := func(name string, req frame, expect string) frame {
		t.Helper()
		got, err := handle(ctx, db, name, creds[name], req.Type != "register", req)
		if err != nil || got.Type != expect {
			t.Fatalf("%s %s: %s %s (%v)", name, req.Type, got.Type, got.Code, err)
		}
		return got
	}
	subscribe := func(name string, topics ...string) {
		run(name, frame{Type: "register", Version: 1, Instance: name, Publish: []string{"task", "empty"}, Subscribe: append([]string{}, topics...)}, "registered")
	}
	for _, name := range []string{"sender", "a", "b", "other"} {
		ac := credential{hash: digest([]byte(name))}
		if err := db.QueryRow(ctx, `INSERT INTO tongmun.approvals(instance,token_hash,expires_at,publish,subscribe) VALUES ($1,$2,now()+interval '1 hour','{task,empty}','{task}') RETURNING xmin::text`, name, ac.hash).Scan(&ac.revision); err != nil {
			t.Fatal(err)
		}
		if err := claim(ctx, db, name, &ac); err != nil {
			t.Fatal(err)
		}
		creds[name] = ac
		if name == "other" {
			subscribe(name)
		} else {
			subscribe(name, "task")
		}
	}
	message := func(id, kind, target string) frame {
		return frame{Type: "publish", Version: 1, Publisher: "sender", ID: id, Subject: "sample", Topic: "task", OccurredAt: "2026-12-25T00:00:00Z", Kind: kind, Recipient: target, Payload: json.RawMessage(`{"n":1}`)}
	}
	count := func(id string, n int) {
		t.Helper()
		var got int
		if err := db.QueryRow(ctx, "SELECT count(*) FROM tongmun.deliveries WHERE id=$1", id).Scan(&got); err != nil || got != n {
			t.Fatalf("%s count %d wanted %d (%v)", id, got, n, err)
		}
	}
	msg := message("one", "command", "a")
	run("sender", msg, "accepted")
	count("one", 1)
	run("sender", msg, "accepted")
	count("one", 1)
	run("sender", message("one", "command", "b"), "error")
	run("sender", message("one", "report", "a"), "error")
	takeOne := func(name, id string) frame {
		t.Helper()
		f, err := next(ctx, db, name, creds[name])
		if err != nil || f.ID != id {
			t.Fatalf("next %s: %q want %q (%v)", name, f.ID, id, err)
		}
		return f
	}
	for _, name := range []string{"sender", "b", "other"} {
		takeOne(name, "")
	}
	f := takeOne("a", "one")
	if open, err := (&session{db: db, instance: "a", pending: f}).waiting(ctx); err != nil || !open {
		t.Fatalf("missing open delivery: %v", err)
	}
	if f.Kind != "command" || f.Recipient != "a" {
		t.Fatal("routing metadata lost")
	}
	takeOne("a", "")
	subscribe("a", "task")
	takeOne("a", "one")
	reply := message("reply", "report", "sender")
	reply.ReplyTo = &ref{Publisher: "sender", ID: "one"}
	reply.Publisher = "b"
	run("b", reply, "error")
	reply.Publisher = "a"
	run("a", reply, "accepted")
	count("reply", 1)
	if got := takeOne("sender", "reply"); !sameReference(got.ReplyTo, reply.ReplyTo) {
		t.Fatal("reply reference lost")
	}
	run("a", frame{Type: "ack", Version: 1, Publisher: "sender", ID: "one"}, "acked")
	subscribe("a", "task")
	takeOne("a", "")
	empty := message("empty", "report", "")
	empty.Topic = "empty"
	run("sender", empty, "accepted")
	count("empty", 0)
	missing := message("unsubscribed", "command", "other")
	run("sender", missing, "error")
	empty.Kind = "command"
	empty.ID = "no.command"
	run("sender", empty, "error")
	missing.Kind = "report"
	run("sender", missing, "error")
	missing.Kind = "command"
	count("unsubscribed", 0)
	subscribe("other", "task")
	run("sender", missing, "accepted")
	count("unsubscribed", 1)
	subscribe("other")
	for i, kind := range []string{"", "report", "command"} {
		all := message(fmt.Sprint(i), kind, "")
		run("sender", all, "accepted")
		count(all.ID, 3)
	}
	if _, err := db.Exec(ctx, "UPDATE tongmun.approvals SET revoked_at=now() WHERE instance='b'"); err != nil {
		t.Fatal(err)
	}
	run("sender", message("after", "report", ""), "accepted")
	count("after", 2)
	var h health
	if err := db.QueryRow(ctx, healthSQL).Scan(&h.late, &h.peak, &h.pairs); err != nil || h.pairs != 1 || h.peak != 7 {
		t.Fatalf("observation %+v %v", h, err)
	}
	old := takeOne("a", "0")
	if _, err := db.Exec(ctx, "UPDATE tongmun.messages SET accepted_at=now()-interval '8 days' WHERE id='0'"); err != nil {
		t.Fatal(err)
	}
	if open, err := (&session{db: db, instance: "a", pending: old}).waiting(ctx); err != nil || open {
		t.Fatalf("still pending: %v", err)
	}
	takeOne("a", "1")
}

func TestObservation(t *testing.T) {
	if (health{failed: 1, peak: 599, pairs: 29}).warn() {
		t.Fatal("unexpected warning")
	}
	for _, h := range []health{{late: 1}, {failed: 2}, {peak: 600}, {pairs: 30}} {
		if !h.warn() {
			t.Errorf("not detected %+v", h)
		}
	}
}

func TestDatabaseWaitsForSocket(t *testing.T) {
	db := isolatedPool(t)
	path := filepath.Join(t.TempDir(), "late")
	t.Setenv("PGHOST", path)
	t.Setenv("PGDATABASE", "postgres")
	t.Setenv("PGUSER", "postgres")
	t.Setenv("PGSSLMODE", "disable")
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if p, e := database(ctx); e == nil || ctx.Err() == nil {
		if p != nil {
			p.Close()
		}
		t.Fatalf("기한 전 종료: %v", e)
	}
	ready := make(chan error, 1)
	go func() { time.Sleep(150 * time.Millisecond); ready <- os.Symlink(db.Config().ConnConfig.Host, path) }()
	ctx2, stop := context.WithTimeout(context.Background(), 6*time.Second)
	defer stop()
	p, e := database(ctx2)
	if err := <-ready; err != nil {
		t.Fatal(err)
	}
	if e != nil {
		t.Fatal(e)
	}
	defer p.Close()
	if err := p.Ping(ctx2); err != nil {
		t.Fatal(err)
	}
}

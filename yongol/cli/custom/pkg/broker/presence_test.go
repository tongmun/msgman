package broker

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"
)

// 저장소 루트에서 yongl gen yongol artifacts를 실행한 뒤 생성 백엔드에서 시험한다.
func TestTRManScopedRegistration(t *testing.T) {
	migration, err := os.ReadFile("../../../../k8s/trman.sql")
	if os.IsNotExist(err) {
		migration = []byte("BEGIN;" + registrySQL + "COMMIT;")
		err = nil
	}
	if err != nil {
		t.Fatal(err)
	}
	_, body, ok := strings.Cut(string(migration), "BEGIN;")
	if !ok || strings.TrimSpace(body) != strings.TrimSpace(registrySQL+"COMMIT;") {
		t.Fatal("설치 SQL과 내장 등록 SQL 불일치")
	}
	db := localPool(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	exec := func(q string) {
		t.Helper()
		if _, err := db.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	exec("CREATE ROLE msgman; CREATE ROLE trman; CREATE ROLE msgman_registry_owner NOLOGIN NOINHERIT")
	exec(string(migration))
	exec(string(migration))
	exec(`INSERT INTO tongmun.trman_targets(instance,max_publish,max_subscribe,expires_at) VALUES ('demo','{out}','{in}',now()+interval '1 hour')`)
	u, err := db.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer u.Release()
	if _, err = u.Exec(ctx, "SET ROLE trman"); err != nil {
		t.Fatal(err)
	}
	check := func(q string, want bool) {
		t.Helper()
		var got bool
		if err := u.QueryRow(ctx, "SELECT "+q).Scan(&got); err != nil || got != want {
			t.Fatalf("%s: got %v want %v %v", q, got, want, err)
		}
	}
	check("has_table_privilege('tongmun.approvals','UPDATE') OR has_table_privilege('tongmun.messages','SELECT') OR has_table_privilege('tongmun.trman_targets','SELECT') OR has_function_privilege('msgman','tongmun.trman_status(text,bigint)','EXECUTE')", false)
	apply := "tongmun.trman_apply('install','demo',2,'{out}','{in}',1,now()+interval '50 seconds')"
	ready := "tongmun.trman_status('demo',2)"
	check(apply, false)
	exec("INSERT INTO tongmun.trman_runtime VALUES(true,clock_timestamp())")
	check("tongmun.trman_apply('install','trman',1,'{}','{}',1,now()+interval '50 seconds')", false)
	check("tongmun.trman_apply('install','demo',2,'{else}','{}',1,now()+interval '50 seconds')", false)
	check("tongmun.trman_apply('install','demo',2,'{out}','{in}')", false)
	check("tongmun.trman_apply('install','demo',2,'{out}','{in}',1,now()-interval '1 second')", false)
	check("tongmun.trman_apply('install','demo',2,'{out}','{in}',1,now()+interval '70 seconds')", false)
	check("tongmun.trman_apply('install','demo',2,'{out}','{in}',1,NULL)", false)
	check(apply, true)
	check(apply, true)
	check("tongmun.trman_apply('install','demo',2,'{}','{}',1,now()+interval '50 seconds')", false)
	check("tongmun.trman_apply('stop','demo',1,'{}','{}')", false)
	check(ready, false)
	cert := credential{direct: true, uri: "spiffe://tongmun.com/ns/demo/sa/demo", cert: "synthetic", until: time.Now().Add(time.Minute)}
	if id, e := cert.identity(ctx, db); id != "demo" || e != nil {
		t.Fatal(id, e)
	}
	if e := claim(ctx, db, "demo", &cert); e != nil {
		t.Fatal(e)
	}
	s := &session{instance: "demo", credential: cert, ctx: ctx, db: db}
	check(ready, false)
	exec("INSERT INTO tongmun.registrations(instance,publish,subscribe) VALUES('demo','{out}','{in}')")
	check(ready, false)
	s.presence(true)
	check(ready, true)
	check("tongmun.trman_apply('install','demo',2,'{out}','{in}',2,now()+interval '55 seconds')", true)
	check("tongmun.trman_apply('install','demo',2,'{out}','{in}',1,now()+interval '60 seconds')", false)
	check("tongmun.trman_apply('install','demo',2,'{out}','{in}',2,now()+interval '30 seconds')", false)
	check(ready, true)
	if id, e := cert.identity(ctx, db); e != nil || id != "demo" {
		t.Fatal("갱신 뒤 연결", id, e)
	}
	next := cert
	next.generation = 0
	if e := claim(ctx, db, "demo", &next); e != nil {
		t.Fatal(e)
	}
	check(ready, false)
	active := &session{instance: "demo", credential: next, ctx: ctx, db: db}
	active.presence(true)
	s.presence(false)
	check(ready, true)
	exec("UPDATE tongmun.ws_owners SET registered_until=clock_timestamp()-interval '1 second'")
	check(ready, false)
	active.presence(true)
	check("tongmun.trman_apply('stop','demo',3,'{}','{}',1,now())", false)
	check("tongmun.trman_apply('stop','demo',4,'{}','{}',2,now())", false)
	check("tongmun.trman_apply('stop','demo',3,'{}','{}',2,now()-interval '66 seconds')", false)
	check("tongmun.trman_apply('stop','demo',3,'{}','{}',2,now()+interval '8 seconds')", false)
	check("tongmun.trman_apply('stop','demo',3,'{}','{}',2,now())", true)
	check("tongmun.trman_apply('stop','demo',3,'{}','{}',2,now())", false)
	check("tongmun.trman_apply('stop','demo',3,'{}','{}')", true)
	check(ready, false)
	if id, e := next.identity(ctx, db); id != "" || e != nil {
		t.Fatalf("old connection %q: %v", id, e)
	}
	check("tongmun.trman_apply('resume','demo',4,'{out}','{in}',2,now()+interval '50 seconds')", true)
	check("tongmun.trman_apply('retire','demo',5,'{}','{}')", true)
	check("tongmun.trman_apply('resume','demo',6,'{}','{}',2,now()+interval '50 seconds')", false)
}

// 같은 원장을 쓰는 두 브로커에서 기존 연결, 미확인 배달, 재등록과 새 연결을 구분한다.
func TestRoleManLeaseAcrossPools(t *testing.T) {
	d := newDistributed(t)
	d.exec("CREATE ROLE msgman;CREATE ROLE trman;CREATE ROLE msgman_registry_owner NOLOGIN NOINHERIT")
	d.exec(registrySQL)
	d.exec("INSERT INTO tongmun.trman_targets(instance,max_publish,max_subscribe,expires_at) VALUES ('worker','{task}','{task}',now()+interval '1 hour');INSERT INTO tongmun.trman_runtime VALUES(true,clock_timestamp())")
	apply := func(op string, rev, version int, scope string, want bool) {
		t.Helper()
		var ok bool
		if e := d.b.QueryRow(d.ctx, "SELECT tongmun.trman_apply($1,'worker',$2,$3::text[],$3::text[],$4,clock_timestamp()+interval '55 seconds')", op, rev, scope, version).Scan(&ok); e != nil || ok != want {
			t.Fatalf("%s %d %v %v", op, rev, ok, e)
		}
	}
	connect := func() credential {
		t.Helper()
		c := credential{direct: true, uri: "spiffe://tongmun.com/ns/worker/sa/worker", cert: "synthetic", until: time.Now().Add(time.Minute)}
		if id, err := c.identity(d.ctx, d.a); err != nil || id != "worker" {
			t.Fatal(id, err)
		}
		if err := claim(d.ctx, d.a, "worker", &c); err != nil {
			t.Fatal(err)
		}
		return c
	}
	sender := d.claimed(d.a, "sender")
	d.expect(d.a, "sender", sender, false, distributedRegistration("sender"), "registered", "")
	apply("install", 1, 1, "{task}", true)
	active := connect()
	reg := subscriptionRegistration("worker", subscriptionTask("ok"))
	d.expect(d.b, "worker", active, false, reg, "registered", "")
	publish := func(id, want string) {
		t.Helper()
		msg := subscriptionMessage(id, "command", "worker", "ok")
		code := ""
		if want == "error" {
			code = "전달 불가"
		}
		d.expect(d.a, "sender", sender, true, msg, want, code)
	}
	publish("pending", "accepted")
	d.next(d.a, "worker", active, "pending")
	publish("queued", "accepted")
	apply("install", 1, 2, "{task}", true)
	d.owner(d.b, "worker", active, true)
	d.expect(d.b, "sender", sender, true, subscriptionMessage("wrong", "command", "worker", "other"), "error", "전달 불가")
	apply("install", 1, 2, "{}", false)
	apply("update", 2, 3, "{}", true)
	d.owner(d.a, "worker", active, false)
	d.next(d.b, "worker", active, "")
	ack := frame{Type: "ack", Version: 1, Publisher: "sender", ID: "pending"}
	d.expect(d.a, "worker", active, true, ack, "error", unauthenticated)
	publish("not-allowed", "error")
	reduced := connect()
	d.expect(d.b, "worker", reduced, false, reg, "error", "발행 주제 권한 없음")
	d.expect(d.a, "worker", reduced, false, frame{Type: "register", Version: 1, Instance: "worker", Publish: []string{}, Subscribe: []string{}, SubscriptionRules: []subscriptionRule{}}, "registered", "")
	d.next(d.a, "worker", reduced, "")
	d.expect(d.b, "worker", reduced, true, ack, "error", "확인할 배달 없음")
	outgoing := subscriptionMessage("new", "report", "", "ok")
	outgoing.Publisher = "worker"
	if reply, e := handle(d.ctx, d.a, "worker", reduced, true, outgoing); e != nil || reply.Type != "error" {
		t.Fatal(reply, e)
	}
	d.exec("UPDATE tongmun.trman_targets SET valid_until=now()-interval '1 second' WHERE instance='worker'")
	d.owner(d.b, "worker", reduced, false)
	apply("update", 2, 3, "{}", true)
	d.owner(d.b, "worker", reduced, false)
	fresh := connect()
	d.owner(d.a, "worker", fresh, true)
	apply("stop", 3, 0, "{}", false)
	d.exec("DO $$BEGIN IF NOT tongmun.trman_apply('stop','worker',3,'{}','{}',0,NULL) THEN RAISE EXCEPTION '회수 실패'; END IF; END$$")
	d.owner(d.a, "worker", fresh, false)
	apply("update", 2, 4, "{task}", false)
	publish("stopped", "error")
	var n int
	if err := d.a.QueryRow(d.ctx, "SELECT count(*) FROM tongmun.deliveries WHERE instance='worker' AND acked_at IS NULL").Scan(&n); err != nil || n != 2 {
		t.Fatal(n, err)
	}
}

func TestTRManDirectedCommandsOnly(t *testing.T) {
	d := newDistributed(t)
	d.exec("UPDATE tongmun.approvals SET publish='{task.requested}' WHERE instance='sender'")
	d.exec("INSERT INTO tongmun.approvals(instance,cert_uri,expires_at,publish,subscribe,file_limit) VALUES('trman','spiffe://tongmun.com/ns/trman/sa/trman',clock_timestamp()+interval '1 hour','{}','{task.requested}',0)")
	sender := d.claimed(d.a, "sender")
	d.expect(d.a, "sender", sender, false, frame{Type: "register", Version: 1, Instance: "sender", Publish: []string{"task.requested"}, Subscribe: []string{}}, "registered", "")
	cert := credential{uri: "spiffe://tongmun.com/ns/trman/sa/trman", cert: "synthetic", until: time.Now().Add(time.Minute)}
	if id, e := cert.identity(d.ctx, d.b); e != nil || id != "" {
		t.Fatal(id, e)
	}
	cert.direct = true
	if id, e := cert.identity(d.ctx, d.b); e != nil || id != "trman" {
		t.Fatal(id, e)
	}
	if e := claim(d.ctx, d.b, "trman", &cert); e != nil {
		t.Fatal(e)
	}
	d.expect(d.b, "trman", cert, false, frame{Type: "register", Version: 1, Instance: "trman", Publish: []string{}, Subscribe: []string{"task.requested"}}, "registered", "")
	for _, tc := range []struct{ id, kind, target, out, code string }{
		{"global-report", "report", "", "accepted", ""},
		{"global-command", "command", "", "error", "전달 불가"},
		{"direct-report", "report", "trman", "error", "전달 불가"},
		{"direct-command", "command", "trman", "accepted", ""},
	} {
		req := subscriptionMessage(tc.id, tc.kind, tc.target, "test")
		req.Topic = "task.requested"
		d.expect(d.a, "sender", sender, true, req, tc.out, tc.code)
	}
	d.next(d.b, "trman", cert, "direct-command")
	d.next(d.b, "trman", cert, "")
}

func TestTRManTaskBootstrap(t *testing.T) {
	db := isolatedPool(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	exec := func(q string) {
		t.Helper()
		if _, err := db.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	exec("CREATE ROLE msgman;CREATE ROLE trman;CREATE ROLE msgman_registry_owner NOLOGIN NOINHERIT;CREATE SCHEMA trman")
	legacy, _, ok := strings.Cut(leaseSchema, "-- 기존 설치의 이름 검사")
	if !ok {
		t.Fatal("legacy schema boundary")
	}
	exec(strings.Replace(schema, leaseSchema, legacy, 1) + retainSchema)
	exec("INSERT INTO tongmun.trman_targets(instance,max_publish,max_subscribe,expires_at) VALUES('worker','{}','{}',now()+interval '1 hour')")
	for range 2 {
		exec(registrySQL)
		exec(trmanSQL)
	}
	if _, err := db.Exec(ctx, "INSERT INTO tongmun.trman_targets(instance,max_publish,max_subscribe,expires_at) VALUES('roleman','{}','{}',now()+interval '1 hour')"); err == nil || !strings.Contains(err.Error(), "trman_targets_reserved_services") {
		t.Fatalf("reserved roleman: %v", err)
	}
	exec("BEGIN; SET LOCAL ROLE trman; INSERT INTO trman.tasks(request_id,name,generation,mission,scope_hash,state)VALUES('sample','worker',1,'test','synthetic','received');UPDATE trman.tasks SET state='authorized',policy_version=2 WHERE request_id='sample'; COMMIT;")
	var valid bool
	if err := db.QueryRow(ctx, "SELECT EXISTS(SELECT FROM tongmun.trman_targets WHERE instance='worker') AND NOT has_column_privilege('trman','trman.tasks','scope_hash','UPDATE') AND NOT has_table_privilege('trman','trman.tasks','DELETE')").Scan(&valid); err != nil || !valid {
		t.Fatalf("TRMan task permissions: %v %v", valid, err)
	}
}

func TestWebObserverBootstrap(t *testing.T) {
	db := isolatedPool(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	exec := func(q string) {
		t.Helper()
		if _, err := db.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	exec("CREATE SCHEMA trman;CREATE ROLE trman;CREATE ROLE trman_web_gateman LOGIN;CREATE ROLE trman_web_roleman LOGIN;CREATE ROLE trman_web_tongmun LOGIN;CREATE ROLE trman_web_frontman LOGIN")
	exec(trmanSQL)
	exec(trmanSQL)
	for _, role := range []string{"trman_web_gateman", "trman_web_roleman", "trman_web_tongmun", "trman_web_frontman"} {
		exec("BEGIN; SET LOCAL ROLE " + role + "; SELECT * FROM trman.web_desired; INSERT INTO trman.web_receipts(name,token,confirmed) VALUES ('app',gen_random_uuid(),true) ON CONFLICT(name,observer) DO UPDATE SET token=excluded.token,confirmed=excluded.confirmed; COMMIT;")
		var pass bool
		tx, err := db.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = tx.Exec(ctx, "SET LOCAL ROLE "+role); err == nil {
			err = tx.QueryRow(ctx, "SELECT NOT has_column_privilege(current_user,'trman.web_receipts','observer','UPDATE') AND NOT has_table_privilege(current_user,'trman.events','SELECT') AND count(*)=1 AND bool_and('trman_web_'||observer=current_user) FROM trman.web_receipts").Scan(&pass)
		}
		if e := tx.Rollback(ctx); e != nil {
			t.Fatal(e)
		}
		if err != nil || !pass {
			t.Fatalf("observer isolation %s %v %v", role, pass, err)
		}
	}
}

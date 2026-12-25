package broker

import (
	"context"
	"os"
	"testing"
	"time"
)

// 저장소 루트에서 yongl gen yongol artifacts를 실행한 뒤 생성 백엔드에서 시험한다.
func TestTRManScopedRegistration(t *testing.T) {
	migration, err := os.ReadFile("../../../../k8s/trman.sql")
	if os.IsNotExist(err) {
		t.Skip("저장소 k8s/trman.sql이 있는 artifacts/backend에서 실행")
	}
	if err != nil {
		t.Fatal(err)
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
	apply := "tongmun.trman_apply('install','demo',2,'{out}','{in}')"
	ready := "tongmun.trman_status('demo',2)"
	check(apply, false)
	exec("INSERT INTO tongmun.trman_runtime VALUES(true,clock_timestamp())")
	check("tongmun.trman_apply('install','trman',1,'{}','{}')", false)
	check("tongmun.trman_apply('install','demo',2,'{else}','{}')", false)
	check(apply, true)
	check(apply, true)
	check("tongmun.trman_apply('install','demo',2,'{}','{}')", false)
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
	check("tongmun.trman_apply('stop','demo',3,'{}','{}')", true)
	check(ready, false)
	if id, e := next.identity(ctx, db); id != "" || e != nil {
		t.Fatalf("old connection %q: %v", id, e)
	}
	check("tongmun.trman_apply('resume','demo',4,'{out}','{in}')", true)
	check("tongmun.trman_apply('retire','demo',5,'{}','{}')", true)
	check("tongmun.trman_apply('resume','demo',6,'{}','{}')", false)
}

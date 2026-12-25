package broker

import (
	"context"
	"encoding/base64"
	"net/http"
	"testing"
	"time"
)

func delegationHeader(instance, principal, revision string) http.Header {
	raw := base64.RawURLEncoding.EncodeToString
	return http.Header{
		instanceHeader:  {raw([]byte(instance))},
		principalHeader: {raw([]byte(principal))},
		revisionHeader:  {raw([]byte(revision))},
	}
}

func TestDelegatedIdentity(t *testing.T) {
	now := time.Now()
	gateway := syntheticCert(t, "gateway", now.Add(-time.Hour), now.Add(time.Hour))
	direct := syntheticCert(t, "direct", now.Add(-time.Hour), now.Add(time.Hour))
	pin := digest(gateway.Raw)
	with := func(name string, values ...string) http.Header {
		h := delegationHeader("토문", "user-1", "123")
		h[name] = values
		return h
	}
	without := func(name string) http.Header {
		h := with(name)
		delete(h, name)
		return h
	}
	good := delegationHeader("토문", "user-1", "123")

	got, present, ok := delegatedIdentity(verifiedRequest(gateway, good), pin)
	if !present || !ok || got != (delegation{"토문", "user-1", "123"}) {
		t.Fatalf("정상 위임: %+v %v %v", got, present, ok)
	}
	if _, present, ok := delegatedIdentity(verifiedRequest(gateway, http.Header{}), pin); present || ok {
		t.Fatal("헤더가 없는데 위임으로 보았다")
	}

	raw := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	for name, h := range map[string]http.Header{
		"instance 없음":       without(instanceHeader),
		"principal 없음":      without(principalHeader),
		"revision 없음":       without(revisionHeader),
		"빈 값":               with(principalHeader, ""),
		"값 목록 없음":           with(principalHeader),
		"중복":                with(instanceHeader, raw("a"), raw("a")),
		"대소문자가 다른 중복":       with("x-tongmun-instance", raw("토문")),
		"패딩":                with(instanceHeader, "YQ=="),
		"남는 비트":             with(instanceHeader, "YR"),
		"줄바꿈":               with(instanceHeader, "YW\nFh"),
		"base64 아님":         with(instanceHeader, "!!!!"),
		"UTF-8 아님":          with(instanceHeader, raw("\xff")),
		"앞 공백":              with(instanceHeader, raw(" a")),
		"숫자가 아닌 revision":   with(revisionHeader, raw("abc")),
		"0으로 시작하는 revision": with(revisionHeader, raw("0123")),
		"너무 큰 revision":     with(revisionHeader, raw("4294967296")),
		"인증서 위임과 혼합":        with(delegatedHeader, encodeCert(direct)),
		"빈 인증서 위임과 혼합":      with(delegatedHeader, ""),
		"키와 혼합":             with("Authorization", "Bearer x"),
	} {
		t.Run(name, func(t *testing.T) {
			if _, present, ok := delegatedIdentity(verifiedRequest(gateway, h), pin); !present || ok {
				t.Fatalf("present = %v, ok = %v", present, ok)
			}
		})
	}

	plain := verifiedRequest(gateway, good)
	plain.TLS = nil
	unverified := verifiedRequest(gateway, good)
	unverified.TLS.VerifiedChains = nil
	for name, c := range map[string]struct {
		r   *http.Request
		pin string
	}{
		"통문이 아닌 상대": {verifiedRequest(direct, good), pin},
		"핀 없음":      {verifiedRequest(gateway, good), ""},
		"잘못된 핀":     {verifiedRequest(gateway, good), pin[:62]},
		"평문":        {plain, pin},
		"검증 안 된 체인": {unverified, pin},
	} {
		t.Run(name, func(t *testing.T) {
			if _, present, ok := delegatedIdentity(c.r, c.pin); !present || ok {
				t.Fatalf("present = %v, ok = %v", present, ok)
			}
		})
	}
}

func (d *distributed) revision(name string) (revision string) {
	d.t.Helper()
	if err := d.a.QueryRow(d.ctx, `SELECT xmin::text FROM tongmun.approvals WHERE instance=$1`, name).Scan(&revision); err != nil {
		d.t.Fatal(err)
	}
	return revision
}

func (d *distributed) exec(sql string, args ...any) {
	d.t.Helper()
	if _, err := d.a.Exec(d.ctx, sql, args...); err != nil {
		d.t.Fatal(err)
	}
}

// delegated는 통문이 위임한 접속을 approve까지 거친 연결로 만든다.
func (d *distributed) delegated(name, principal string) *session {
	d.t.Helper()
	now := time.Now()
	gateway := syntheticCert(d.t, "gateway", now.Add(-time.Hour), now.Add(time.Hour))
	d.t.Setenv("MSGMAN_GATEWAY_SHA256", digest(gateway.Raw))
	client := map[string]any{}
	if err := approve(d.a, verifiedRequest(gateway, delegationHeader(name, principal, d.revision(name))), client); err != nil {
		d.t.Fatalf("%s 위임 접속: %v", name, err)
	}
	s := &session{db: d.a}
	s.instance, _ = client["instance"].(string)
	s.credential, _ = client["credential"].(credential)
	if s.instance != name || !s.credential.delegated || s.credential.generation != 0 {
		d.t.Fatalf("위임 신원: %q 위임 %v 세대 %d", s.instance, s.credential.delegated, s.credential.generation)
	}
	s.ctx, s.cancel = context.WithCancel(d.ctx)
	d.t.Cleanup(s.cancel)
	return s
}

func (d *distributed) receive(s *session, req frame, kind string) {
	d.t.Helper()
	data, err := encode(req)
	if err != nil {
		d.t.Fatal(err)
	}
	got, err := s.receive(d.ctx, data)
	if err != nil || got.Type != kind {
		d.t.Fatalf("위임 %s: %s %q, 기대 %s (%v)", req.Type, got.Type, got.Code, kind, err)
	}
}

func TestDelegationApprove(t *testing.T) {
	d := newDistributed(t)
	allowed := ownerAllowed
	t.Cleanup(func() { ownerAllowed = allowed })
	ownerAllowed = func(email string) bool { return email == "owner@example.test" }
	d.exec(`INSERT INTO tongmun.users(id,issuer,subject,email) VALUES ('user-1','issuer','subject','owner@example.test')`)
	d.exec(`UPDATE tongmun.approvals SET owner='user-1' WHERE instance='receiver'`)
	d.exec(`INSERT INTO tongmun.approvals(instance,cert_uri,expires_at,publish,subscribe) VALUES ('cert','spiffe://example.test/cert',now()+interval '1 hour','{task}','{task}')`)

	d.delegated("sender", "sender")
	d.delegated("receiver", "user-1")

	now := time.Now()
	gateway := syntheticCert(t, "gateway", now.Add(-time.Hour), now.Add(time.Hour))
	t.Setenv("MSGMAN_GATEWAY_SHA256", digest(gateway.Raw))
	refuse := func(why, name, principal, revision string) {
		t.Helper()
		if approve(d.a, verifiedRequest(gateway, delegationHeader(name, principal, revision)), map[string]any{}) == nil {
			t.Fatalf("%s: 접속을 받아들였다", why)
		}
	}
	refuse("소유자가 있는데 이름으로 위임", "receiver", "receiver", d.revision("receiver"))
	refuse("다른 principal", "sender", "user-1", d.revision("sender"))
	refuse("다른 revision", "sender", "sender", "1")
	refuse("모르는 이름", "nobody", "nobody", d.revision("sender"))
	refuse("인증서 승인", "cert", "cert", d.revision("cert"))

	old := d.revision("sender")
	d.exec(`UPDATE tongmun.approvals SET revoked_at=now() WHERE instance='sender'`)
	refuse("바뀌기 전의 revision", "sender", "sender", old)
	refuse("철회된 승인", "sender", "sender", d.revision("sender"))
}

func TestDelegationReceive(t *testing.T) {
	d := newDistributed(t)
	receiver := d.claimed(d.a, "receiver")
	d.register(d.a, "receiver", receiver)

	// 소유자 없는 키는 등록 기록이 있어야 한다.
	sender := d.delegated("sender", "sender")
	d.receive(sender, distributedMessage("early", 1), "error")
	d.rows("early", 0, 0)
	direct := d.claimed(d.a, "sender")
	d.register(d.a, "sender", direct)
	d.receive(sender, distributedMessage("one", 1), "accepted")
	d.rows("one", 1, 1)

	d.receive(sender, distributedRegistration("sender", "task"), "error")
	d.receive(sender, frame{Type: "unregister", Version: 1, Instance: "sender"}, "error")
	if ok, err := enrolled(d.ctx, d.a, "sender"); err != nil || !ok {
		t.Fatalf("위임 연결이 등록을 바꿨다 (%v)", err)
	}
	d.owner(d.a, "sender", direct, true) // 위임 연결은 구독 연결을 밀어내지 않는다

	// 위임 연결은 등록된 것으로 표시되어도 배달을 꺼내지 않는다.
	acker := d.delegated("receiver", "receiver")
	acker.registered = true
	acker.deliver()
	d.next(d.a, "receiver", receiver, "one")
	d.receive(acker, frame{Type: "ack", Version: 1, Publisher: "sender", ID: "one"}, "acked")
	d.owner(d.a, "receiver", receiver, true)
}

func TestDelegationEnrolledOwner(t *testing.T) {
	d := newDistributed(t)
	d.exec(`INSERT INTO tongmun.users(id,issuer,subject,email) VALUES ('user-1','issuer','subject','owner@example.test')`)
	d.exec(`UPDATE tongmun.approvals SET owner='user-1' WHERE instance='sender'`)
	for name, want := range map[string]bool{"sender": true, "receiver": false} {
		if ok, err := enrolled(d.ctx, d.a, name); err != nil || ok != want {
			t.Fatalf("%s: %v, 기대 %v (%v)", name, ok, want, err)
		}
	}
}

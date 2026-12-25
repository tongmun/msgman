package broker

import (
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestStatusLocalOnly(t *testing.T) {
	before := ownerAllowed
	t.Cleanup(func() { ownerAllowed = before })
	AdmitOwners(func(email string) bool { return email == localActor })
	local := func() *http.Request {
		r := httptest.NewRequest("GET", "/msgman/", nil)
		r.Host = "localhost:18400"
		r.Header.Set("X-Tongmun-Email", localActor)
		r.Header.Set("X-Tongmun-Local-Origin", "http://"+r.Host)
		return r
	}
	if !localStatusRequest(local()) {
		t.Fatal("local request refused")
	}
	for name, change := range map[string]func(*http.Request){
		"remote":    func(r *http.Request) { r.Header.Del("X-Tongmun-Local-Origin") },
		"other":     func(r *http.Request) { r.Header.Set("X-Tongmun-Email", "other@example.test") },
		"duplicate": func(r *http.Request) { r.Header.Add("X-Tongmun-Email", localActor) },
		"origin":    func(r *http.Request) { r.Header.Set("Origin", "https://example.test") },
		"host": func(r *http.Request) {
			r.Host = "example.test:18400"
			r.Header.Set("X-Tongmun-Local-Origin", "http://"+r.Host)
		},
		"query":     func(r *http.Request) { r.URL.RawQuery = "filter=true" },
		"websocket": func(r *http.Request) { r.URL.Path = "/ws" },
	} {
		r := local()
		change(r)
		if localStatusRequest(r) {
			t.Errorf("accepted %s", name)
		}
	}
	AdmitOwners(func(string) bool { return false })
	if localStatusRequest(local()) {
		t.Fatal("missing local grant")
	}
}

func TestStatusAggregates(t *testing.T) {
	db := localPool(t)
	ctx := t.Context()
	v, err := readStatus(ctx, db)
	if err != nil || v.Live || v.Connected+v.Waiting+v.Sent != 0 || v.Observed == "" || v.LastAccepted != "" || v.LastConfirmed != "" {
		t.Fatal(v, err)
	}
	_, err = db.Exec(ctx, `
 INSERT INTO tongmun.trman_runtime VALUES(true,now());
 INSERT INTO tongmun.approvals(instance,token_hash,expires_at,publish,subscribe)
 SELECT name,name,now()+interval '1 hour','{private-topic}','{private-topic}' FROM (VALUES('private-a'),('private-b')) AS actors(name);
 INSERT INTO tongmun.ws_owners(instance,generation,registered_until) VALUES('private-a',1,now()+interval '6 seconds'),('private-b',1,now()-interval '1 minute');
 INSERT INTO tongmun.messages(publisher,id,topic,occurred_at,subject,payload,accepted_at,fingerprint)
 SELECT 'private-a',id,'private-topic','private-time','private-subject','private-body',CASE WHEN id='late' THEN now()-interval '8 days' ELSE now() END,'synthetic'
 FROM unnest(ARRAY['waiting','sent','acked','expired','late']) AS ids(id);
 INSERT INTO tongmun.deliveries(instance,publisher,id,delivered_at,acked_at,expired_at)
 SELECT 'private-b',publisher,id,CASE WHEN id IN ('sent','acked') THEN now() END,CASE WHEN id='acked' THEN now() END,CASE WHEN id='expired' THEN now() END FROM tongmun.messages;`)
	if err != nil {
		t.Fatal(err)
	}
	v, err = readStatus(ctx, db)
	if err != nil || !v.Live || v.Connected != 1 || v.Waiting != 1 || v.Sent != 1 || v.Accepted != 4 || v.Confirmed != 1 || v.LastAccepted == "" || v.LastConfirmed == "" {
		t.Fatal(v, err)
	}
	html, csp, err := renderStatus(v)
	if err != nil || strings.Contains(html, "private-") || strings.Contains(html, "{{TONGMUN") || !strings.Contains(html, "통문 홈") || !strings.Contains(html, "신호 확인") || !strings.Contains(html, "<h1>MsgMan</h1>") || !strings.Contains(html, "최근 1시간") {
		t.Fatal("unsafe or missing content", err)
	}
	_, rest, _ := strings.Cut(html, "<style>")
	css, _, _ := strings.Cut(rest, "</style>")
	hash := sha256.Sum256([]byte(css))
	if css == "" || !strings.Contains(csp, "'sha256-"+base64.StdEncoding.EncodeToString(hash[:])+"'") {
		t.Fatal("stylesheet CSP")
	}
}

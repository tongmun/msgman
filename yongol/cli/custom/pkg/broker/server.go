package broker

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	tm "github.com/tangine/tangine/go/pkg/tangine"

	"msgman/internal/async"
	relay "msgman/internal/async/cli"
	"msgman/internal/serve"
	"msgman/internal/tangdown/cli/services/policy"
)

// maxStore는 MsgMan이 쓰는 DB 연결의 수다. 기본값은 노드의 CPU 수라 파드의 상한과 상관없이 커진다.
// 작업마다 잠깐 빌려 쓰고 돌려주므로 열린 연결의 수만큼 필요하지 않다.
const maxStore = 8

func database(ctx context.Context) (*pgxpool.Pool, error) {
	if os.Getenv("PGDATABASE") == "" {
		return nil, errors.New("PGDATABASE를 지정하세요")
	}
	config, e := pgxpool.ParseConfig("")
	if e != nil {
		return nil, errors.New("PostgreSQL 설정 오류")
	}
	config.MaxConns = maxStore
	pool, e := pgxpool.NewWithConfig(ctx, config)
	if e != nil {
		return nil, errors.New("PostgreSQL 설정 오류")
	}
	c, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	// 새 파드에서 Service가 실제로 연결될 때까지 기다린다. 설치 SQL 자체는 재시도하지 않는다.
	for {
		attempt, done := context.WithTimeout(c, 2*time.Second)
		e = pool.Ping(attempt)
		done()
		if e == nil {
			break
		}
		var pgErr *pgconn.PgError
		if errors.As(e, &pgErr) && pgErr.Code != "57P03" {
			pool.Close()
			return nil, errors.New("PostgreSQL 연결 거부")
		}
		select {
		case <-c.Done():
			pool.Close()
			return nil, errors.New("PostgreSQL 준비 대기 종료")
		case <-time.After(time.Second):
		}
	}
	if setup(c, pool) != nil {
		pool.Close()
		return nil, errors.New("PostgreSQL 초기화 실패")
	}
	return pool, nil
}
func digest(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

func listen(raw string) (addr string, secure bool, err error) {
	u, e := url.Parse(raw)
	if e != nil || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Path != "/ws" || u.RawPath != "" || u.Port() == "" || net.ParseIP(u.Hostname()) == nil || (u.Scheme != "ws" && u.Scheme != "wss") {
		return "", false, errors.New("MSGMAN_URL에 ws[s]://IP:port/ws 지정 필요")
	}
	if u.Scheme == "ws" && !net.ParseIP(u.Hostname()).IsLoopback() {
		return "", false, errors.New("ws는 로컬 루프백에만 허용됩니다")
	}
	return u.Host, u.Scheme == "wss", nil
}

// opening은 Open이 갖춘 저장소다. Close가 닫는다.
var opening *pgxpool.Pool
var stopWorkers context.CancelFunc
var workers sync.WaitGroup

// Open은 저장소를 갖추고, 생성된 서버가 듣기 시작하기 전에 듣는 주소와 연결의 승인·배달을 건다.
// 평문은 로컬 시험 때만 쓴다.
func Open(c tm.Context, _ tm.Backing) error {
	addr, secure, err := listen(os.Getenv("MSGMAN_URL"))
	if err != nil {
		return err
	}
	if pin := os.Getenv("MSGMAN_GATEWAY_SHA256"); pin != "" && (!secure || !validPin(pin)) {
		return errors.New("MSGMAN_GATEWAY_SHA256에는 WSS에서만 소문자 SHA256 인증서 지문을 지정할 수 있습니다")
	}
	unackedFor = maxUnacked
	if raw := os.Getenv("MSGMAN_UNACKED_FOR"); raw != "" {
		if unackedFor, err = time.ParseDuration(raw); err != nil {
			return errors.New("MSGMAN_UNACKED_FOR 형식 오류")
		}
	}
	if err := checkRetention(); err != nil {
		return err
	}
	allowed := strings.Split(os.Getenv("TONGMUN_OIDC_ALLOWED_EMAILS"), ",")
	AdmitOwners(func(email string) bool {
		return email != "" && slices.ContainsFunc(allowed, func(s string) bool { return lower(strings.TrimSpace(s)) == lower(email) })
	})
	ctx := tm.GoContext(c)
	db, err := database(ctx)
	if err != nil {
		return err
	}
	opening = db
	workerCtx, stop := context.WithCancel(ctx)
	stopWorkers = stop
	workers.Go(func() { keep(workerCtx, db) })
	if secure {
		workers.Go(func() { heartbeat(workerCtx, db) })
	}
	workers.Go(func() { follow(workerCtx, db.Config().ConnConfig) })
	serve.OnListen(func(l *serve.Listener) error {
		if l.Name == "ws" {
			l.Addr, l.Plain = addr, !secure
		} else {
			// 로컬 통문 구성이 아닌 독립 브로커는 웹 포트를 열지 않는다.
			host, _, _ := net.SplitHostPort(addr)
			_, port, err := net.SplitHostPort(l.Addr)
			if err != nil {
				return err
			}
			l.Closed = !secure || !ownerAllowed(localActor)
			l.Addr = net.JoinHostPort(host, port)
		}
		return nil
	})
	relay.Hub.OnUpgrade(func(r *http.Request, client map[string]any) error { return approve(db, r, client) })
	relay.Hub.OnOpen(func(c async.Client) { begin(db, c) })
	relay.Hub.OnRefuse(refusal)
	relay.Hub.OnAnswer(func(c async.Client, _ string, _ error) {
		if s := find(c.ID); s != nil {
			s.answered()
		}
	})
	relay.Hub.OnClose(end)
	return nil
}

func Close(tm.Context, tm.Backing) error {
	stopWorkers()
	workers.Wait()
	opening.Close()
	return nil
}

const keyPrefix = "tmk1_"

// approve는 연결을 열기 전에 누구인지 승인 목록과 대조한다. 찾은 이름과 신원 자료는 그 연결의 사실로 남는다.
func approve(db *pgxpool.Pool, r *http.Request, client map[string]any) error {
	if r.URL.RequestURI() != "/ws" || r.Header.Get("Origin") != "" {
		return &async.Refusal{Status: 404, Code: "not_found", Message: "Not Found"}
	}
	unauthorized := &async.Refusal{Status: 401, Code: "unauthorized", Message: "Unauthorized"}
	var a credential
	d, delegated, ok := delegatedIdentity(r, os.Getenv("MSGMAN_GATEWAY_SHA256"))
	if !delegated {
		a, ok = credentials(r)
	} else if ok {
		var err error
		if a, ok, err = d.credential(r.Context(), db); err != nil {
			return unauthorized
		}
	}
	if !ok {
		return unauthorized
	}
	if delegated {
		a.until = r.TLS.VerifiedChains[0][0].NotAfter
		for _, cert := range r.TLS.VerifiedChains[0] {
			if cert.NotAfter.Before(a.until) {
				a.until = cert.NotAfter
			}
		}
	}
	id, err := a.identity(r.Context(), db)
	if err != nil || id == "" || delegated && id != d.instance {
		return unauthorized
	}
	r.Header.Del("Authorization")
	client["instance"], client["credential"] = id, a
	return nil
}

type credential struct {
	direct          bool // 직접 연결된 내부 mTLS 클라이언트
	generation      int64
	revision        string
	hash, cert, uri string
	until           time.Time
	delegated       bool // 통문이 신원을 넘긴 연결. 세대를 차지하지 않는다
}

const matchCredential = `(($1::text <> '' AND cert_uri IS NULL AND token_hash=$1 AND $2::text='') OR
 ($1='' AND $2<>'' AND token_hash IS NULL AND cert_uri=$2 AND (cert_hash='' OR cert_hash=$3)))`

// credentials는 WebSocket 문에 온 접속의 신원 자료를 읽는다. https 문의 키로는 구독 연결을 열 수 없다.
func credentials(r *http.Request) (credential, bool) {
	if r.TLS == nil {
		if _, present := delegatedValues(r.Header); present {
			return credential{}, false
		}
		host, _, e := net.SplitHostPort(r.RemoteAddr)
		if e != nil || !net.ParseIP(host).IsLoopback() {
			return credential{}, false
		}
		token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || len(r.Header.Values("Authorization")) != 1 || len(token) < 32 || len(token) > 1024 || strings.ContainsAny(token, " \t\n\r") || strings.HasPrefix(token, keyPrefix) {
			return credential{}, false
		}
		return credential{hash: digest([]byte(token))}, true
	}
	if len(r.Header.Values("Authorization")) != 0 || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 {
		return credential{}, false
	}
	peer, ok := delegatedPeer(r, os.Getenv("MSGMAN_GATEWAY_SHA256"))
	if !ok {
		return credential{}, false
	}
	if len(peer.URIs) != 1 || !peer.URIs[0].IsAbs() || peer.URIs[0].User != nil || peer.URIs[0].Host == "" || peer.IsCA || !slices.Contains(peer.ExtKeyUsage, x509.ExtKeyUsageClientAuth) {
		return credential{}, false
	}
	a := credential{direct: peer.Equal(r.TLS.PeerCertificates[0]), cert: digest(peer.Raw), uri: peer.URIs[0].String(), until: peer.NotAfter}
	for _, crt := range r.TLS.VerifiedChains[0] {
		if crt.NotAfter.Before(a.until) {
			a.until = crt.NotAfter
		}
	}
	return a, true
}

// identity는 지금 유효한 승인의 이름이다. 없으면 빈 문자열이다. 처음 찾은 승인 행이 그 뒤에 바뀌어도 빈 문자열이다.
func (a *credential) identity(ctx context.Context, db *pgxpool.Pool) (string, error) {
	c, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	var id, revision string
	var s standing
	err := db.QueryRow(c, `SELECT instance,xmin::text,`+standingColumns+` FROM tongmun.approvals a WHERE ($4::bigint=0 OR EXISTS (SELECT 1 FROM tongmun.ws_owners w WHERE w.instance=a.instance AND w.generation=$4)) AND `+matchCredential, a.hash, a.uri, a.cert, a.generation).Scan(append([]any{&id, &revision}, s.fields()...)...)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return "", err
	}
	if id == "trman" && (!a.direct || a.uri != "spiffe://tongmun.com/ns/trman/sa/trman") {
		return "", nil
	}
	if a.revision == "" {
		a.revision = revision
	}
	ok := err == nil && s.live() && revision == a.revision && id != "" && (a.cert == "" && !a.delegated || time.Now().Before(a.until))
	facts := tm.NewContext()
	facts.Set("connection", map[string]any{"authenticated": ok})
	if v, _ := policy.CheckingJeopsokHeoyong(facts, nil); v > 0 {
		return id, nil
	}
	return "", nil
}

// Funcs는 Tangdown이 부르는 함수다.
var Funcs = tm.Registry{
	"StatusPage": {Fn: StatusPage, Usage: "in: {request: object}\nout: {content: string, policy: string}\n"},
	"Bootstrap":  {Fn: Bootstrap, Usage: ""},
	"Open":       {Fn: Open, Usage: ""},
	"Close":      {Fn: Close, Usage: ""},
	"Pull":       {Fn: Pull, Usage: "in:\n  connection: string\nout:\n  deliveries: any\n"},
	"Receive":    {Fn: Receive, Usage: "in:\n  connection: string\nout:\n  instance: string\n  publisher: string\n  id: string\n"},
}

func lower(s string) string {
	return strings.Map(func(r rune) rune {
		if 'A' <= r && r <= 'Z' {
			return r + 'a' - 'A'
		}
		return r
	}, s)
}

package broker

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	tm "github.com/tangine/tangine/go/pkg/tangine"
)

const installGuard = `
SET LOCAL search_path = pg_catalog,pg_temp;
SELECT pg_advisory_xact_lock(hashtext('tongmun.setup'));
DO $$
BEGIN
 IF current_user <> 'msgman_bootstrap' OR current_database() <> 'tongmun'
 OR EXISTS (SELECT 1 FROM pg_roles WHERE rolname=current_user AND (rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls))
 OR (SELECT count(*) FROM pg_namespace WHERE nspname IN ('tongmun','trman') AND nspowner=current_user::regrole) <> 2 THEN
   RAISE EXCEPTION 'installation role required';
 END IF;
END $$;`

const installGrants = `
GRANT USAGE ON SCHEMA tongmun TO msgman,tongmun;
GRANT SELECT ON tongmun.approvals TO msgman,tongmun;
GRANT SELECT(id,email) ON tongmun.users TO msgman;
GRANT SELECT(owner,message_id,file,status,store,size,started_at) ON tongmun.files TO msgman;
GRANT SELECT,INSERT,UPDATE,DELETE ON tongmun.registrations,tongmun.messages,tongmun.deliveries TO msgman;
GRANT SELECT,INSERT,UPDATE ON tongmun.ws_owners TO msgman;
GRANT SELECT ON tongmun.file_publications,tongmun.file_readers TO tongmun;
GRANT SELECT ON tongmun.device_approvals TO tongmun;
GRANT SELECT,INSERT,UPDATE ON tongmun.users TO tongmun;
GRANT SELECT,INSERT,DELETE,UPDATE(revoked_at) ON tongmun.web_sessions TO tongmun;
GRANT SELECT,INSERT,UPDATE,DELETE ON tongmun.files,tongmun.user_mfa,tongmun.mfa_backup_codes,tongmun.key_requests TO tongmun;
GRANT INSERT(instance,token_hash,publish,subscribe,owner,expires_at),UPDATE(token_hash,file_limit,publish,subscribe,expires_at,revoked_at) ON tongmun.approvals TO tongmun;
`

// 고급3 설치 Job만 명시적으로 선택한다. 환경값은 SQL에 넣지 않는다.
func installIdentities() string {
	extra := ""
	if os.Getenv("TONGMUN_INIT_CERTMAN") == "true" {
		extra = `,('certman','spiffe://tongmun.com/ns/certman/sa/certman',ARRAY['certman.status'],ARRAY[]::text[],interval '2160 hours')`
	}
	return `
DO $seed$
DECLARE r record;
BEGIN
 FOR r IN SELECT * FROM (VALUES
 ('front','spiffe://tongmun.com/ns/frontman/sa/frontman',ARRAY[]::text[],ARRAY['decision.requested'],interval '2160 hours'),
 ('auditman','spiffe://tongmun.com/ns/auditman/sa/auditman',ARRAY['audit.incident'],ARRAY['audit.observed'],interval '2160 hours'),
 ('verify-bootstrap','spiffe://tongmun.com/ns/tongmun/sa/verify-bootstrap',ARRAY['audit.observed'],ARRAY['audit.incident'],interval '1 hour')` + extra + `
 ) AS approved(name,uri,pub,sub,lifetime)
 LOOP
  PERFORM pg_advisory_xact_lock(hashtext('tongmun.identity'),hashtext(r.name));
  INSERT INTO tongmun.approvals(instance,cert_uri,publish,subscribe,expires_at,file_limit)
    VALUES(r.name,r.uri,r.pub,r.sub,clock_timestamp()+r.lifetime,0)
    ON CONFLICT(instance) DO NOTHING;
  PERFORM 1 FROM tongmun.approvals WHERE instance=r.name AND cert_uri=r.uri AND cert_hash='' AND owner IS NULL
    AND token_hash IS NULL AND revoked_at IS NULL AND file_limit=0 AND publish=r.pub AND subscribe=r.sub
    AND expires_at>clock_timestamp() AND expires_at<=clock_timestamp()+r.lifetime FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'approval mismatch'; END IF;
 END LOOP;
END $seed$;`
}

// 원본 오류에는 사용자명과 DB 주소가 포함될 수 있어 분류만 반환한다.
func bootstrapFailure(err error) (string, bool) {
	var pg *pgconn.PgError
	var config *pgconn.ParseConfigError
	var cert *tls.CertificateVerificationError
	var untrusted x509.UnknownAuthorityError
	var invalid x509.CertificateInvalidError
	var hostname x509.HostnameError
	var dns *net.DNSError
	var network net.Error
	switch {
	case errors.As(err, &config):
		return "설정 오류", false
	case errors.As(err, &cert), errors.As(err, &untrusted), errors.As(err, &invalid), errors.As(err, &hostname):
		return "TLS 인증서 확인 실패", false
	case errors.As(err, &pg):
		if pg.Code == "57P03" {
			return "서버 기동 중", true
		}
		return "서버 접속 거절", false
	case errors.As(err, &dns):
		return "DNS 조회 실패", true
	case pgconn.Timeout(err), errors.Is(err, context.DeadlineExceeded):
		return "연결 시간 초과", true
	case errors.As(err, &network), errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return "네트워크 연결 실패", true
	default:
		return "연결 실패", false
	}
}

// 새 파드에서 DNS와 네트워크가 준비될 때까지 최초 연결만 재시도한다.
// 설치 트랜잭션은 재시도 범위 밖에서 한 번만 실행한다.
func bootstrapConnect(ctx context.Context, connect func(context.Context, string) (*pgx.Conn, error)) (*pgx.Conn, error) {
	wait, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	reason := "연결 전 중단"
	// 타이머가 같은 순간에 깨어나도 전체 기한 이후 연결을 시작하지 않는다.
	deadline, _ := wait.Deadline()
	for wait.Err() == nil && time.Now().Before(deadline) {
		attempt, done := context.WithTimeout(wait, 2*time.Second)
		db, err := connect(attempt, "")
		done()
		if err == nil {
			return db, nil
		}
		var retry bool
		reason, retry = bootstrapFailure(err)
		if !retry {
			return nil, errors.New("설치 DB 연결 실패 · " + reason)
		}
		select {
		case <-wait.Done():
		case <-time.After(time.Second):
		}
	}
	return nil, errors.New("설치 DB 연결 대기 종료 · " + reason)
}

func Bootstrap(_ tm.Context, _ tm.Backing) error {
	ctx, cancel := context.WithTimeout(context.Background(), 75*time.Second)
	defer cancel()
	db, err := bootstrapConnect(ctx, pgx.Connect)
	if err != nil {
		return err
	}
	defer db.Close(ctx)
	err = pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
		for _, stmt := range []string{installGuard, strings.Replace(schema, "CREATE SCHEMA IF NOT EXISTS tongmun;", "", 1), retainSchema, fileViews, registrySQL, trmanSQL, loginSQL, installGrants, installIdentities()} {
			if _, e := tx.Exec(ctx, stmt); e != nil {
				return e
			}
		}
		return nil
	})
	if err != nil {
		return errors.New("설치 중단. 전용 역할과 스키마, 승인 범위 및 기한을 확인하세요")
	}
	return nil
}

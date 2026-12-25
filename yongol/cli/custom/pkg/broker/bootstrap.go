package broker

import (
	"context"
	"errors"
	"github.com/jackc/pgx/v5"
	tm "github.com/tangine/tangine/go/pkg/tangine"
	"strings"
	"time"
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
GRANT SELECT,INSERT,UPDATE ON tongmun.users TO tongmun;
GRANT SELECT,INSERT,DELETE,UPDATE(revoked_at) ON tongmun.web_sessions TO tongmun;
GRANT SELECT,INSERT,UPDATE,DELETE ON tongmun.files,tongmun.user_mfa,tongmun.mfa_backup_codes,tongmun.key_requests TO tongmun;
GRANT INSERT(instance,token_hash,publish,subscribe,owner,expires_at),UPDATE(token_hash,file_limit,publish,subscribe,expires_at,revoked_at) ON tongmun.approvals TO tongmun;
`

const installIdentities = `
DO $seed$
DECLARE r record;
BEGIN
 FOR r IN SELECT * FROM (VALUES
 ('front','spiffe://tongmun.com/ns/frontman/sa/frontman',ARRAY[]::text[],ARRAY['decision.requested'],interval '2160 hours'),
 ('auditman','spiffe://tongmun.com/ns/auditman/sa/auditman',ARRAY['audit.incident'],ARRAY['audit.observed'],interval '2160 hours'),
 ('verify-bootstrap','spiffe://tongmun.com/ns/tongmun/sa/verify-bootstrap',ARRAY['audit.observed'],ARRAY['audit.incident'],interval '1 hour')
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

func Bootstrap(_ tm.Context, _ tm.Backing) error {
	ctx, cancel := context.WithTimeout(context.Background(), 75*time.Second)
	defer cancel()
	db, err := pgx.Connect(ctx, "")
	if err != nil {
		return errors.New("설치 DB 연결 실패")
	}
	defer db.Close(ctx)
	err = pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
		for _, stmt := range []string{installGuard, strings.Replace(schema, "CREATE SCHEMA IF NOT EXISTS tongmun;", "", 1), retainSchema, fileViews, registrySQL, trmanSQL, loginSQL, installGrants, installIdentities} {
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

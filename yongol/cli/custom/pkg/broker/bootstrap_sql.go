// 설치 Job에 포함하는 고정 SQL. 두 저장소의 k8s/trman.sql과 함께 갱신한다.
package broker

const registrySQL = `
DO $guard$
BEGIN
 IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname='msgman_registry_owner'
    AND NOT (rolsuper OR rolcanlogin OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls OR rolinherit))
    OR pg_catalog.pg_has_role('trman','msgman_registry_owner','MEMBER')
    OR EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname='trman' AND (rolsuper OR rolcreaterole OR rolcreatedb OR rolbypassrls))
    OR pg_catalog.has_schema_privilege('trman','tongmun','CREATE') THEN
    RAISE EXCEPTION 'invalid registration owner';
 END IF;
END
$guard$;
ALTER TABLE tongmun.ws_owners ADD COLUMN IF NOT EXISTS approved_revision text;
ALTER TABLE tongmun.ws_owners ADD COLUMN IF NOT EXISTS connected_at timestamptz;
ALTER TABLE tongmun.ws_owners ADD COLUMN IF NOT EXISTS registered_until timestamptz;
CREATE TABLE IF NOT EXISTS tongmun.trman_runtime (
 singleton boolean PRIMARY KEY CHECK(singleton),observed_at timestamptz NOT NULL
);
CREATE TABLE IF NOT EXISTS tongmun.trman_targets (
 instance text PRIMARY KEY CHECK (instance ~ '^[a-z]([a-z0-9-]{0,48}[a-z0-9])?$'
   AND instance NOT IN ('trman','msgman','tongmun','postgres','default','registry','cert-manager') AND instance NOT LIKE 'kube-%'),
 max_publish text[] NOT NULL,
 max_subscribe text[] NOT NULL,
 expires_at timestamptz NOT NULL CHECK (isfinite(expires_at)),
 generation bigint NOT NULL DEFAULT 0 CHECK(generation>=0),
 action text NOT NULL DEFAULT '',
 last_publish text[] NOT NULL DEFAULT '{}',
 last_subscribe text[] NOT NULL DEFAULT '{}',
 approved_revision text
);
REVOKE ALL ON tongmun.trman_targets,tongmun.trman_runtime FROM PUBLIC,trman;
DO $runtime$
BEGIN
 IF EXISTS(SELECT FROM pg_catalog.pg_roles WHERE rolname='msgman') THEN
    GRANT SELECT,INSERT,UPDATE ON tongmun.trman_runtime TO msgman;
 END IF;
END
$runtime$;
GRANT USAGE ON SCHEMA tongmun TO msgman_registry_owner,trman;
GRANT SELECT ON tongmun.trman_targets,tongmun.trman_runtime TO msgman_registry_owner;
GRANT UPDATE (generation,action,last_publish,last_subscribe,approved_revision) ON tongmun.trman_targets TO msgman_registry_owner;
GRANT SELECT (instance,cert_uri,cert_hash,expires_at,revoked_at,publish,subscribe,xmin),
 INSERT (instance,cert_uri,expires_at,publish,subscribe,file_limit),
 UPDATE (expires_at,revoked_at,publish,subscribe) ON tongmun.approvals TO msgman_registry_owner;
GRANT SELECT(instance,publish,subscribe) ON tongmun.registrations TO msgman_registry_owner;
GRANT SELECT(instance,approved_revision,connected_at,registered_until) ON tongmun.ws_owners TO msgman_registry_owner;

-- 상태 전이는 TRMan의 Tangdown이 판단한다. 여기서는 승인 대상·권한 상한·세대와 저장의 원자성만 강제한다.
CREATE OR REPLACE FUNCTION tongmun.trman_apply(
 op text, target text, rev bigint, pubs text[], subs text[]
) RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER STRICT
SET search_path=pg_catalog,pg_temp AS $apply$
DECLARE
 t tongmun.trman_targets%ROWTYPE;
 uri text := 'spiffe://tongmun.com/ns/'||target||'/sa/'||target;
 withdrawing boolean := op IN ('stop','retire');
 current_rev text;
BEGIN
 IF rev<1 OR op NOT IN ('install','update','resume','stop','retire') THEN RETURN false; END IF;
 PERFORM pg_advisory_xact_lock(hashtext('tongmun.identity'),hashtext(target));
 SELECT * INTO t FROM tongmun.trman_targets WHERE instance=target FOR UPDATE;
 IF NOT FOUND OR rev<t.generation THEN RETURN false; END IF;
 IF withdrawing THEN pubs:='{}'; subs:='{}';
 ELSIF t.expires_at<=clock_timestamp() OR NOT (pubs <@ t.max_publish AND subs <@ t.max_subscribe)
    OR EXISTS(SELECT 1 FROM unnest(pubs||subs) x WHERE x IS NULL OR x='' OR octet_length(x)>256)
    OR NOT EXISTS(SELECT 1 FROM tongmun.trman_runtime WHERE observed_at>clock_timestamp()-interval '6 seconds')
 THEN RETURN false;
 END IF;
 SELECT a.xmin::text INTO current_rev FROM tongmun.approvals a
 WHERE a.instance=target AND a.cert_uri=uri AND a.cert_hash='';
 IF current_rev IS DISTINCT FROM t.approved_revision OR
    (current_rev IS NULL AND EXISTS(SELECT 1 FROM tongmun.approvals a WHERE a.instance=target OR a.cert_uri=uri))
 THEN RETURN false; END IF;
 IF rev=t.generation THEN
    RETURN t.action=op AND t.last_publish=pubs AND t.last_subscribe=subs;
 END IF;
 IF t.action='retire' OR (current_rev IS NULL AND op NOT IN ('install','stop','retire')) THEN RETURN false; END IF;
 IF current_rev IS NULL AND NOT withdrawing THEN
    INSERT INTO tongmun.approvals(instance,cert_uri,expires_at,publish,subscribe,file_limit)
      VALUES(target,uri,t.expires_at,pubs,subs,0)
      RETURNING xmin::text INTO current_rev;
 ELSIF current_rev IS NOT NULL THEN
    UPDATE tongmun.approvals a SET expires_at=t.expires_at,revoked_at=CASE WHEN withdrawing THEN clock_timestamp() END,
      publish=pubs,subscribe=subs
      WHERE a.instance=target AND a.cert_uri=uri AND a.cert_hash='' AND a.xmin::text=current_rev
      RETURNING a.xmin::text INTO current_rev;
    IF NOT FOUND THEN RETURN false; END IF;
 END IF;
 UPDATE tongmun.trman_targets SET generation=rev,action=op,last_publish=pubs,last_subscribe=subs,
    approved_revision=current_rev WHERE instance=target;
 RETURN true;
END
$apply$;
CREATE OR REPLACE FUNCTION tongmun.trman_status(target text,rev bigint)
RETURNS boolean LANGUAGE sql SECURITY DEFINER STABLE STRICT
SET search_path=pg_catalog,pg_temp AS $status$
 SELECT EXISTS(
  SELECT 1 FROM tongmun.trman_targets t
  JOIN tongmun.approvals a USING(instance)
  JOIN tongmun.ws_owners w USING(instance)
  JOIN tongmun.registrations r USING(instance)
  WHERE t.instance=target AND t.generation=rev AND t.action IN ('install','update','resume')
   AND a.xmin::text=t.approved_revision AND w.approved_revision=t.approved_revision
   AND a.revoked_at IS NULL AND a.expires_at>statement_timestamp() AND t.expires_at>statement_timestamp()
   AND w.connected_at IS NOT NULL AND w.registered_until>statement_timestamp()
   AND a.publish <@ t.max_publish AND a.subscribe <@ t.max_subscribe
   AND a.publish @> r.publish AND a.publish <@ r.publish
   AND a.subscribe @> r.subscribe AND a.subscribe <@ r.subscribe
 )
$status$;
REVOKE ALL ON FUNCTION tongmun.trman_apply(text,text,bigint,text[],text[]),tongmun.trman_status(text,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tongmun.trman_apply(text,text,bigint,text[],text[]),tongmun.trman_status(text,bigint) TO trman;
GRANT CREATE ON SCHEMA tongmun TO msgman_registry_owner;
ALTER FUNCTION tongmun.trman_apply(text,text,bigint,text[],text[]) OWNER TO msgman_registry_owner;
ALTER FUNCTION tongmun.trman_status(text,bigint) OWNER TO msgman_registry_owner;
REVOKE CREATE ON SCHEMA tongmun FROM msgman_registry_owner;
`

const trmanSQL = `

CREATE TABLE IF NOT EXISTS trman.events (
  seq bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  name text NOT NULL,
  revision bigint NOT NULL CHECK (revision>0),
  generation bigint NOT NULL CHECK (generation>0),
  action text NOT NULL CHECK (action IN ('install','update','resume','stop','retire')),
  actor text NOT NULL,
  approval text NOT NULL,
  release jsonb NOT NULL,
  state text NOT NULL CHECK (state IN ('pending','running','failed','stopped','retired')),
  stage text NOT NULL,
  reason text NOT NULL,
  recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  UNIQUE(name, revision, stage, state)
);
CREATE INDEX IF NOT EXISTS events_latest ON trman.events(name, seq DESC);
REVOKE ALL ON SCHEMA trman FROM PUBLIC;
REVOKE ALL ON trman.events FROM PUBLIC;
GRANT USAGE ON SCHEMA trman TO trman;
GRANT SELECT, INSERT ON trman.events TO trman;
`

// 통문 broker/store.go의 loginSchema와 함께 갱신한다.
const loginSQL = `
-- 사람의 2단계 인증. 비밀은 암호문만, 복구 코드는 해시만 둔다.
CREATE TABLE IF NOT EXISTS tongmun.user_mfa (
	user_id         TEXT PRIMARY KEY REFERENCES tongmun.users (id),
	secret_enc      TEXT NOT NULL,
	confirmed_at    TIMESTAMPTZ,
	last_used_step  BIGINT NOT NULL DEFAULT 0,
	failed_attempts INTEGER NOT NULL DEFAULT 0,
	locked_until    TIMESTAMPTZ,
	created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS tongmun.mfa_backup_codes (
	user_id   TEXT NOT NULL REFERENCES tongmun.users (id),
	code_hash TEXT NOT NULL,
	used_at   TIMESTAMPTZ,
	PRIMARY KEY (user_id, code_hash)
);

-- 키 발급 청. request_id와 키는 원문을 두지 않고 해시만 둔다.
-- 만료는 expires_at으로 판정하므로 status에 적지 않는다.
CREATE TABLE IF NOT EXISTS tongmun.key_requests (
	id           BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
	request_hash TEXT NOT NULL UNIQUE,
	user_code    TEXT NOT NULL UNIQUE,
	name         TEXT NOT NULL,
	publish      TEXT[] NOT NULL,
	subscribe    TEXT[] NOT NULL,
	key_hash     TEXT NOT NULL,
	status       TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'denied')),
	created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
	expires_at   TIMESTAMPTZ NOT NULL,
	decided_at   TIMESTAMPTZ,
	decided_by   TEXT REFERENCES tongmun.users (id)
);
`

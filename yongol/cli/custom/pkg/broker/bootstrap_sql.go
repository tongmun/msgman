// 설치 Job에 포함하는 고정 SQL. 두 저장소의 k8s/trman.sql과 함께 갱신한다.
package broker

const leaseSchema = `CREATE TABLE IF NOT EXISTS tongmun.trman_targets (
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
-- 기존 설치의 이름 검사도 보강한다. 충돌 행은 임의로 변경하지 않는다.
DO $reserved$
BEGIN
 IF NOT EXISTS (SELECT FROM pg_catalog.pg_constraint WHERE conrelid='tongmun.trman_targets'::regclass
                AND conname='trman_targets_reserved_services') THEN
    ALTER TABLE tongmun.trman_targets ADD CONSTRAINT trman_targets_reserved_services
    CHECK (instance <> 'roleman');
 END IF;
END $reserved$;
ALTER TABLE tongmun.trman_targets ADD COLUMN IF NOT EXISTS roleman_version bigint NOT NULL DEFAULT 0 CHECK(roleman_version>=0);
ALTER TABLE tongmun.trman_targets ADD COLUMN IF NOT EXISTS valid_until timestamptz CHECK(isfinite(valid_until));
ALTER TABLE tongmun.approvals ADD COLUMN IF NOT EXISTS roleman_managed boolean NOT NULL DEFAULT false;
-- 이전 TRMan 관리 행을 수동 신원으로 취급하지 않는다. 첫 갱신 전까지 기한은 NULL이다.
WITH changed AS (
 UPDATE tongmun.approvals a SET roleman_managed=true
 FROM tongmun.trman_targets t
 WHERE t.instance=a.instance AND t.approved_revision=a.xmin::text AND NOT a.roleman_managed
 RETURNING a.instance,a.xmin::text AS revision
)
UPDATE tongmun.trman_targets t SET approved_revision=c.revision FROM changed c WHERE c.instance=t.instance;
DO $migrate$
BEGIN
 IF EXISTS (SELECT 1 FROM tongmun.trman_targets t JOIN tongmun.approvals a USING(instance)
   WHERE t.approved_revision IS NOT NULL AND NOT a.roleman_managed)
 THEN RAISE EXCEPTION 'registration ownership mismatch'; END IF;
END $migrate$;
CREATE OR REPLACE VIEW tongmun.trman_leases WITH (security_barrier=true) AS
 SELECT t.instance,t.approved_revision,t.valid_until
 FROM tongmun.trman_targets t JOIN tongmun.approvals a USING(instance)
 WHERE a.roleman_managed AND a.xmin::text=t.approved_revision AND t.roleman_version>0
 AND t.action IN ('install','resume','update') AND t.expires_at>statement_timestamp()
 AND a.publish <@ t.max_publish AND a.subscribe <@ t.max_subscribe;
REVOKE ALL ON tongmun.trman_leases FROM PUBLIC;
`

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
` + leaseSchema + `REVOKE ALL ON tongmun.trman_targets,tongmun.trman_runtime FROM PUBLIC,trman;
DO $runtime$
BEGIN
 IF EXISTS(SELECT FROM pg_catalog.pg_roles WHERE rolname='msgman') THEN
    GRANT SELECT,INSERT,UPDATE ON tongmun.trman_runtime TO msgman;
    GRANT SELECT ON tongmun.trman_leases TO msgman;
 END IF;
END
$runtime$;
GRANT USAGE ON SCHEMA tongmun TO msgman_registry_owner,trman;
GRANT SELECT ON tongmun.trman_targets,tongmun.trman_runtime TO msgman_registry_owner;
GRANT UPDATE (generation,action,last_publish,last_subscribe,approved_revision,roleman_version,valid_until) ON tongmun.trman_targets TO msgman_registry_owner;
GRANT SELECT (instance,cert_uri,cert_hash,expires_at,revoked_at,publish,subscribe,xmin,roleman_managed),
 INSERT (instance,cert_uri,expires_at,publish,subscribe,file_limit,roleman_managed),
 UPDATE (expires_at,revoked_at,publish,subscribe) ON tongmun.approvals TO msgman_registry_owner;
GRANT SELECT(instance,publish,subscribe) ON tongmun.registrations TO msgman_registry_owner;
GRANT SELECT(instance,approved_revision,connected_at,registered_until) ON tongmun.ws_owners TO msgman_registry_owner;

-- 상태 전이는 TRMan의 Tangdown이 판단한다. 여기서는 승인 대상·권한 상한·세대와 저장의 원자성만 강제한다.
CREATE OR REPLACE FUNCTION tongmun.trman_apply(
 op text, target text, rev bigint, pubs text[], subs text[], policy_rev bigint, until_at timestamptz
) RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER
SET search_path=pg_catalog,pg_temp AS $apply$
DECLARE
 t tongmun.trman_targets%ROWTYPE;
 uri text := 'spiffe://tongmun.com/ns/'||target||'/sa/'||target;
 withdrawing boolean := op IN ('stop','retire');
 current_rev text;
BEGIN
 IF op IS NULL OR target IS NULL OR rev IS NULL OR rev<1 OR op NOT IN ('install','update','resume','stop','retire') THEN RETURN false; END IF;
 PERFORM pg_advisory_xact_lock(hashtext('tongmun.identity'),hashtext(target));
 SELECT * INTO t FROM tongmun.trman_targets WHERE instance=target FOR UPDATE;
 IF NOT FOUND OR rev<t.generation THEN RETURN false; END IF;
 IF withdrawing THEN
    IF policy_rev=0 AND until_at IS NULL THEN
       policy_rev:=t.roleman_version;
    ELSE
       -- 명시적 거절만 직전 활성 세대를 중지할 수 있다. 재시도는 같은 판정만 받는다.
       IF op<>'stop' OR policy_rev IS NULL OR policy_rev<1 OR policy_rev<t.roleman_version
          OR until_at IS NULL OR NOT isfinite(until_at)
          OR until_at<clock_timestamp()-interval '65 seconds' OR until_at>clock_timestamp()+interval '5 seconds'
          OR pubs IS DISTINCT FROM '{}'::text[] OR subs IS DISTINCT FROM '{}'::text[]
       THEN RETURN false; END IF;
       IF rev=t.generation THEN
          IF t.action<>'stop' OR t.roleman_version<>policy_rev OR t.valid_until IS DISTINCT FROM until_at THEN RETURN false; END IF;
       ELSIF rev-1<>t.generation OR t.action NOT IN ('install','update','resume') THEN RETURN false;
       END IF;
    END IF;
    pubs:='{}'; subs:='{}';
 ELSIF pubs IS NULL OR subs IS NULL OR policy_rev IS NULL OR policy_rev<1 OR policy_rev<t.roleman_version
    OR until_at IS NULL OR NOT isfinite(until_at) OR until_at<=clock_timestamp()
    OR until_at>clock_timestamp()+interval '65 seconds'
    OR t.expires_at<=clock_timestamp() OR NOT (pubs <@ t.max_publish AND subs <@ t.max_subscribe)
    OR EXISTS(SELECT 1 FROM unnest(pubs||subs) x WHERE x IS NULL OR x='' OR octet_length(x)>256)
    OR NOT EXISTS(SELECT 1 FROM tongmun.trman_runtime WHERE observed_at>clock_timestamp()-interval '6 seconds')
 THEN RETURN false;
 END IF;
 SELECT a.xmin::text INTO current_rev FROM tongmun.approvals a
 WHERE a.instance=target AND a.cert_uri=uri AND a.cert_hash='' AND a.roleman_managed;
 IF current_rev IS DISTINCT FROM t.approved_revision OR
    (current_rev IS NULL AND EXISTS(SELECT 1 FROM tongmun.approvals a WHERE a.instance=target OR a.cert_uri=uri))
 THEN RETURN false; END IF;
 IF rev=t.generation THEN
    IF t.action<>op OR t.last_publish<>pubs OR t.last_subscribe<>subs THEN RETURN false; END IF;
    IF withdrawing THEN RETURN true; END IF;
    IF current_rev IS NULL OR until_at<t.valid_until THEN RETURN false; END IF;
    -- 활성 승인과 같은 범위의 갱신은 연결을 무효화하는 approvals 갱신을 하지 않는다.
    IF t.valid_until>clock_timestamp() AND EXISTS (
        SELECT 1 FROM tongmun.approvals a WHERE a.instance=target
        AND a.revoked_at IS NULL AND a.expires_at>clock_timestamp()) THEN
       UPDATE tongmun.trman_targets SET roleman_version=policy_rev,valid_until=until_at WHERE instance=target;
       RETURN true;
    END IF;
    -- 기한 공백이 있었으면 새 연결에서 다시 등록해야 한다.
 END IF;
 IF t.action='retire' OR (current_rev IS NULL AND op NOT IN ('install','stop','retire')) THEN RETURN false; END IF;
 IF current_rev IS NULL AND NOT withdrawing THEN
    INSERT INTO tongmun.approvals(instance,cert_uri,expires_at,publish,subscribe,file_limit,roleman_managed)
      VALUES(target,uri,t.expires_at,pubs,subs,0,true)
      RETURNING xmin::text INTO current_rev;
 ELSIF current_rev IS NOT NULL THEN
    UPDATE tongmun.approvals a SET expires_at=t.expires_at,revoked_at=CASE WHEN withdrawing THEN clock_timestamp() END,
      publish=pubs,subscribe=subs
      WHERE a.instance=target AND a.cert_uri=uri AND a.cert_hash='' AND a.xmin::text=current_rev
      RETURNING a.xmin::text INTO current_rev;
    IF NOT FOUND THEN RETURN false; END IF;
 END IF;
 UPDATE tongmun.trman_targets SET generation=rev,action=op,last_publish=pubs,last_subscribe=subs,
    approved_revision=current_rev,roleman_version=policy_rev,valid_until=until_at WHERE instance=target;
 RETURN true;
END
$apply$;
-- 구형 클라이언트에는 중지와 퇴역만 허용한다.
CREATE OR REPLACE FUNCTION tongmun.trman_apply(
 op text, target text, rev bigint, pubs text[], subs text[]
) RETURNS boolean LANGUAGE sql SECURITY DEFINER STRICT
SET search_path=pg_catalog,pg_temp AS $withdraw$
 SELECT CASE WHEN op IN ('stop','retire') THEN
   tongmun.trman_apply(op,target,rev,pubs,subs,0::bigint,NULL::timestamptz)
 ELSE false END
$withdraw$;
CREATE OR REPLACE FUNCTION tongmun.trman_status(target text,rev bigint)
RETURNS boolean LANGUAGE sql SECURITY DEFINER STABLE STRICT
SET search_path=pg_catalog,pg_temp AS $status$
 SELECT EXISTS(
  SELECT 1 FROM tongmun.trman_targets t
  JOIN tongmun.approvals a USING(instance)
  JOIN tongmun.ws_owners w USING(instance)
  JOIN tongmun.registrations r USING(instance)
  WHERE t.instance=target AND t.generation=rev AND t.action IN ('install','update','resume')
   AND a.roleman_managed AND t.roleman_version>0 AND t.valid_until>statement_timestamp()
   AND a.xmin::text=t.approved_revision AND w.approved_revision=t.approved_revision
   AND a.revoked_at IS NULL AND a.expires_at>statement_timestamp() AND t.expires_at>statement_timestamp()
   AND w.connected_at IS NOT NULL AND w.registered_until>statement_timestamp()
   AND a.publish <@ t.max_publish AND a.subscribe <@ t.max_subscribe
   AND a.publish @> r.publish AND a.publish <@ r.publish
   AND a.subscribe @> r.subscribe AND a.subscribe <@ r.subscribe
 )
$status$;
REVOKE ALL ON FUNCTION tongmun.trman_apply(text,text,bigint,text[],text[]),tongmun.trman_apply(text,text,bigint,text[],text[],bigint,timestamptz),tongmun.trman_status(text,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tongmun.trman_apply(text,text,bigint,text[],text[]),tongmun.trman_apply(text,text,bigint,text[],text[],bigint,timestamptz),tongmun.trman_status(text,bigint) TO trman;
GRANT CREATE ON SCHEMA tongmun TO msgman_registry_owner;
ALTER FUNCTION tongmun.trman_apply(text,text,bigint,text[],text[]) OWNER TO msgman_registry_owner;
ALTER FUNCTION tongmun.trman_apply(text,text,bigint,text[],text[],bigint,timestamptz) OWNER TO msgman_registry_owner;
ALTER FUNCTION tongmun.trman_status(text,bigint) OWNER TO msgman_registry_owner;
REVOKE CREATE ON SCHEMA tongmun FROM msgman_registry_owner;
` + fileViews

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
CREATE TABLE IF NOT EXISTS trman.tasks(
 request_id text PRIMARY KEY,
 name text NOT NULL,
 generation bigint NOT NULL CHECK(generation>0),
 mission text NOT NULL,
 scope_hash text NOT NULL,
 policy_version bigint,
 state text NOT NULL CHECK(state IN ('received','authorized','created','denied','unknown')),
 recorded_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
REVOKE ALL ON trman.tasks FROM PUBLIC;
GRANT SELECT,INSERT,UPDATE(policy_version,state) ON trman.tasks TO trman;
-- 승인된 판과 실측한 배포가 일치할 때만 희망 경로를 대여한다.
CREATE TABLE IF NOT EXISTS trman.web_bindings (
 name text PRIMARY KEY, generation bigint NOT NULL CHECK(generation>0),
 token uuid NOT NULL DEFAULT gen_random_uuid(), stage text NOT NULL,
 expires_at timestamptz NOT NULL
);
-- 각 소비자는 자신의 DB 역할로만 관측을 확인한다. 운영 권한은 별도 승인한다.
CREATE TABLE IF NOT EXISTS trman.web_receipts (
 name text NOT NULL, token uuid NOT NULL, observer text NOT NULL DEFAULT current_user,
 confirmed boolean NOT NULL, observed_at timestamptz NOT NULL DEFAULT statement_timestamp(),
 PRIMARY KEY(name, observer), CHECK(observer IN ('gateman','roleman','tongmun','frontman'))
);
-- 관측자와 시각은 접속 역할과 서버 시계에서만 얻는다.
CREATE OR REPLACE FUNCTION trman.stamp_web_receipt() RETURNS trigger LANGUAGE plpgsql
 SET search_path=pg_catalog AS $$
BEGIN
 IF current_user NOT IN ('trman_web_gateman','trman_web_tongmun','trman_web_frontman','trman_web_roleman') THEN
  RAISE EXCEPTION 'unexpected web observer';
 END IF;
 NEW.observer := substr(current_user,11);
 NEW.observed_at := statement_timestamp();
 RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION trman.stamp_web_receipt() FROM PUBLIC;
CREATE OR REPLACE TRIGGER stamp_web_receipt BEFORE INSERT OR UPDATE ON trman.web_receipts
 FOR EACH ROW EXECUTE FUNCTION trman.stamp_web_receipt();
ALTER TABLE trman.web_receipts ENABLE ROW LEVEL SECURITY;
DO $$ BEGIN
 IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname='trman' AND tablename='web_receipts' AND policyname='web_observer') THEN
CREATE POLICY web_observer ON trman.web_receipts USING('trman_web_'||observer=current_user OR current_user='trman')
 WITH CHECK('trman_web_'||observer=current_user);
 END IF; END $$;
CREATE OR REPLACE VIEW trman.web_desired AS
 SELECT b.name,b.generation,b.token,b.expires_at,e.release->>'version' AS version,
        e.release->>'digest' AS digest,e.release->'web' AS web,
        '/'||b.name||'/' AS path,'/api/'||b.name||'/' AS api_path,
        b.name||'.'||b.name||'.svc' AS service,
        EXISTS(SELECT 1 FROM trman.web_receipts r WHERE r.name=b.name AND r.token=b.token
          AND r.confirmed AND r.observer='gateman' AND r.observed_at BETWEEN statement_timestamp()-interval '55 seconds' AND statement_timestamp()) AS gate_ready,
        EXISTS(SELECT 1 FROM trman.web_receipts r WHERE r.name=b.name AND r.token=b.token
          AND r.confirmed AND r.observer='roleman' AND r.observed_at BETWEEN statement_timestamp()-interval '55 seconds' AND statement_timestamp()) AS role_ready,
        EXISTS(SELECT 1 FROM trman.web_receipts r WHERE r.name=b.name AND r.token=b.token
          AND r.confirmed AND r.observer='tongmun' AND r.observed_at BETWEEN statement_timestamp()-interval '55 seconds' AND statement_timestamp()) AS route_ready
 FROM trman.web_bindings b
 CROSS JOIN LATERAL (SELECT generation,state,release FROM trman.events WHERE name=b.name ORDER BY seq DESC LIMIT 1) e
 WHERE e.state='running' AND e.generation=b.generation AND b.stage='ready'
 AND b.expires_at>statement_timestamp();
REVOKE ALL ON trman.web_bindings,trman.web_receipts,trman.web_desired FROM PUBLIC;
GRANT SELECT,INSERT,UPDATE ON trman.web_bindings TO trman;
GRANT SELECT ON trman.web_desired,trman.web_receipts TO trman;

-- 신규 설치 때 사전 준비된 웹 관측자에게만 자기 관측 행의 최소 권한을 준다.
DO $web$
DECLARE actor text;
BEGIN
 FOREACH actor IN ARRAY ARRAY['trman_web_gateman','trman_web_roleman','trman_web_tongmun','trman_web_frontman'] LOOP
  IF EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname=actor) THEN
   IF NOT EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname=actor AND rolcanlogin AND NOT (rolsuper OR rolcreaterole OR rolcreatedb OR rolbypassrls OR rolreplication)) THEN
    RAISE EXCEPTION 'invalid web observer';
   END IF;
   EXECUTE format('GRANT USAGE ON SCHEMA trman TO %I', actor);
   EXECUTE format('GRANT SELECT ON trman.web_desired TO %I', actor);
   EXECUTE format('GRANT SELECT,INSERT(name,token,confirmed),UPDATE(token,confirmed) ON trman.web_receipts TO %I', actor);
  END IF;
 END LOOP;
END $web$;
`

// 통문 broker/store.go의 loginSchema와 함께 갱신한다.
const loginSQL = `
ALTER TABLE tongmun.users ADD COLUMN IF NOT EXISTS web_enabled_since TIMESTAMPTZ DEFAULT now();
-- 웹 로그인 전용. 철회해도 일회성 jti의 소비 기록을 만료까지 유지한다.
-- @func-managed
CREATE TABLE IF NOT EXISTS tongmun.web_sessions (
    cookie_hash TEXT PRIMARY KEY, -- @sensitive
    jti_hash TEXT NOT NULL UNIQUE, -- @sensitive
    role_id TEXT NOT NULL UNIQUE,
    user_id TEXT NOT NULL REFERENCES tongmun.users (id),
    email_hash TEXT NOT NULL, -- @sensitive
    enabled_since TIMESTAMPTZ NOT NULL,
    mfa_at TIMESTAMPTZ NOT NULL,
    issued_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NOT NULL CHECK (isfinite(expires_at)),
    revoked_at TIMESTAMPTZ -- @nullable
);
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

-- main/device_approvals.sql과 함께 갱신한다.
-- 운영자가 확인한 현재 키 승인에만 묶인 기기 등록.
-- @func-managed
CREATE TABLE IF NOT EXISTS tongmun.device_approvals (
    instance TEXT PRIMARY KEY,
    owner TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE, -- @sensitive
    approval_revision TEXT NOT NULL,
    revoked_at TIMESTAMPTZ, -- @nullable
    expires_at TIMESTAMPTZ NOT NULL CHECK (isfinite(expires_at))
);
`

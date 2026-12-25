-- MsgMan의 기본 스키마와 ws_owners 설치 뒤 관리자가 적용한다.
-- 전용 NOLOGIN 역할 msgman_registry_owner와 TRMan 실행 역할 trman은 별도 준비한다.
-- SECURITY DEFINER 소유자는 애플리케이션과 별도이며, 다른 역할을 상속받지 않는다.
BEGIN;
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
REVOKE ALL ON tongmun.trman_targets,tongmun.trman_runtime FROM PUBLIC,trman;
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

CREATE OR REPLACE VIEW tongmun.file_publications WITH (security_barrier=true) AS
SELECT m.publisher,m.id,m.accepted_at,
 EXISTS(SELECT 1 FROM tongmun.deliveries d WHERE d.publisher=m.publisher AND d.id=m.id
   AND d.acked_at IS NULL AND d.expired_at IS NULL) AS unacked
FROM tongmun.messages m
WHERE EXISTS(SELECT 1 FROM tongmun.files f WHERE f.owner=m.publisher AND f.message_id=m.id);
CREATE OR REPLACE VIEW tongmun.file_readers WITH (security_barrier=true) AS
SELECT m.publisher,m.id,m.accepted_at,d.instance,m.topic,
 COALESCE(m.topic=ANY(CASE WHEN a.owner IS NOT NULL AND a.token_hash IS NOT NULL THEN a.subscribe ELSE r.subscribe END),false) AS subscribed,
 d.delivered_at IS NOT NULL AS delivered,d.acked_at IS NULL AS unacked,
 m.reply_publisher IS NOT NULL AS reply,m.reply_publisher IS NOT DISTINCT FROM d.instance AS requester
FROM tongmun.messages m
JOIN tongmun.deliveries d USING (publisher,id)
JOIN tongmun.approvals a ON a.instance=d.instance
LEFT JOIN tongmun.registrations r ON r.instance=d.instance
WHERE m.cleared_at IS NULL AND d.expired_at IS NULL
 AND (NOT a.roleman_managed OR EXISTS (
 SELECT 1 FROM tongmun.trman_leases lease WHERE lease.instance=a.instance
 AND lease.approved_revision=a.xmin::text AND lease.valid_until>clock_timestamp())) AND a.revoked_at IS NULL AND a.expires_at > statement_timestamp() AND m.topic = ANY(a.subscribe)
 AND (m.recipient='' OR m.recipient=d.instance)
 AND (m.reply_publisher IS NULL OR m.reply_publisher=d.instance)
 AND EXISTS(SELECT 1 FROM tongmun.files f WHERE f.owner=m.publisher AND f.message_id=m.id
 AND f.status='ready' AND CASE WHEN pg_input_is_valid(m.payload,'jsonb') THEN
    f.file IN (m.payload::jsonb->>'file',m.payload::jsonb->>'file_id') ELSE false END);
COMMIT;

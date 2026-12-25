package broker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"runtime"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/tangine/tangine/go/pkg/tangine"
)

// deliveries.pending은 현재 연결에서 아직 보내지 않은 배달이다. 새 연결의
// 첫 등록이 미확인 배달을 다시 pending으로 돌린다. delivered_at은 한 번이라도
// 보냈다는 기록이므로 되돌리지 않는다.
const schema = `
CREATE SCHEMA IF NOT EXISTS tongmun;
CREATE TABLE IF NOT EXISTS tongmun.approvals (
	instance   text PRIMARY KEY,
	token_hash text UNIQUE,
 cert_uri text UNIQUE,
 CHECK ((token_hash IS NOT NULL) <> (cert_uri IS NOT NULL)),
	cert_hash  text NOT NULL DEFAULT '',
	expires_at timestamptz NOT NULL,
	revoked_at timestamptz,
	publish    text[] NOT NULL,
	subscribe  text[] NOT NULL
);
CREATE TABLE IF NOT EXISTS tongmun.registrations (
	instance      text PRIMARY KEY REFERENCES tongmun.approvals (instance),
	publish       text[] NOT NULL,
	subscribe     text[] NOT NULL,
	registered_at timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE tongmun.registrations ADD COLUMN IF NOT EXISTS subscription_rules jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(subscription_rules)='object');
CREATE TABLE IF NOT EXISTS tongmun.messages (
	publisher   text NOT NULL REFERENCES tongmun.approvals (instance),
	id          text NOT NULL,
	seq         bigint GENERATED ALWAYS AS IDENTITY UNIQUE,
	topic       text NOT NULL,
	occurred_at text NOT NULL,
	subject     text NOT NULL,
	payload     text NOT NULL,
	accepted_at timestamptz NOT NULL DEFAULT now(),
	PRIMARY KEY (publisher, id)
);
CREATE TABLE IF NOT EXISTS tongmun.deliveries (
	instance     text NOT NULL REFERENCES tongmun.approvals (instance),
	publisher    text NOT NULL,
	id           text NOT NULL,
	pending      boolean NOT NULL DEFAULT true,
	delivered_at timestamptz,
	acked_at     timestamptz,
	PRIMARY KEY (instance, publisher, id),
	FOREIGN KEY (publisher, id) REFERENCES tongmun.messages (publisher, id)
);
CREATE INDEX IF NOT EXISTS deliveries_pending ON tongmun.deliveries (instance) WHERE pending;

-- 0.1.1 뒤에 더한 것. 이미 있는 표에도 자료를 둔 채 더한다.
CREATE TABLE IF NOT EXISTS tongmun.users (
	id         text PRIMARY KEY,
	issuer     text NOT NULL,
	subject    text NOT NULL,
	email      text NOT NULL,
	created_at timestamptz NOT NULL DEFAULT now(),
	UNIQUE (issuer, subject)
);
ALTER TABLE tongmun.approvals ADD COLUMN IF NOT EXISTS file_limit bigint NOT NULL DEFAULT 41943040 CHECK (file_limit BETWEEN 0 AND 1073741824);
ALTER TABLE tongmun.approvals ADD COLUMN IF NOT EXISTS owner text REFERENCES tongmun.users (id);
ALTER TABLE tongmun.messages ADD COLUMN IF NOT EXISTS reply_publisher text;
ALTER TABLE tongmun.messages ADD COLUMN IF NOT EXISTS reply_id text CHECK ((reply_publisher IS NULL) = (reply_id IS NULL));
CREATE INDEX IF NOT EXISTS deliveries_unacked ON tongmun.deliveries (instance) WHERE acked_at IS NULL;

CREATE TABLE IF NOT EXISTS tongmun.ws_owners (
    instance TEXT PRIMARY KEY REFERENCES tongmun.approvals (instance) ON DELETE CASCADE,
    generation BIGINT NOT NULL CHECK (generation > 0)
);
ALTER TABLE tongmun.ws_owners ADD COLUMN IF NOT EXISTS approved_revision text;
ALTER TABLE tongmun.ws_owners ADD COLUMN IF NOT EXISTS connected_at timestamptz;
ALTER TABLE tongmun.ws_owners ADD COLUMN IF NOT EXISTS registered_until timestamptz;
CREATE TABLE IF NOT EXISTS tongmun.trman_runtime(singleton boolean PRIMARY KEY CHECK(singleton),observed_at timestamptz NOT NULL);
` + filesSchema + leaseSchema

// 일반 실행 역할에는 표를 바꿀 권한이 없으므로 다 갖췄으면 schema를 돌리지 않는다.
const complete = `
SELECT to_regclass('tongmun.approvals') IS NOT NULL AND to_regclass('tongmun.registrations') IS NOT NULL
   AND to_regclass('tongmun.messages') IS NOT NULL AND to_regclass('tongmun.deliveries') IS NOT NULL
   AND to_regclass('tongmun.files') IS NOT NULL AND to_regclass('tongmun.ws_owners') IS NOT NULL
   AND to_regclass('tongmun.users') IS NOT NULL AND to_regclass('tongmun.deliveries_unacked') IS NOT NULL
   AND to_regclass('tongmun.trman_runtime') IS NOT NULL AND to_regclass('tongmun.trman_leases') IS NOT NULL
 AND (SELECT count(*) = 8 FROM pg_attribute WHERE NOT attisdropped AND (
        attrelid = to_regclass('tongmun.registrations') AND attname='subscription_rules' OR
        attrelid = to_regclass('tongmun.ws_owners') AND attname IN ('approved_revision','connected_at','registered_until') OR
        attrelid = to_regclass('tongmun.approvals') AND attname IN ('owner','file_limit') OR
        attrelid = to_regclass('tongmun.messages') AND attname IN ('reply_publisher', 'reply_id')))`

type facts = map[string]any

type check func(tangine.Context, tangine.Backing) (float64, any)

type reason struct {
	code  string
	holds check
}

type approval struct {
	personalKey        bool
	fileLimit          int64
	valid              bool
	publish, subscribe []string
	expires            *time.Time // 시한이 없으면 nil
}

func setup(ctx context.Context, db *pgxpool.Pool) error {
	return transact(ctx, db, func(tx pgx.Tx) error {
		// IF NOT EXISTS만으로는 동시에 기동한 서버끼리 충돌할 수 있다.
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('tongmun.setup'))`); err != nil {
			return err
		}
		var ready bool
		if err := tx.QueryRow(ctx, complete).Scan(&ready); err != nil {
			return err
		}
		if !ready {
			if _, err := tx.Exec(ctx, schema); err != nil {
				return err
			}
		}
		if err := setupRetention(ctx, tx); err != nil {
			return err
		}
		return setupFileViews(ctx, tx)
	})
}

// lock은 한 이름의 명령, 배달, 키 갱신을 줄 세운다. 트랜잭션이 끝나면 풀린다.
func lock(ctx context.Context, tx pgx.Tx, instance string) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('tongmun.identity'),hashtext($1))`, instance)
	return err
}

// 같은 인스턴스의 명령과 배달을 직렬화한다. 여기서는 승인 목록을 읽기만 한다.
// 접속 후 승인 행이 바뀌면 새 요청에는 재인증이 필요하다.
func authenticate(ctx context.Context, tx pgx.Tx, instance string, acred credential) (approval, error) {
	if acred.generation <= 0 && !acred.delegated {
		return approval{}, nil
	}
	return authority(ctx, tx, instance, acred)
}

// 세대 0은 권한을 인수하기 전의 claim과, 세대를 차지하지 않는 위임 연결에만 허용한다.
func authority(ctx context.Context, tx pgx.Tx, instance string, acred credential) (approval, error) {
	var a approval
	var s standing
	if (acred.cert != "" || acred.delegated) && !time.Now().Before(acred.until) {
		return a, nil
	}
	if err := lock(ctx, tx, instance); err != nil {
		return a, err
	}
	err := tx.QueryRow(ctx, `
		SELECT publish, subscribe, file_limit, CASE WHEN isfinite(expires_at) THEN expires_at END, `+standingColumns+`
		FROM tongmun.approvals a
		WHERE instance = $4 AND xmin::text=$5 AND ($6::bigint=0 OR EXISTS (SELECT 1 FROM tongmun.ws_owners WHERE instance=$4 AND generation=$6)) AND `+matchCredential, acred.hash, acred.uri, acred.cert, instance, acred.revision, acred.generation).
		Scan(append([]any{&a.publish, &a.subscribe, &a.fileLimit, &a.expires}, s.fields()...)...)
	if errors.Is(err, pgx.ErrNoRows) {
		return approval{}, nil
	}
	if err != nil {
		return approval{}, err
	}
	a.valid = s.live()
	a.personalKey = s.personal && acred.hash != ""
	return a, nil
}

func transact(ctx context.Context, db *pgxpool.Pool, fn func(pgx.Tx) error) (err error) {
	// 생성된 정책 함수는 평가 오류를 panic(error)로 알린다.
	defer func() {
		if r := recover(); r != nil {
			e, ok := r.(error)
			if _, bug := r.(runtime.Error); !ok || bug {
				panic(r)
			}
			err = fmt.Errorf("evaluate policy: %w", e)
		}
	}()
	return pgx.BeginTxFunc(ctx, db, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, fn)
}

func holds(c tangine.Context, f check) bool {
	v, _ := f(c, nil)
	return v > 0
}

func reject(c tangine.Context, reasons ...reason) (frame, error) {
	for _, r := range reasons {
		if holds(c, r.holds) {
			return frame{Type: "error", Version: 1, Code: r.code}, nil
		}
	}
	return frame{}, errors.New("policy refused the request without a reason")
}

func containsAll(allowed, requested []string) bool {
	for _, topic := range requested {
		if !slices.Contains(allowed, topic) {
			return false
		}
	}
	return true
}

// sameJSON은 공백과 키 순서만 다른 본문을 같게 본다. 숫자는 표기대로 비교한다.
func sameJSON(a, b []byte) (bool, error) {
	var x, y any
	for _, v := range []struct {
		data []byte
		to   *any
	}{{a, &x}, {b, &y}} {
		d := json.NewDecoder(bytes.NewReader(v.data))
		d.UseNumber()
		if err := d.Decode(v.to); err != nil {
			return false, err
		}
	}
	return reflect.DeepEqual(x, y), nil
}

// claim은 유효한 새 연결에 다음 세대를 내준다. 접속·발행·수신확인은 같은 인스턴스 잠금을 쓴다.
// 연결이 끊겨도 행은 유지한다. 종료가 늦은 옛 연결은 새 세대를 건드리지 않는다.
func claim(ctx context.Context, db *pgxpool.Pool, instance string, cred *credential) error {
	if cred.generation != 0 || cred.revision == "" {
		return errors.New("승인되지 않은 접속")
	}
	var generation int64
	err := transact(ctx, db, func(tx pgx.Tx) error {
		acl, err := authority(ctx, tx, instance, *cred)
		if err != nil {
			return err
		}
		if !acl.valid {
			return errors.New("접속 승인 만료")
		}
		return tx.QueryRow(ctx, `INSERT INTO tongmun.ws_owners AS w (instance,generation,approved_revision,connected_at)
 VALUES ($1,1,CASE WHEN $2 THEN $3 END,CASE WHEN $2 THEN clock_timestamp() END)
 ON CONFLICT (instance) DO UPDATE SET generation=w.generation+1,approved_revision=excluded.approved_revision,
 connected_at=excluded.connected_at,registered_until=NULL RETURNING generation`, instance, cred.direct, cred.revision).Scan(&generation)
	})
	if err == nil {
		cred.generation = generation
	}
	return err
}

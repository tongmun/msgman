package broker

import (
	"bytes"
	"cmp"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/tangine/tangine/go/pkg/tangine"

	"msgman/internal/tangdown/cli/services/policy"
)

// 이 파일은 메시지의 원문, 지문, 이력을 치운다. 무엇을 치울지는 policy의 Retention 문서가 정한다.
//
// 이 판이 접수한 메시지에는 fingerprint나 cleared_at 가운데 적어도 하나가 늘 차 있다.
// 둘 다 NULL인 행은 그 전부터 있던 메시지이고 아무것도 치우지 않는다.

const (
	maxUnacked   = 7 * 24 * time.Hour  // 미확인 원문을 둘 수 있는 가장 긴 기간
	duplicateFor = 7 * 24 * time.Hour  // 같은 id의 재발행을 견주는 기간
	historyFor   = 30 * 24 * time.Hour // 전달 이력을 두는 기간
)

// unackedFor는 확인하지 않은 배달의 원문을 두는 기간이다. 서버를 열기 전에만 바꾼다.
var unackedFor = maxUnacked

func checkRetention() error {
	if unackedFor <= 0 || unackedFor > maxUnacked {
		return errors.New("미확인 메시지의 보존 기간은 0보다 길고 7일을 넘지 않아야 합니다")
	}
	return nil
}

// retainSchema는 schema 다음에 돌린다. 기존 행의 kind와 recipient는 생략을 뜻하는 빈 문자열이고 보존 관련 열은 NULL이다.
const retainSchema = `
ALTER TABLE tongmun.messages ADD COLUMN IF NOT EXISTS kind text NOT NULL DEFAULT '' CHECK (kind IN ('','report','command'));
ALTER TABLE tongmun.messages ADD COLUMN IF NOT EXISTS recipient text NOT NULL DEFAULT '';
ALTER TABLE tongmun.messages ADD COLUMN IF NOT EXISTS fingerprint text;
ALTER TABLE tongmun.messages ADD COLUMN IF NOT EXISTS cleared_at timestamptz;
ALTER TABLE tongmun.deliveries ADD COLUMN IF NOT EXISTS expired_at timestamptz;
CREATE INDEX IF NOT EXISTS messages_full ON tongmun.messages (accepted_at) WHERE fingerprint IS NOT NULL AND cleared_at IS NULL;
CREATE INDEX IF NOT EXISTS messages_compared ON tongmun.messages (accepted_at) WHERE fingerprint IS NOT NULL AND cleared_at IS NOT NULL;
CREATE INDEX IF NOT EXISTS messages_past ON tongmun.messages (accepted_at) WHERE fingerprint IS NULL AND cleared_at IS NOT NULL;
CREATE INDEX IF NOT EXISTS messages_reply ON tongmun.messages (reply_publisher, reply_id) WHERE reply_publisher IS NOT NULL;
CREATE INDEX IF NOT EXISTS deliveries_message ON tongmun.deliveries (publisher, id);
`

const retainComplete = `
SELECT to_regclass('tongmun.messages_full') IS NOT NULL AND to_regclass('tongmun.messages_compared') IS NOT NULL
   AND to_regclass('tongmun.messages_past') IS NOT NULL AND to_regclass('tongmun.messages_reply') IS NOT NULL
   AND to_regclass('tongmun.deliveries_message') IS NOT NULL
   AND (SELECT count(*) = 5 FROM pg_attribute WHERE NOT attisdropped AND (
        attrelid = to_regclass('tongmun.messages') AND attname IN ('fingerprint', 'cleared_at', 'kind', 'recipient') OR
        attrelid = to_regclass('tongmun.deliveries') AND attname = 'expired_at'))`

func setupRetention(ctx context.Context, tx pgx.Tx) error {
	var ready bool
	if err := tx.QueryRow(ctx, retainComplete).Scan(&ready); err != nil || ready {
		return err
	}
	_, err := tx.Exec(ctx, retainSchema)
	return err
}

// late는 배달 d(메시지 m)의 시한이 지났는지 보는 SQL이다. 정리가 늦어도 시한은 시각으로 지킨다.
// period는 unackedFor를 넣은 매개변수다.
func late(period string) string {
	return `(d.expired_at IS NOT NULL OR m.fingerprint IS NOT NULL AND m.accepted_at <= clock_timestamp() - ` + period + `::interval)`
}

// fingerprint는 subject와 payload의 소금 친 다이제스트다. 앞 64자가 메시지마다 다른 소금이다.
// 소금도 같은 행에 있으므로 DB를 가진 사람이 짧은 값을 하나씩 넣어 맞혀 보는 것은 막지 못한다.
func fingerprint(salt []byte, subject string, payload []byte) (string, error) {
	d := json.NewDecoder(bytes.NewReader(payload))
	d.UseNumber()
	body, err := fold(d)
	if err != nil {
		return "", err
	}
	mac := hmac.New(sha256.New, salt)
	mac.Write(body[:])
	mac.Write([]byte(subject))
	return hex.EncodeToString(salt) + hex.EncodeToString(mac.Sum(nil)), nil
}

func newFingerprint(subject string, payload []byte) (string, error) {
	salt := make([]byte, sha256.Size)
	rand.Read(salt)
	return fingerprint(salt, subject, payload)
}

// fold는 sameJSON이 같다고 보는 값끼리 같은 다이제스트를 준다. 키 순서와 공백은 버리고 수는 표기대로 본다.
// 1 MiB 본문을 값으로 다 풀면 메모리를 수십 배 쓰므로 토큰을 읽으며 접는다. 깊이는 접수할 때 decode가 막았다.
func fold(d *json.Decoder) (sum [sha256.Size]byte, err error) {
	t, err := d.Token()
	if err != nil {
		return sum, err
	}
	switch v := t.(type) {
	case json.Delim:
		return foldMany(d, v)
	case string:
		return sha256.Sum256([]byte("s" + v)), nil
	case json.Number:
		return sha256.Sum256([]byte("n" + v.String())), nil
	case bool:
		if v {
			return sha256.Sum256([]byte("t")), nil
		}
		return sha256.Sum256([]byte("f")), nil
	}
	return sha256.Sum256([]byte("0")), nil
}

func foldMany(d *json.Decoder, open json.Delim) (sum [sha256.Size]byte, err error) {
	type member struct {
		key string
		sum [sha256.Size]byte
	}
	var members []member
	h := sha256.New()
	h.Write([]byte(open.String()))
	for d.More() {
		var m member
		if open == '{' {
			key, err := d.Token()
			if err != nil {
				return sum, err
			}
			m.key, _ = key.(string)
		}
		if m.sum, err = fold(d); err != nil {
			return sum, err
		}
		if open == '{' {
			members = append(members, m)
			continue
		}
		h.Write(m.sum[:])
	}
	if _, err := d.Token(); err != nil {
		return sum, err
	}
	slices.SortFunc(members, func(a, b member) int { return cmp.Compare(a.key, b.key) })
	for _, m := range members {
		h.Write(binary.BigEndian.AppendUint32(nil, uint32(len(m.key))))
		h.Write([]byte(m.key))
		h.Write(m.sum[:])
	}
	h.Sum(sum[:0])
	return sum, nil
}

// sameContent는 저장한 subject와 payload가 요청의 것과 같은지 본다. 지문까지 지운 뒤에는 견줄 것이 없으므로
// 다르다고 본다. 그래야 옛 발행을 새로 접수했다고 답하지도, 다시 배달하지도 않는다.
func sameContent(print *string, cleared bool, subject, payload string, req frame) (bool, error) {
	if print == nil && cleared {
		return false, nil
	}
	if print == nil {
		if subject != req.Subject {
			return false, nil
		}
		return sameJSON([]byte(payload), req.Payload)
	}
	salt, err := hex.DecodeString((*print)[:min(len(*print), 2*sha256.Size)])
	if err != nil {
		return false, errors.New("저장한 지문을 읽지 못했습니다")
	}
	now, err := fingerprint(salt, req.Subject, req.Payload)
	return err == nil && hmac.Equal([]byte(now), []byte(*print)), err
}

// newcomer는 새로 접수하는 메시지 한 건에 대한 사실이다.
func newcomer(receivers int) tangine.Context {
	c := tangine.NewContext()
	c.Set("retention", facts{"managed": true, "cleared": false, "open": receivers > 0})
	return c
}

func over(accepted, now time.Time, period time.Duration) bool {
	return !now.Before(accepted.Add(period))
}

// target은 치울지 따지는 메시지다. instance가 있으면 그 이름의 배달이다.
type target struct{ instance, publisher, id string }

// retained는 메시지 한 건의 지금 사실이다. 그 행을 잠근 다음의 문으로 불러야 앞선 트랜잭션의 결과까지 본다.
func retained(ctx context.Context, tx pgx.Tx, t target, now time.Time) (tangine.Context, error) {
	var compared, cleared, open, deliveryOpen, answered bool
	var accepted time.Time
	err := tx.QueryRow(ctx, `
		SELECT m.fingerprint IS NOT NULL, m.cleared_at IS NOT NULL, m.accepted_at,
		       EXISTS (SELECT 1 FROM tongmun.deliveries d WHERE d.publisher = m.publisher AND d.id = m.id
		               AND d.acked_at IS NULL AND d.expired_at IS NULL),
		       EXISTS (SELECT 1 FROM tongmun.deliveries d WHERE d.publisher = m.publisher AND d.id = m.id AND d.instance = $3
		               AND d.acked_at IS NULL AND d.expired_at IS NULL),
		       EXISTS (SELECT 1 FROM tongmun.messages r WHERE r.reply_publisher = m.publisher AND r.reply_id = m.id
		               AND (r.cleared_at IS NULL OR r.fingerprint IS NOT NULL))
		FROM tongmun.messages m WHERE m.publisher = $1 AND m.id = $2`, t.publisher, t.id, t.instance).
		Scan(&compared, &cleared, &accepted, &open, &deliveryOpen, &answered)
	c := tangine.NewContext()
	c.Set("retention", facts{
		"managed": compared || cleared, "compared": compared, "cleared": cleared,
		"open": open, "delivery-open": deliveryOpen, "answered": answered,
		"unacked-over":   over(accepted, now, unackedFor),
		"duplicate-over": over(accepted, now, duplicateFor),
		"history-over":   over(accepted, now, historyFor),
	})
	return c, err
}

const eraseContent = `UPDATE tongmun.messages SET subject = '', payload = '', cleared_at = clock_timestamp() WHERE publisher = $1 AND id = $2`

// eraseAcked는 방금 적은 확인이 마지막이었으면 같은 트랜잭션에서 원문을 비운다.
// 함께 확인하는 이름들은 메시지 행에서 줄을 서므로, 마지막 것이 앞의 확인을 모두 본다.
func eraseAcked(ctx context.Context, tx pgx.Tx, publisher, id string) error {
	if _, err := tx.Exec(ctx, `SELECT 1 FROM tongmun.messages WHERE publisher = $1 AND id = $2 FOR NO KEY UPDATE`, publisher, id); err != nil {
		return err
	}
	// 이 판정은 기간을 보지 않으므로 시각을 주지 않는다.
	c, err := retained(ctx, tx, target{publisher: publisher, id: id}, time.Time{})
	if err != nil || !holds(c, policy.CheckingWonmunBium) {
		return err
	}
	_, err = tx.Exec(ctx, eraseContent, publisher, id)
	return err
}

// step은 정리의 한 단계다. pick은 후보를 잠그고, holds가 참인 것에만 act를 돌린다.
// pick의 매개변수는 기간이 끝난 시각과 행 수다.
type step struct {
	name   string
	period func() time.Duration
	pick   string
	holds  check
	act    []string
}

// 정리는 잠긴 행을 기다리지 않고 건너뛴다(SKIP LOCKED). 확인·재전달·발행이나 다른 서버의 정리와 서로 막지 않고,
// 건너뛴 행은 다음에 한다. 단계마다 따로 커밋하므로 사이에 죽어도 다음 정리가 이어서 한다.
var steps = []step{
	{"배달 만료", func() time.Duration { return unackedFor }, `
		SELECT d.instance, d.publisher, d.id FROM tongmun.messages m JOIN tongmun.deliveries d USING (publisher, id)
		WHERE m.fingerprint IS NOT NULL AND m.cleared_at IS NULL AND m.accepted_at <= $1 AND d.acked_at IS NULL AND d.expired_at IS NULL
		ORDER BY m.accepted_at LIMIT $2 FOR UPDATE OF d SKIP LOCKED`,
		policy.CheckingBaedalManryo, []string{
			`UPDATE tongmun.deliveries SET expired_at = clock_timestamp(), pending = false WHERE publisher = $1 AND id = $2 AND instance = $3`}},
	{"원문 비움", func() time.Duration { return unackedFor }, `
		SELECT '', m.publisher, m.id FROM tongmun.messages m
		WHERE m.fingerprint IS NOT NULL AND m.cleared_at IS NULL AND m.accepted_at <= $1
		  AND NOT EXISTS (SELECT 1 FROM tongmun.deliveries d WHERE d.publisher = m.publisher AND d.id = m.id AND d.acked_at IS NULL AND d.expired_at IS NULL)
		ORDER BY m.accepted_at LIMIT $2 FOR NO KEY UPDATE OF m SKIP LOCKED`,
		policy.CheckingWonmunBium, []string{eraseContent}},
	{"지문 지움", func() time.Duration { return duplicateFor }, `
		SELECT '', m.publisher, m.id FROM tongmun.messages m
		WHERE m.fingerprint IS NOT NULL AND m.cleared_at IS NOT NULL AND m.accepted_at <= $1
		ORDER BY m.accepted_at LIMIT $2 FOR NO KEY UPDATE OF m SKIP LOCKED`,
		policy.CheckingJimunJium, []string{
			`UPDATE tongmun.messages SET fingerprint = NULL WHERE publisher = $1 AND id = $2`}},
	{"이력 지움", func() time.Duration { return historyFor }, `
		SELECT '', m.publisher, m.id FROM tongmun.messages m
		WHERE m.fingerprint IS NULL AND m.cleared_at IS NOT NULL AND m.accepted_at <= $1
		  AND NOT EXISTS (SELECT 1 FROM tongmun.messages r WHERE r.reply_publisher = m.publisher AND r.reply_id = m.id
		                  AND (r.cleared_at IS NULL OR r.fingerprint IS NOT NULL))
		ORDER BY m.accepted_at LIMIT $2 FOR UPDATE OF m SKIP LOCKED`,
		policy.CheckingIryeokJium, []string{
			`DELETE FROM tongmun.deliveries WHERE publisher = $1 AND id = $2`,
			`DELETE FROM tongmun.messages WHERE publisher = $1 AND id = $2`}},
}

const (
	sweepEvery = time.Minute
	batchSize  = 100
	// 밀린 것이 많아도 한 단계가 한 번에 만 행까지만 다루고 다음 단계로 넘어간다.
	maxBatches = 100
	batchPause = 50 * time.Millisecond
)

// run은 후보 한 묶음을 한 트랜잭션에서 치우고 치운 것을 돌려준다. picked는 잠근 후보의 수다.
func (s step) run(ctx context.Context, db *pgxpool.Pool, now time.Time) (done []target, picked int, err error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	err = transact(ctx, db, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, s.pick, now.Add(-s.period()), batchSize)
		if err != nil {
			return err
		}
		found, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (t target, err error) {
			return t, row.Scan(&t.instance, &t.publisher, &t.id)
		})
		if err != nil {
			return err
		}
		picked = len(found)
		for _, t := range found {
			c, err := retained(ctx, tx, t, now)
			if err != nil {
				return err
			}
			if !holds(c, s.holds) {
				continue
			}
			if err := s.remove(ctx, tx, t); err != nil {
				return err
			}
			done = append(done, t)
		}
		return nil
	})
	if err != nil {
		return nil, 0, err
	}
	return done, picked, nil
}

func (s step) remove(ctx context.Context, tx pgx.Tx, t target) error {
	for _, sql := range s.act {
		args := []any{t.publisher, t.id}
		if strings.Contains(sql, "$3") {
			args = append(args, t.instance)
		}
		if _, err := tx.Exec(ctx, sql, args...); err != nil {
			return err
		}
	}
	return nil
}

// sweep은 now를 지금으로 보고 밀린 것을 치운다. 한 단계가 실패해도 나머지는 하고, 실패한 것은 다음에 다시 한다.
func sweep(ctx context.Context, db *pgxpool.Pool, now time.Time) (failed error) {
	for _, s := range steps {
		for range maxBatches {
			done, picked, err := s.run(ctx, db, now)
			if err != nil {
				failed = errors.Join(failed, err)
				warnFailure(ctx, s.name, err)
				break
			}
			warnExpired(done)
			if picked < batchSize {
				break
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(batchPause):
			}
		}
	}
	return failed
}

// 개별 인스턴스의 이름과 본문은 출력하지 않는다.
func warnExpired(done []target) {
	count := 0
	for _, t := range done {
		if t.instance != "" {
			count++
		}
	}
	if count > 0 {
		slog.Warn("미확인 배달 만료", "count", count)
	}
}

// warnFailure는 오류의 글을 내지 않는다. 자료가 섞일 수 있다.
func warnFailure(ctx context.Context, name string, err error) {
	if ctx.Err() != nil {
		return
	}
	code := ""
	if e := (*pgconn.PgError)(nil); errors.As(err, &e) {
		code = e.Code
	}
	slog.Warn("보존: 정리하지 못했습니다. 다음에 다시 합니다", "step", name, "sqlstate", code)
}

// keep은 ctx가 끝날 때까지 정리를 되풀이한다. 서버가 여럿이면 저마다 돌고 같은 행을 두 번 치우지 않는다.
func keep(ctx context.Context, db *pgxpool.Pool) {
	var lastLate int64
	for {
		var now time.Time
		if err := db.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
			warnFailure(ctx, "시각", err)
		} else {
			sweep(ctx, db, now)
			observe(ctx, db, &lastLate)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(sweepEvery):
		}
	}
}

package broker

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"strconv"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// 통문이 키로 인증한 신원을 넘기는 헤더다. 값은 원문을 base64.RawURLEncoding으로 적은 것이다.
const (
	instanceHeader  = "X-Tongmun-Instance"
	principalHeader = "X-Tongmun-Principal"
	revisionHeader  = "X-Tongmun-Revision"
)

// delegation은 통문이 확인했다고 알린 신원이다. principal은 승인의 소유자이고, 소유자가 없으면 instance다.
// revision은 통문이 본 승인 행의 xmin이다.
type delegation struct {
	instance, principal, revision string
}

// delegatedIdentity는 신원 위임 헤더를 읽는다. 셋 가운데 하나라도 있으면 present다.
// 핀이 일치하는 통문의 mTLS 연결이 셋을 하나씩 온전히 보냈을 때만 ok다.
func delegatedIdentity(r *http.Request, pin string) (d delegation, present, ok bool) {
	names := []string{instanceHeader, principalHeader, revisionHeader}
	found := make([][]string, len(names))
	for i, name := range names {
		values, has := headerValues(r.Header, name)
		found[i], present = values, present || has
	}
	if !present {
		return d, false, false
	}
	_, mixed := headerValues(r.Header, delegatedHeader)
	_, authorized := headerValues(r.Header, "Authorization")
	if _, gateway, verified := verifiedPeer(r, pin); !verified || !gateway || mixed || authorized {
		return d, true, false
	}
	for i, to := range []*string{&d.instance, &d.principal, &d.revision} {
		if len(found[i]) != 1 {
			return delegation{}, true, false
		}
		if *to, ok = delegatedText(found[i][0]); !ok {
			return delegation{}, true, false
		}
	}
	// xmin은 부호 없는 32비트 십진수다.
	n, err := strconv.ParseUint(d.revision, 10, 32)
	if err != nil || strconv.FormatUint(n, 10) != d.revision {
		return delegation{}, true, false
	}
	return d, true, true
}

func delegatedText(value string) (string, bool) {
	b, err := base64.RawURLEncoding.DecodeString(value)
	// 디코더는 줄바꿈과 남는 비트를 눈감아 주므로 다시 적어 견준다.
	if err != nil || base64.RawURLEncoding.EncodeToString(b) != value || !utf8.Valid(b) || !valid(string(b)) {
		return "", false
	}
	return string(b), true
}

// credential은 승인 행을 통문이 본 판과 소유자로 찾아 신원 자료를 만든다. 키가 없는 승인은 위임할 수 없다.
// 승인이 지금 유효한지는 identity가 본다.
func (d delegation) credential(ctx context.Context, db *pgxpool.Pool) (credential, bool, error) {
	c, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	a := credential{delegated: true, revision: d.revision}
	err := db.QueryRow(c, `
		SELECT token_hash FROM tongmun.approvals
		WHERE instance = $1 AND xmin::text = $2 AND COALESCE(owner, instance) = $3 AND token_hash <> ''`,
		d.instance, d.revision, d.principal).Scan(&a.hash)
	if errors.Is(err, pgx.ErrNoRows) {
		return credential{}, false, nil
	}
	if err != nil {
		return credential{}, false, err
	}
	return a, true, nil
}

// enrolled는 위임 연결을 등록된 것으로 볼지 답한다. 소유자가 있는 키는 등록된 것으로 보고, 없는 키는 등록 기록이 있어야 한다.
func enrolled(ctx context.Context, db *pgxpool.Pool, instance string) (ok bool, err error) {
	err = db.QueryRow(ctx, `
		SELECT EXISTS (SELECT 1 FROM tongmun.approvals WHERE instance = $1 AND owner IS NOT NULL)
		    OR EXISTS (SELECT 1 FROM tongmun.registrations WHERE instance = $1)`, instance).Scan(&ok)
	return ok, err
}

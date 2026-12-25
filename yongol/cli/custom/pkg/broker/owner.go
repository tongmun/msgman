package broker

import (
	"github.com/tangine/tangine/go/pkg/tangine"

	"msgman/internal/tangdown/cli/services/policy"
)

// ownerAllowed는 개인 키의 소유자가 지금 허용된 사람인지 답한다. 걸지 않으면 아무도 허용하지 않는다.
var ownerAllowed = func(email string) bool { return false }

// AdmitOwners는 소유자의 이메일을 확인할 함수를 건다. 문을 열기 전에 한 번만 부른다.
func AdmitOwners(allowed func(email string) bool) { ownerAllowed = allowed }

// standing은 승인 한 행이 지금 유효한지 가를 사실이다. 이메일은 소유자가 마지막으로 로그인했을 때의 것이다.
type standing struct {
	revoked, expired, personal bool
	email                      string
}

// RoleMan 관리 신원은 승인 행과 현재 유효한 갱신 기록이 모두 있어야 한다.
const currentLease = `(NOT a.roleman_managed OR EXISTS (
 SELECT 1 FROM tongmun.trman_leases lease WHERE lease.instance=a.instance
 AND lease.approved_revision=a.xmin::text AND lease.valid_until>clock_timestamp()))`

const standingColumns = `revoked_at IS NOT NULL, expires_at <= clock_timestamp() OR NOT ` + currentLease + `, owner IS NOT NULL,
		       COALESCE((SELECT u.email FROM tongmun.users u WHERE u.id = owner), '')`

func (s *standing) fields() []any { return []any{&s.revoked, &s.expired, &s.personal, &s.email} }

// live는 승인이 유효한지다. 이메일을 모르는 소유자는 허용하지 않는다.
func (s *standing) live() bool {
	c := tangine.NewContext()
	c.Set("approval", facts{
		"revoked": s.revoked, "expired": s.expired, "personal": s.personal,
		"owner-allowed": s.personal && s.email != "" && ownerAllowed(s.email),
	})
	return holds(c, policy.CheckingSeunginYuhyo)
}

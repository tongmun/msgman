package broker

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestBootstrapWaitsForNetwork(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		want := new(pgx.Conn)
		failures := []error{&net.DNSError{}, &net.OpError{Err: errors.New("network")}, &pgconn.PgError{Code: "57P03"}, context.DeadlineExceeded}
		got, err := bootstrapConnect(t.Context(), func(ctx context.Context, _ string) (*pgx.Conn, error) {
			end, _ := ctx.Deadline()
			if end.Sub(time.Now()) != 2*time.Second {
				t.Fatal("attempt deadline")
			}
			if len(failures) == 0 {
				return want, nil
			}
			e := failures[0]
			failures = failures[1:]
			return nil, fmt.Errorf("wrap: %w", e)
		})
		if err != nil || got != want || time.Since(start) != 4*time.Second {
			t.Fatal("readiness retry", err)
		}
	})
}

func TestBootstrapConnectionBound(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		calls := 0
		_, err := bootstrapConnect(t.Context(), func(ctx context.Context, _ string) (*pgx.Conn, error) {
			calls++
			<-ctx.Done()
			return nil, ctx.Err()
		})
		if err == nil || calls != 5 || time.Since(start) != 15*time.Second {
			t.Fatal("connection attempts exceeded limit", calls, err)
		}
	})
}

// 통문은 기기 등록을 읽기만 하고 msgman은 읽지도 못한다. 재설치해도 같아야 한다.
func TestBootstrapDeviceApprovalsReadOnly(t *testing.T) {
	db := localPool(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	exec := func(q string) {
		t.Helper()
		if _, err := db.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	exec("CREATE ROLE msgman; CREATE ROLE tongmun")
	for range 2 {
		exec(loginSQL)
		exec(installGrants)
	}
	exec("INSERT INTO tongmun.device_approvals(instance,owner,token_hash,approval_revision,expires_at) VALUES('phone','user','synthetic','1',now()+interval '1 hour')")
	for _, tc := range []struct{ role, query, code string }{
		{"tongmun", "SELECT * FROM tongmun.device_approvals", ""},
		{"tongmun", "INSERT INTO tongmun.device_approvals(instance,owner,token_hash,approval_revision,expires_at) VALUES('other','user','other','1',now()+interval '1 hour')", "42501"},
		{"tongmun", "UPDATE tongmun.device_approvals SET revoked_at=now()", "42501"},
		{"tongmun", "DELETE FROM tongmun.device_approvals", "42501"},
		{"tongmun", "TRUNCATE tongmun.device_approvals", "42501"},
		{"msgman", "SELECT * FROM tongmun.device_approvals", "42501"},
	} {
		tx, err := db.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = tx.Exec(ctx, "SET LOCAL ROLE "+tc.role); err != nil {
			t.Fatal(err)
		}
		tag, err := tx.Exec(ctx, tc.query)
		if e := tx.Rollback(ctx); e != nil {
			t.Fatal(e)
		}
		if tc.code == "" {
			if err != nil || tag.RowsAffected() != 1 {
				t.Fatalf("%s %s: rows=%d err=%v", tc.role, tc.query, tag.RowsAffected(), err)
			}
			continue
		}
		var pg *pgconn.PgError
		if !errors.As(err, &pg) || pg.Code != tc.code {
			t.Fatalf("%s %s: got %v want %s", tc.role, tc.query, err, tc.code)
		}
	}
}

func TestBootstrapRejectsPermanentFailures(t *testing.T) {
	for _, cause := range []error{&pgconn.PgError{Code: "28P01"}, &pgconn.ParseConfigError{}, x509.UnknownAuthorityError{}, errors.New("unknown")} {
		calls := 0
		_, err := bootstrapConnect(t.Context(), func(context.Context, string) (*pgx.Conn, error) {
			calls++
			return nil, fmt.Errorf("hidden-detail: %w", cause)
		})
		if err == nil || calls != 1 || strings.Contains(err.Error(), "hidden-detail") {
			t.Fatalf("%T: calls=%d err=%v", cause, calls, err)
		}
	}
}

func TestBootstrapCertMan(t *testing.T) {
	db := localPool(t)
	ctx := context.Background()
	run := func(flag string) error {
		t.Helper()
		t.Setenv("TONGMUN_INIT_CERTMAN", flag)
		_, e := db.Exec(ctx, installIdentities())
		return e
	}
	for _, flag := range []string{"", "false", "TRUE", "1"} {
		if err := run(flag); err != nil {
			t.Fatal(err)
		}
		var n int
		if err := db.QueryRow(ctx, "SELECT count(*) FROM tongmun.approvals").Scan(&n); err != nil || n != 3 {
			t.Fatal("기본 등록 변경", err)
		}
	}
	var first time.Time
	for _, flag := range []string{"true", "true", "false"} {
		if err := run(flag); err != nil {
			t.Fatal(err)
		}
		var expiry time.Time
		if err := db.QueryRow(ctx, `SELECT expires_at FROM tongmun.approvals WHERE instance='certman'
 AND cert_uri='spiffe://tongmun.com/ns/certman/sa/certman' AND publish=ARRAY['certman.status']
 AND subscribe='{}' AND file_limit=0 AND owner IS NULL AND token_hash IS NULL AND revoked_at IS NULL`).Scan(&expiry); err != nil {
			t.Fatal(err)
		}
		if !first.IsZero() && !expiry.Equal(first) {
			t.Fatal("재설치 시 만료 연장")
		}
		first = expiry
	}
	if _, err := db.Exec(ctx, "UPDATE tongmun.approvals SET revoked_at=now() WHERE instance='certman'"); err != nil {
		t.Fatal(err)
	}
	if run("true") == nil {
		t.Fatal("철회된 신원 재승인")
	}
	if err := run("false"); err != nil {
		t.Fatal(err)
	}
}

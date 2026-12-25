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

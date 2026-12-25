package broker

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"html/template"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5/pgxpool"
	tm "github.com/tangine/tangine/go/pkg/tangine"
	service "github.com/tangine/tangstd/go/pkg/errors"
	"github.com/tongmun/tongmun/go/pkg/ui"
)

const localActor = "local@localhost.invalid"

//go:embed status.html
var statusSource string
var statusTemplate = template.Must(template.New("status").Parse(ui.Render(statusSource)))

type statusView struct {
	Observed                    string
	Live                        bool
	Connected, Waiting, Sent    int64
	Accepted, Confirmed         int64
	LastAccepted, LastConfirmed string
}

// 통문 로컬 리스너가 채운 값만 받는다. 8080의 발신 파드는 NetworkPolicy가 제한한다.
func localStatusRequest(r *http.Request) bool {
	port, ok := strings.CutPrefix(r.Host, "localhost:")
	n, err := strconv.ParseUint(port, 10, 16)
	local := r.Header.Values("X-Tongmun-Local-Origin")
	email := r.Header.Values("X-Tongmun-Email")
	origin := r.Header.Values("Origin")
	return r.Method == http.MethodGet && r.URL.RequestURI() == "/msgman/" &&
		ok && err == nil && n >= 1024 && strconv.FormatUint(n, 10) == port &&
		len(local) == 1 && local[0] == "http://"+r.Host &&
		(len(origin) == 0 || len(origin) == 1 && origin[0] == local[0]) &&
		len(email) == 1 && email[0] == localActor && ownerAllowed(localActor)
}

// 한 스냅샷에서 수신자별 배달을 집계한다. 원문과 수신자 식별자는 반환하지 않는다.
func readStatus(ctx context.Context, db *pgxpool.Pool) (statusView, error) {
	var v statusView
	err := db.QueryRow(ctx, `
 SELECT to_char(statement_timestamp() AT TIME ZONE 'Asia/Seoul','YYYY-MM-DD HH24:MI:SS'),
  EXISTS (SELECT 1 FROM tongmun.trman_runtime WHERE singleton AND observed_at >= statement_timestamp()-interval '6 seconds'),
  (SELECT count(*) FROM tongmun.ws_owners WHERE registered_until > statement_timestamp()),
  (SELECT count(*) FROM tongmun.messages WHERE accepted_at >= statement_timestamp()-interval '1 hour'),
  (SELECT count(*) FROM tongmun.deliveries WHERE acked_at >= statement_timestamp()-interval '1 hour'),
  COALESCE((SELECT to_char(max(accepted_at) AT TIME ZONE 'Asia/Seoul','YYYY-MM-DD HH24:MI:SS') FROM tongmun.messages),''),
  COALESCE((SELECT to_char(max(acked_at) AT TIME ZONE 'Asia/Seoul','YYYY-MM-DD HH24:MI:SS') FROM tongmun.deliveries),''),
  count(*) FILTER(WHERE d.delivered_at IS NULL), count(d.delivered_at)
 FROM tongmun.deliveries d JOIN tongmun.messages m USING(publisher,id)
 WHERE d.acked_at IS NULL AND NOT `+late("$1"), unackedFor).Scan(&v.Observed, &v.Live, &v.Connected, &v.Accepted, &v.Confirmed, &v.LastAccepted, &v.LastConfirmed, &v.Waiting, &v.Sent)
	return v, err
}

func renderStatus(v statusView) (string, string, error) {
	var out strings.Builder
	if err := statusTemplate.Execute(&out, v); err != nil {
		return "", "", err
	}
	html := out.String()
	_, rest, _ := strings.Cut(html, "<style>")
	css, _, _ := strings.Cut(rest, "</style>")
	hash := sha256.Sum256([]byte(css))
	return html, "default-src 'none'; style-src 'sha256-" + base64.StdEncoding.EncodeToString(hash[:]) + "'; img-src data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'", nil
}

func StatusPage(c tm.Context, b tm.Backing) error {
	gc, _ := tm.GoContext(c).Value(gin.ContextKey).(*gin.Context)
	unavailable := service.New(503, "unavailable", "메시지 중개 현황을 확인할 수 없습니다")
	if gc == nil || gc.Request == nil {
		return unavailable
	}
	gc.Header("Cache-Control", "no-store")
	gc.Header("Referrer-Policy", "no-referrer")
	gc.Header("X-Content-Type-Options", "nosniff")
	if !localStatusRequest(gc.Request) {
		return service.New(403, "forbidden", "통문 로컬 관리자만 열람할 수 있습니다")
	}
	if opening == nil {
		return unavailable
	}
	ctx, cancel := context.WithTimeout(gc.Request.Context(), 2*time.Second)
	defer cancel()
	v, err := readStatus(ctx, opening)
	if err != nil {
		return unavailable
	}
	html, policy, err := renderStatus(v)
	if err != nil {
		return unavailable
	}
	if err = b.Set(c, "content", html); err != nil {
		return err
	}
	return b.Set(c, "policy", policy)
}

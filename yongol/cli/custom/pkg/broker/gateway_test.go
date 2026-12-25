package broker

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// syntheticCert는 시험에만 쓰는 자체 서명 인증서를 만든다.
func syntheticCert(t *testing.T, name string, from, until time.Time, dns ...string) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: name},
		NotBefore:    from,
		NotAfter:     until,
		DNSNames:     dns,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func encodeCert(cert *x509.Certificate) string {
	return base64.StdEncoding.EncodeToString(cert.Raw)
}

// verifiedRequest는 TLS 검증을 마친 peer의 요청을 흉내 낸다.
func verifiedRequest(peer *x509.Certificate, header http.Header) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "/ws", nil)
	r.TLS = &tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{peer},
		VerifiedChains:   [][]*x509.Certificate{{peer}},
	}
	if header != nil {
		r.Header = header
	}
	return r
}

func TestDelegatedPeer(t *testing.T) {
	now := time.Now()
	from, until := now.Add(-time.Hour), now.Add(time.Hour)
	gateway := syntheticCert(t, "gateway", from, until)
	direct := syntheticCert(t, "direct", from, until)
	outer := syntheticCert(t, "outer", from, until)
	// 길이를 3으로 나눈 나머지가 1이면 base64가 "=="로 끝나 패딩과 남는 비트를 시험할 수 있다.
	for i := 1; len(outer.Raw)%3 != 1; i++ {
		outer = syntheticCert(t, "outer"+strings.Repeat("x", i%30), from, until)
	}
	expired := syntheticCert(t, "expired", now.Add(-2*time.Hour), from)
	future := syntheticCert(t, "future", until, now.Add(2*time.Hour))
	names := make([]string, 1000)
	for i := range names {
		names[i] = fmt.Sprintf("host-%04d.example.test", i)
	}
	large := syntheticCert(t, "large", from, until, names...)
	if len(encodeCert(large)) <= maxDelegated {
		t.Fatal("큰 인증서가 제한보다 작다")
	}

	pin, good := digest(gateway.Raw), encodeCert(outer)
	// 정식 표기의 마지막 글자는 A, Q, g, w 가운데 하나라 1을 더하면 남는 비트만 바뀐다.
	loose := []byte(good)
	loose[len(loose)-3]++
	one := func(v string) http.Header { return http.Header{delegatedHeader: {v}} }

	for _, c := range []struct {
		name   string
		peer   *x509.Certificate
		pin    string
		header http.Header
		want   *x509.Certificate // nil이면 거부
	}{
		{"핀 없는 직접 연결", direct, "", nil, direct},
		{"핀 있는 직접 연결", direct, pin, nil, direct},
		{"핀이 없으면 통문도 직접 연결", gateway, "", nil, gateway},
		{"핀 없이 위임", gateway, "", one(good), nil},
		{"직접 연결의 위조 헤더", direct, pin, one(good), nil},
		{"직접 연결의 소문자 헤더", direct, pin, http.Header{"x-tongmun-client-cert": {good}}, nil},
		{"직접 연결의 빈 헤더", direct, pin, one(""), nil},
		{"직접 연결의 만료", expired, pin, nil, nil},

		{"통문 위임", gateway, pin, one(good), outer},
		{"통문의 소문자 헤더", gateway, pin, http.Header{"x-tongmun-client-cert": {good}}, outer},
		{"통문의 헤더 없음", gateway, pin, nil, nil},
		{"통문의 빈 헤더", gateway, pin, one(""), nil},
		{"중복 값", gateway, pin, http.Header{delegatedHeader: {good, good}}, nil},
		{"대소문자가 다른 중복", gateway, pin, http.Header{delegatedHeader: {good}, "x-tongmun-client-cert": {good}}, nil},
		{"통문 자신을 위임", gateway, pin, one(encodeCert(gateway)), nil},
		{"만료된 위임", gateway, pin, one(encodeCert(expired)), nil},
		{"아직 유효하지 않은 위임", gateway, pin, one(encodeCert(future)), nil},

		{"앞 공백", gateway, pin, one(" " + good), nil},
		{"뒤 공백", gateway, pin, one(good + " "), nil},
		{"중간 줄바꿈", gateway, pin, one(good[:8] + "\r\n" + good[8:]), nil},
		{"패딩 없음", gateway, pin, one(strings.TrimRight(good, "=")), nil},
		{"남는 비트", gateway, pin, one(string(loose)), nil},
		{"base64 아님", gateway, pin, one("!!!!"), nil},
		{"인증서 아님", gateway, pin, one("AAAA"), nil},
		{"쉼표로 이은 둘", gateway, pin, one(good + "," + good), nil},
		{"DER 둘", gateway, pin, one(base64.StdEncoding.EncodeToString(append(append([]byte{}, outer.Raw...), direct.Raw...))), nil},
		{"너무 긴 인증서", gateway, pin, one(encodeCert(large)), nil},

		{"대문자 핀", gateway, strings.ToUpper(pin), one(good), nil},
		{"짧은 핀", direct, pin[:62], nil, nil},
		{"hex가 아닌 핀", direct, strings.Repeat("z", 64), nil, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, ok := delegatedPeer(verifiedRequest(c.peer, c.header), c.pin)
			if ok != (c.want != nil) {
				t.Fatalf("ok = %v, 기대 %v", ok, c.want != nil)
			}
			if ok && !got.Equal(c.want) {
				t.Fatalf("다른 인증서: %s", got.Subject.CommonName)
			}
		})
	}
}

func TestDelegatedPeerUnverified(t *testing.T) {
	now := time.Now()
	gateway := syntheticCert(t, "gateway", now.Add(-time.Hour), now.Add(time.Hour))
	outer := syntheticCert(t, "outer", now.Add(-time.Hour), now.Add(time.Hour))
	peers := []*x509.Certificate{gateway}
	for _, c := range []struct {
		name  string
		state *tls.ConnectionState
	}{
		{"평문", nil},
		{"peer 없음", &tls.ConnectionState{}},
		{"검증된 체인 없음", &tls.ConnectionState{PeerCertificates: peers}},
		{"빈 체인", &tls.ConnectionState{PeerCertificates: peers, VerifiedChains: [][]*x509.Certificate{{}}}},
		{"체인만 있고 peer 없음", &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{peers}}},
		{"다른 인증서의 체인", &tls.ConnectionState{PeerCertificates: peers, VerifiedChains: [][]*x509.Certificate{{outer}}}},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := verifiedRequest(gateway, http.Header{delegatedHeader: {encodeCert(outer)}})
			r.TLS = c.state
			if _, ok := delegatedPeer(r, digest(gateway.Raw)); ok {
				t.Fatal("위임을 받아들였다")
			}
			r.Header = http.Header{}
			if _, ok := delegatedPeer(r, ""); ok {
				t.Fatal("직접 연결을 받아들였다")
			}
		})
	}
}

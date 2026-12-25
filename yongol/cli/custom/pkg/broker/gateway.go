package broker

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"strings"
	"time"
)

// delegatedHeader는 통문이 바깥 연결의 인증서를 넘기는 헤더다.
const delegatedHeader = "X-Tongmun-Client-Cert"

// maxDelegated는 위임 헤더 값(base64)의 최대 길이다.
const maxDelegated = 16 << 10

// delegatedPeer는 접속한 상대의 인증서를 돌려준다. 직접 연결이면 mTLS peer, 핀이 일치하는 통문이면 위임된 인증서다.
// 위임된 인증서의 체인은 통문이 검증했다고 믿는다. URI, EKU, IsCA는 호출자가 확인한다.
func delegatedPeer(r *http.Request, pin string) (*x509.Certificate, bool) {
	peer, gateway, ok := verifiedPeer(r, pin)
	if !ok {
		return nil, false
	}
	values, present := delegatedValues(r.Header)
	if !gateway {
		return peer, !present
	}
	if len(values) != 1 {
		return nil, false
	}
	cert, ok := delegatedCertificate(values[0])
	if !ok || !current(cert, time.Now()) || digest(cert.Raw) == pin {
		return nil, false
	}
	return cert, true
}

// verifiedPeer는 mTLS 검증을 마친 상대의 인증서다. gateway는 핀이 일치하는 통문인지다.
func verifiedPeer(r *http.Request, pin string) (peer *x509.Certificate, gateway, ok bool) {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.VerifiedChains[0]) == 0 {
		return nil, false, false
	}
	// 잘못 적은 핀을 미설정으로 보면 통문이 직접 연결로 통과하므로 모두 거부한다.
	if pin != "" && !validPin(pin) {
		return nil, false, false
	}
	peer = r.TLS.PeerCertificates[0]
	if !peer.Equal(r.TLS.VerifiedChains[0][0]) || !current(peer, time.Now()) {
		return nil, false, false
	}
	return peer, pin != "" && digest(peer.Raw) == pin, true
}

// validPin은 핀이 소문자 hex 64자인지 본다.
func validPin(pin string) bool {
	b, err := hex.DecodeString(pin)
	return err == nil && len(b) == 32 && pin == strings.ToLower(pin)
}

func current(cert *x509.Certificate, now time.Time) bool {
	return !now.Before(cert.NotBefore) && !now.After(cert.NotAfter)
}

func delegatedValues(h http.Header) (values []string, present bool) {
	return headerValues(h, delegatedHeader)
}

// headerValues는 이름의 대소문자와 상관없이 헤더 하나의 값을 모두 모은다. 값이 비어 있어도 있는 것으로 본다.
func headerValues(h http.Header, want string) (values []string, present bool) {
	for name, v := range h {
		if strings.EqualFold(name, want) {
			values, present = append(values, v...), true
		}
	}
	return values, present
}

// delegatedCertificate는 표준 padded base64로 적힌 DER 인증서 하나만 받는다.
func delegatedCertificate(value string) (*x509.Certificate, bool) {
	if value == "" || len(value) > maxDelegated {
		return nil, false
	}
	der, err := base64.StdEncoding.DecodeString(value)
	// 디코더는 줄바꿈과 남는 비트를 눈감아 주므로 다시 적어 견준다.
	if err != nil || base64.StdEncoding.EncodeToString(der) != value {
		return nil, false
	}
	// 뒤에 다른 자료가 붙어 있으면 ParseCertificate가 거부한다.
	cert, err := x509.ParseCertificate(der)
	return cert, err == nil
}

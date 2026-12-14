// Package mtls: mutual TLS between hops (a handshake per connection) and
// authorization of the caller by its SPIFFE ID (a check per request).
// TLS 1.3 only, X25519 only, no session resumption.
package mtls

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"

	"github.com/Wojtke7/zt-bench/internal/metrics"
	"github.com/Wojtke7/zt-bench/internal/pki"
)

type Identity struct {
	cert tls.Certificate
	cas  *x509.CertPool
	id   *url.URL
}

func LoadIdentity(dir string) (*Identity, error) {
	cert, err := tls.LoadX509KeyPair(filepath.Join(dir, pki.TLSCertFile), filepath.Join(dir, pki.TLSKeyFile))
	if err != nil {
		return nil, fmt.Errorf("load service certificate: %w", err)
	}
	caPEM, err := os.ReadFile(filepath.Join(dir, pki.CAFile))
	if err != nil {
		return nil, fmt.Errorf("load CA certificate: %w", err)
	}
	cas := x509.NewCertPool()
	if !cas.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("%s contains no certificate", filepath.Join(dir, pki.CAFile))
	}
	id, err := spiffeID(cert.Leaf)
	if err != nil {
		return nil, fmt.Errorf("service certificate: %w", err)
	}
	return &Identity{cert: cert, cas: cas, id: id}, nil
}

func (i *Identity) ID() string { return i.id.String() }

type HandshakeObserver func(tls.ConnectionState)

func (i *Identity) ServerConfig(observe HandshakeObserver) *tls.Config {
	cfg := i.base(observe)
	cfg.ClientAuth = tls.RequireAndVerifyClientCert
	cfg.ClientCAs = i.cas
	cfg.SessionTicketsDisabled = true // with no client session cache: no resumption
	return cfg
}

// ClientConfig verifies the next hop against the CA and the host name in its URL.
func (i *Identity) ClientConfig(observe HandshakeObserver) *tls.Config {
	cfg := i.base(observe)
	cfg.RootCAs = i.cas
	return cfg
}

func (i *Identity) base(observe HandshakeObserver) *tls.Config {
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS13,
		// pinned: the default list changes between Go releases
		CurvePreferences: []tls.CurveID{tls.X25519},
		Certificates:     []tls.Certificate{i.cert},
	}
	if observe != nil {
		cfg.VerifyConnection = func(cs tls.ConnectionState) error {
			observe(cs)
			return nil
		}
	}
	return cfg
}

// RequireCaller lets a request through only if the verified client
// certificate carries exactly the allowed SPIFFE ID; otherwise 403.
func RequireCaller(allowed string, deny func(reason string)) (func(http.Handler) http.Handler, error) {
	want, err := ParseID(allowed)
	if err != nil {
		return nil, fmt.Errorf("allowed caller: %w", err)
	}
	wantPath := want.Path

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if reason := checkCaller(r, wantPath); reason != "" {
				deny(reason)
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			next.ServeHTTP(w, r)
		})
	}, nil
}

func checkCaller(r *http.Request, wantPath string) string {
	// VerifiedChains, not PeerCertificates: only what crypto/tls verified counts.
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.VerifiedChains[0]) == 0 {
		return metrics.ReasonNoClientCert
	}
	leaf := r.TLS.VerifiedChains[0][0]
	if len(leaf.URIs) != 1 || !isServiceID(leaf.URIs[0]) {
		return metrics.ReasonBadIdentity
	}
	if leaf.URIs[0].Path != wantPath {
		return metrics.ReasonCallerNotAllowed
	}
	return ""
}

func ParseID(s string) (*url.URL, error) {
	u, err := url.Parse(s)
	if err != nil {
		return nil, fmt.Errorf("invalid SPIFFE ID %q: %w", s, err)
	}
	if !isServiceID(u) {
		return nil, fmt.Errorf("invalid SPIFFE ID %q: want spiffe://%s/svc/<name>", s, pki.TrustDomain)
	}
	return u, nil
}

func isServiceID(u *url.URL) bool {
	return u.Scheme == "spiffe" &&
		u.Host == pki.TrustDomain &&
		len(u.Path) > 1 && u.Path[0] == '/' &&
		u.User == nil && u.RawQuery == "" && u.Fragment == "" && u.Opaque == ""
}

func spiffeID(cert *x509.Certificate) (*url.URL, error) {
	if cert == nil {
		return nil, errors.New("no parsed certificate")
	}
	if len(cert.URIs) != 1 {
		return nil, fmt.Errorf("want exactly one URI SAN, got %d", len(cert.URIs))
	}
	if !isServiceID(cert.URIs[0]) {
		return nil, fmt.Errorf("URI SAN %q is not a SPIFFE ID of trust domain %s", cert.URIs[0], pki.TrustDomain)
	}
	return cert.URIs[0], nil
}

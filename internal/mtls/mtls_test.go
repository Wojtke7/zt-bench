package mtls

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Wojtke7/zt-bench/internal/metrics"
	"github.com/Wojtke7/zt-bench/internal/pki"
)

func window() (time.Time, time.Time) {
	now := time.Now().UTC().Truncate(time.Second)
	return now.Add(-pki.Backdate), now.Add(time.Hour)
}

// writeIdentity stores a service directory as cmd/pki would.
func writeIdentity(t *testing.T, ca *pki.CA, leaf *pki.Leaf) string {
	t.Helper()
	dir := t.TempDir()
	keyPEM, err := pki.PrivateKeyPEM(leaf.Key)
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{
		pki.TLSCertFile: pki.CertPEM(leaf.Cert),
		pki.TLSKeyFile:  keyPEM,
		pki.CAFile:      pki.CertPEM(ca.Cert),
	} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func newCA(t *testing.T) *pki.CA {
	t.Helper()
	nb, na := window()
	ca, err := pki.NewCA("test CA", nb, na)
	if err != nil {
		t.Fatal(err)
	}
	return ca
}

func issue(t *testing.T, ca *pki.CA, spec pki.LeafSpec) *pki.Leaf {
	t.Helper()
	leaf, err := ca.Issue(spec)
	if err != nil {
		t.Fatal(err)
	}
	return leaf
}

func TestParseID(t *testing.T) {
	valid := []string{
		"spiffe://thesis.local/svc/s1",
		"spiffe://thesis.local/svc/edge",
	}
	for _, s := range valid {
		if _, err := ParseID(s); err != nil {
			t.Errorf("ParseID(%q): %v", s, err)
		}
	}
	invalid := []string{
		"",
		"s1",
		"/svc/s1",
		"https://thesis.local/svc/s1",             // wrong scheme
		"spiffe://other.local/svc/s1",             // wrong trust domain
		"spiffe://thesis.local",                   // no path
		"spiffe://thesis.local/",                  // empty path
		"spiffe://thesis.local/svc/s1?x=1",        // query
		"spiffe://thesis.local/svc/s1#frag",       // fragment
		"spiffe://user@thesis.local/svc/s1",       // userinfo
		"spiffe://thesis.local.evil.com/svc/s1",   // suffix trick
		"spiffe://THESIS.LOCAL.evil/svc/s1",       // another host
		"spiffe:thesis.local/svc/s1",              // opaque form
		"spiffe://thesis.local:8080/svc/s1",       // port is part of the host
		" spiffe://thesis.local/svc/s1",           // leading space
		"spiffe://thesis.local/svc/s1\nX-Evil: 1", // control character
	}
	for _, s := range invalid {
		if _, err := ParseID(s); err == nil {
			t.Errorf("ParseID(%q) accepted an invalid ID", s)
		}
	}
}

// requestFrom fakes a request whose connection was authenticated with certs
// (verified) or merely presented them (unverified).
func requestFrom(verified bool, certs ...*x509.Certificate) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "/hop", nil)
	r.TLS = &tls.ConnectionState{PeerCertificates: certs}
	if verified && len(certs) > 0 {
		r.TLS.VerifiedChains = [][]*x509.Certificate{certs}
	}
	return r
}

func TestCheckCaller(t *testing.T) {
	ca := newCA(t)
	nb, na := window()
	cert := func(mutate func(*pki.LeafSpec)) *x509.Certificate {
		spec := pki.ServiceSpec("s1", nb, na)
		if mutate != nil {
			mutate(&spec)
		}
		return issue(t, ca, spec).Cert
	}
	const want = "/svc/s1"

	plain := httptest.NewRequest(http.MethodPost, "/hop", nil) // no TLS at all

	cases := []struct {
		name string
		req  *http.Request
		want string
	}{
		{"allowed caller", requestFrom(true, cert(nil)), ""},
		{"plain HTTP request", plain, metrics.ReasonNoClientCert},
		{"TLS without client certificate", requestFrom(true), metrics.ReasonNoClientCert},
		// A certificate that was presented but not verified is not an identity.
		{"certificate presented but not verified", requestFrom(false, cert(nil)), metrics.ReasonNoClientCert},
		{"other service", requestFrom(true, cert(func(s *pki.LeafSpec) {
			s.URIs = []*url.URL{pki.ServiceURI(pki.TrustDomain, "s3")}
		})), metrics.ReasonCallerNotAllowed},
		{"name with the allowed name as prefix", requestFrom(true, cert(func(s *pki.LeafSpec) {
			s.URIs = []*url.URL{pki.ServiceURI(pki.TrustDomain, "s10")}
		})), metrics.ReasonCallerNotAllowed},
		{"other trust domain", requestFrom(true, cert(func(s *pki.LeafSpec) {
			s.URIs = []*url.URL{pki.ServiceURI("other.local", "s1")}
		})), metrics.ReasonBadIdentity},
		{"two URI SANs", requestFrom(true, cert(func(s *pki.LeafSpec) {
			s.URIs = append(s.URIs, pki.ServiceURI(pki.TrustDomain, "s2"))
		})), metrics.ReasonBadIdentity},
		{"no URI SAN", requestFrom(true, cert(func(s *pki.LeafSpec) { s.URIs = nil })), metrics.ReasonBadIdentity},
		{"non-SPIFFE URI SAN", requestFrom(true, cert(func(s *pki.LeafSpec) {
			s.URIs = []*url.URL{{Scheme: "https", Host: pki.TrustDomain, Path: "/svc/s1"}}
		})), metrics.ReasonBadIdentity},
		// The DNS SAN is not an identity for authorization.
		{"right DNS name, wrong SPIFFE ID", requestFrom(true, cert(func(s *pki.LeafSpec) {
			s.DNSNames = []string{"s1"}
			s.URIs = []*url.URL{pki.ServiceURI(pki.TrustDomain, "s3")}
		})), metrics.ReasonCallerNotAllowed},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := checkCaller(tc.req, want); got != tc.want {
				t.Errorf("checkCaller = %q, want %q", got, tc.want)
			}
		})
	}
}

// The per-request check must not allocate: its cost is part of what is measured.
func TestCheckCallerDoesNotAllocate(t *testing.T) {
	ca := newCA(t)
	nb, na := window()
	r := requestFrom(true, issue(t, ca, pki.ServiceSpec("s1", nb, na)).Cert)
	if allocs := testing.AllocsPerRun(100, func() { _ = checkCaller(r, "/svc/s1") }); allocs != 0 {
		t.Errorf("checkCaller allocates %.0f objects per call, want 0", allocs)
	}
}

func TestRequireCallerMiddleware(t *testing.T) {
	ca := newCA(t)
	nb, na := window()
	s1 := issue(t, ca, pki.ServiceSpec("s1", nb, na)).Cert
	s3 := issue(t, ca, pki.ServiceSpec("s3", nb, na)).Cert

	var denied []string
	wrap, err := RequireCaller("spiffe://thesis.local/svc/s1", func(reason string) { denied = append(denied, reason) })
	if err != nil {
		t.Fatal(err)
	}
	reached := 0
	h := wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reached++
		w.WriteHeader(http.StatusOK)
	}))

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, requestFrom(true, s1))
	if rec.Code != http.StatusOK || reached != 1 {
		t.Errorf("allowed caller: status %d, handler reached %d times", rec.Code, reached)
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, requestFrom(true, s3))
	if rec.Code != http.StatusForbidden {
		t.Errorf("wrong caller: status %d, want 403", rec.Code)
	}
	if reached != 1 {
		t.Error("handler ran for a denied request")
	}
	if strings.TrimSpace(rec.Body.String()) != "forbidden" {
		t.Errorf("403 body = %q, want a fixed body without details", rec.Body.String())
	}
	if len(denied) != 1 || denied[0] != metrics.ReasonCallerNotAllowed {
		t.Errorf("deny callback got %v, want [%s]", denied, metrics.ReasonCallerNotAllowed)
	}

	if _, err := RequireCaller("s1", func(string) {}); err == nil {
		t.Error("RequireCaller accepted an allowed caller that is not a SPIFFE ID")
	}
}

func TestLoadIdentity(t *testing.T) {
	ca := newCA(t)
	nb, na := window()

	t.Run("valid directory", func(t *testing.T) {
		id, err := LoadIdentity(writeIdentity(t, ca, issue(t, ca, pki.ServiceSpec("s2", nb, na))))
		if err != nil {
			t.Fatalf("LoadIdentity: %v", err)
		}
		if id.ID() != "spiffe://thesis.local/svc/s2" {
			t.Errorf("ID = %q", id.ID())
		}
	})
	t.Run("missing directory", func(t *testing.T) {
		if _, err := LoadIdentity(filepath.Join(t.TempDir(), "nope")); err == nil {
			t.Error("loaded an identity from a missing directory")
		}
	})
	t.Run("missing CA", func(t *testing.T) {
		dir := writeIdentity(t, ca, issue(t, ca, pki.ServiceSpec("s2", nb, na)))
		os.Remove(filepath.Join(dir, pki.CAFile))
		if _, err := LoadIdentity(dir); err == nil {
			t.Error("loaded an identity without a CA")
		}
	})
	t.Run("empty CA file", func(t *testing.T) {
		dir := writeIdentity(t, ca, issue(t, ca, pki.ServiceSpec("s2", nb, na)))
		os.WriteFile(filepath.Join(dir, pki.CAFile), []byte("not a certificate"), 0o600)
		if _, err := LoadIdentity(dir); err == nil {
			t.Error("loaded an identity with an unparsable CA")
		}
	})
	t.Run("key of another certificate", func(t *testing.T) {
		dir := writeIdentity(t, ca, issue(t, ca, pki.ServiceSpec("s2", nb, na)))
		otherKey, _ := pki.PrivateKeyPEM(issue(t, ca, pki.ServiceSpec("s3", nb, na)).Key)
		os.WriteFile(filepath.Join(dir, pki.TLSKeyFile), otherKey, 0o600)
		if _, err := LoadIdentity(dir); err == nil {
			t.Error("loaded a certificate with a key that does not belong to it")
		}
	})
	t.Run("certificate without SPIFFE ID", func(t *testing.T) {
		spec := pki.ServiceSpec("s2", nb, na)
		spec.URIs = nil
		if _, err := LoadIdentity(writeIdentity(t, ca, issue(t, ca, spec))); err == nil {
			t.Error("loaded a service certificate without a SPIFFE ID")
		}
	})
}

// The pinned TLS parameters.
func TestTLSConfigs(t *testing.T) {
	ca := newCA(t)
	nb, na := window()
	id, err := LoadIdentity(writeIdentity(t, ca, issue(t, ca, pki.ServiceSpec("s2", nb, na))))
	if err != nil {
		t.Fatal(err)
	}
	observed := 0
	srv := id.ServerConfig(func(tls.ConnectionState) { observed++ })
	cli := id.ClientConfig(nil)

	for name, cfg := range map[string]*tls.Config{"server": srv, "client": cli} {
		if cfg.MinVersion != tls.VersionTLS13 {
			t.Errorf("%s: MinVersion = %x, want TLS 1.3", name, cfg.MinVersion)
		}
		if len(cfg.CurvePreferences) != 1 || cfg.CurvePreferences[0] != tls.X25519 {
			t.Errorf("%s: CurvePreferences = %v, want [X25519]", name, cfg.CurvePreferences)
		}
		if len(cfg.Certificates) != 1 {
			t.Errorf("%s: %d certificates, want 1", name, len(cfg.Certificates))
		}
		if cfg.InsecureSkipVerify {
			t.Errorf("%s: verification is disabled", name)
		}
	}

	if srv.ClientAuth != tls.RequireAndVerifyClientCert || srv.ClientCAs == nil {
		t.Error("server does not require and verify a client certificate")
	}
	if !srv.SessionTicketsDisabled {
		t.Error("server issues session tickets; resumption must be impossible")
	}
	if cli.ClientSessionCache != nil {
		t.Error("client keeps a session cache; resumption must be impossible")
	}
	if cli.RootCAs == nil {
		t.Error("client has no RootCAs: it would trust the system pool")
	}
	if cli.ServerName != "" {
		t.Error("client pins a ServerName; it must come from the URL of the next hop")
	}
	if cli.VerifyConnection != nil {
		t.Error("client without an observer must not set VerifyConnection")
	}

	if err := srv.VerifyConnection(tls.ConnectionState{}); err != nil || observed != 1 {
		t.Errorf("observer: err=%v calls=%d, want nil and 1", err, observed)
	}
}

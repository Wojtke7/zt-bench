package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"slices"
	"strings"
	"testing"
	"time"
)

func testWindow() (notBefore, notAfter time.Time) {
	now := time.Now().UTC().Truncate(time.Second)
	return now.Add(-Backdate), now.Add(24 * time.Hour)
}

func newTestCA(t *testing.T) *CA {
	t.Helper()
	nb, na := testWindow()
	ca, err := NewCA("test CA", nb, na)
	if err != nil {
		t.Fatalf("NewCA: %v", err)
	}
	return ca
}

func TestCAProperties(t *testing.T) {
	ca := newTestCA(t)
	c := ca.Cert
	if !c.IsCA || !c.BasicConstraintsValid {
		t.Error("CA certificate is not marked as a CA")
	}
	if !c.MaxPathLenZero || c.MaxPathLen != 0 {
		t.Errorf("CA path length = %d (zero=%t), want 0: it must sign leaves only", c.MaxPathLen, c.MaxPathLenZero)
	}
	if c.KeyUsage&x509.KeyUsageCertSign == 0 {
		t.Error("CA lacks KeyUsage certSign")
	}
	if c.KeyUsage&x509.KeyUsageDigitalSignature != 0 {
		t.Error("CA must not be usable as a TLS end-entity key")
	}
	if err := c.CheckSignatureFrom(c); err != nil {
		t.Errorf("CA is not self-signed: %v", err)
	}
}

func checkServiceCert(t *testing.T, cert *x509.Certificate, name string, notBefore, notAfter time.Time) {
	t.Helper()
	wantURI := "spiffe://" + TrustDomain + "/svc/" + name
	if len(cert.URIs) != 1 || cert.URIs[0].String() != wantURI {
		t.Errorf("%s: URI SANs = %v, want exactly [%s]", name, cert.URIs, wantURI)
	}
	if !slices.Equal(cert.DNSNames, []string{name}) {
		t.Errorf("%s: DNS SANs = %v, want [%s]", name, cert.DNSNames, name)
	}
	if len(cert.IPAddresses) != 0 || len(cert.EmailAddresses) != 0 {
		t.Errorf("%s: unexpected IP/email SANs", name)
	}
	if !slices.Equal(cert.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}) {
		t.Errorf("%s: EKU = %v, want [serverAuth clientAuth]", name, cert.ExtKeyUsage)
	}
	if cert.KeyUsage != x509.KeyUsageDigitalSignature {
		t.Errorf("%s: KeyUsage = %v, want digitalSignature only", name, cert.KeyUsage)
	}
	if cert.IsCA {
		t.Errorf("%s: leaf is marked as a CA", name)
	}
	pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		t.Errorf("%s: public key is %T, want ECDSA P-256", name, cert.PublicKey)
	}
	if cert.SignatureAlgorithm != x509.ECDSAWithSHA256 {
		t.Errorf("%s: signature algorithm = %v, want ECDSA-SHA256", name, cert.SignatureAlgorithm)
	}
	if !cert.NotBefore.Equal(notBefore) || !cert.NotAfter.Equal(notAfter) {
		t.Errorf("%s: validity = %v .. %v, want %v .. %v", name, cert.NotBefore, cert.NotAfter, notBefore, notAfter)
	}
}

func TestServiceCertificate(t *testing.T) {
	ca := newTestCA(t)
	nb, na := testWindow()
	leaf, err := ca.Issue(ServiceSpec("s1", nb, na))
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	checkServiceCert(t, leaf.Cert, "s1", nb, na)

	// Valid in both roles: as a server named s1 and as a client.
	for _, usage := range []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth} {
		opts := x509.VerifyOptions{Roots: ca.Pool(), KeyUsages: []x509.ExtKeyUsage{usage}}
		if usage == x509.ExtKeyUsageServerAuth {
			opts.DNSName = "s1"
		}
		if _, err := leaf.Cert.Verify(opts); err != nil {
			t.Errorf("verify for usage %v: %v", usage, err)
		}
	}
	// A server certificate must not be valid for another service's name.
	if _, err := leaf.Cert.Verify(x509.VerifyOptions{Roots: ca.Pool(), DNSName: "s2"}); err == nil {
		t.Error("certificate of s1 verified for DNS name s2")
	}
	// The private key belongs to the certificate.
	if !leaf.Key.PublicKey.Equal(leaf.Cert.PublicKey) {
		t.Error("private key does not match the certificate")
	}
}

// Each defective certificate has its one defect and is otherwise standard.
func TestNegativeClientCertsStatic(t *testing.T) {
	ca := newTestCA(t)
	nb, na := testWindow()
	negs, err := NegativeClientCerts(ca, "edge", nb, na)
	if err != nil {
		t.Fatalf("NegativeClientCerts: %v", err)
	}
	byName := map[string]Negative{}
	for _, n := range negs {
		byName[n.Name] = n
	}
	for _, want := range []string{"foreign-ca", "server-auth-only", "expired", "wrong-trust-domain", "two-uris", "no-eku"} {
		if _, ok := byName[want]; !ok {
			t.Fatalf("missing negative case %q", want)
		}
	}
	clientAuth := x509.VerifyOptions{Roots: ca.Pool(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	stdURI := ServiceURI(TrustDomain, "edge").String()

	t.Run("foreign-ca", func(t *testing.T) {
		c := byName["foreign-ca"].Leaf.Cert
		checkServiceCert(t, c, "edge", nb, na) // identical to a real certificate...
		var unknown x509.UnknownAuthorityError
		if _, err := c.Verify(clientAuth); !errors.As(err, &unknown) {
			t.Errorf("verify error = %v, want unknown authority", err) // ...but from another CA
		}
		if !byName["foreign-ca"].ForceSend {
			t.Error("foreign-ca must be marked ForceSend")
		}
	})
	t.Run("server-auth-only", func(t *testing.T) {
		c := byName["server-auth-only"].Leaf.Cert
		if !slices.Equal(c.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}) {
			t.Errorf("EKU = %v, want [serverAuth]", c.ExtKeyUsage)
		}
		var invalid x509.CertificateInvalidError
		if _, err := c.Verify(clientAuth); !errors.As(err, &invalid) || invalid.Reason != x509.IncompatibleUsage {
			t.Errorf("verify error = %v, want incompatible usage", err)
		}
	})
	t.Run("expired", func(t *testing.T) {
		c := byName["expired"].Leaf.Cert
		if !c.NotAfter.Before(time.Now()) {
			t.Errorf("NotAfter = %v is not in the past", c.NotAfter)
		}
		var invalid x509.CertificateInvalidError
		if _, err := c.Verify(clientAuth); !errors.As(err, &invalid) || invalid.Reason != x509.Expired {
			t.Errorf("verify error = %v, want expired", err)
		}
	})
	t.Run("wrong-trust-domain", func(t *testing.T) {
		c := byName["wrong-trust-domain"].Leaf.Cert
		if _, err := c.Verify(clientAuth); err != nil {
			t.Errorf("must pass chain verification (the defect is the identity): %v", err)
		}
		if len(c.URIs) != 1 || c.URIs[0].Host == TrustDomain || c.URIs[0].Path != "/svc/edge" {
			t.Errorf("URIs = %v, want one URI for /svc/edge in another trust domain", c.URIs)
		}
	})
	t.Run("two-uris", func(t *testing.T) {
		c := byName["two-uris"].Leaf.Cert
		if _, err := c.Verify(clientAuth); err != nil {
			t.Errorf("must pass chain verification: %v", err)
		}
		if len(c.URIs) != 2 || c.URIs[0].String() != stdURI {
			t.Errorf("URIs = %v, want the real identity plus a second URI", c.URIs)
		}
	})
	t.Run("no-eku", func(t *testing.T) {
		c := byName["no-eku"].Leaf.Cert
		if len(c.ExtKeyUsage) != 0 || len(c.UnknownExtKeyUsage) != 0 {
			t.Errorf("EKU = %v, want no EKU extension", c.ExtKeyUsage)
		}
		if _, err := c.Verify(clientAuth); err != nil {
			t.Errorf("Go is expected to accept a certificate without EKU: %v", err)
		}
	})
}

// tlsServer accepts mTLS connections like a hop does (TLS 1.3, client
// certificate required and verified) and answers one line per connection.
func tlsServer(t *testing.T, ca *CA, server *Leaf) string {
	t.Helper()
	cfg := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519},
		Certificates:     []tls.Certificate{server.TLSCertificate()},
		ClientAuth:       tls.RequireAndVerifyClientCert,
		ClientCAs:        ca.Pool(),
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				// The handshake runs on first use; a rejected client never
				// gets the greeting.
				if _, err := io.WriteString(c, "hello\n"); err != nil {
					return
				}
			}(conn)
		}
	}()
	return ln.Addr().String()
}

// dialAndRead connects as a client and reads the greeting. In TLS 1.3 the
// client finishes its handshake before the server has checked the client
// certificate, so a rejection only shows up when reading.
func dialAndRead(addr string, ca *CA, serverName string, client *Leaf, forceSend bool) error {
	cfg := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519},
		RootCAs:          ca.Pool(),
		ServerName:       serverName,
	}
	if client != nil {
		cert := client.TLSCertificate()
		if forceSend {
			cfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &cert, nil }
		} else {
			cfg.Certificates = []tls.Certificate{cert}
		}
	}
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", addr, cfg)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 6)
	_, err = io.ReadFull(conn, buf)
	return err
}

// The material in a real TLS 1.3 handshake.
func TestMaterialInRealHandshake(t *testing.T) {
	ca := newTestCA(t)
	nb, na := testWindow()
	issue := func(name string) *Leaf {
		l, err := ca.Issue(ServiceSpec(name, nb, na))
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	s1, edge := issue("s1"), issue("edge")
	addr := tlsServer(t, ca, s1)

	t.Run("valid service certificates", func(t *testing.T) {
		if err := dialAndRead(addr, ca, "s1", edge, false); err != nil {
			t.Errorf("edge -> s1 with valid certificates: %v", err)
		}
	})
	t.Run("client verifies the server name", func(t *testing.T) {
		err := dialAndRead(addr, ca, "s2", edge, false)
		var hostErr x509.HostnameError
		if !errors.As(err, &hostErr) {
			t.Errorf("dialing s1 as %q: err = %v, want hostname mismatch", "s2", err)
		}
	})
	t.Run("no client certificate", func(t *testing.T) {
		if err := dialAndRead(addr, ca, "s1", nil, false); err == nil || !strings.Contains(err.Error(), "certificate required") {
			t.Errorf("err = %v, want remote alert 'certificate required'", err)
		}
	})

	negs, err := NegativeClientCerts(ca, "edge", nb, na)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range negs {
		t.Run(n.Name, func(t *testing.T) {
			err := dialAndRead(addr, ca, "s1", n.Leaf, n.ForceSend)
			switch n.Expect {
			case ExpectHandshakeRejected:
				if err == nil {
					t.Fatalf("handshake accepted a certificate that must be rejected (%s)", n.Description)
				}
				if !strings.Contains(err.Error(), "remote error: tls:") {
					t.Errorf("err = %v, want a TLS alert from the server", err)
				}
			case ExpectAuthzDenied, ExpectAccepted:
				// The TLS layer accepts these; ExpectAuthzDenied ones are
				// stopped later by caller authorization.
				if err != nil {
					t.Errorf("handshake failed, want success at TLS level: %v", err)
				}
			default:
				t.Fatalf("unknown expectation %q", n.Expect)
			}
		})
	}

	// Without ForceSend the foreign-CA case degrades into "no certificate":
	// the client does not send a certificate the server did not ask for.
	t.Run("foreign-ca without ForceSend sends nothing", func(t *testing.T) {
		for _, n := range negs {
			if n.Name != "foreign-ca" {
				continue
			}
			err := dialAndRead(addr, ca, "s1", n.Leaf, false)
			if err == nil || !strings.Contains(err.Error(), "certificate required") {
				t.Errorf("err = %v, want 'certificate required' (certificate not sent)", err)
			}
		}
	})
}

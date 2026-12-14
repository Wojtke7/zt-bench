package bench

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Wojtke7/zt-bench/internal/config"
	"github.com/Wojtke7/zt-bench/internal/hop"
	"github.com/Wojtke7/zt-bench/internal/jwtauth"
	"github.com/Wojtke7/zt-bench/internal/metrics"
	"github.com/Wojtke7/zt-bench/internal/mtls"
	"github.com/Wojtke7/zt-bench/internal/pki"
)

type material struct {
	dir         string
	edge, s1    *mtls.Identity
	internalKey *ecdsa.PrivateKey
	internalPub *ecdsa.PublicKey
	externalPub *ecdsa.PublicKey
	external    string // the external token, as the load generator sends it
	internal    string // a valid internal token, as Edge mints it
}

func setup(b *testing.B) *material {
	b.Helper()
	dir := filepath.Join(b.TempDir(), "pki")
	if err := pki.Generate(dir, pki.Options{Hops: 1, Validity: 24 * time.Hour, Subject: "user-1"}); err != nil {
		b.Fatal(err)
	}
	m := &material{dir: dir}
	var err error
	must := func(e error) {
		if e != nil {
			b.Fatal(e)
		}
	}
	m.edge, err = mtls.LoadIdentity(filepath.Join(dir, "edge"))
	must(err)
	m.s1, err = mtls.LoadIdentity(filepath.Join(dir, "s1"))
	must(err)
	m.internalKey, err = jwtauth.LoadPrivateKey(filepath.Join(dir, "edge", pki.JWTInternalKeyFile))
	must(err)
	m.internalPub, err = jwtauth.LoadPublicKey(filepath.Join(dir, "s1", pki.JWTInternalPubFile))
	must(err)
	m.externalPub, err = jwtauth.LoadPublicKey(filepath.Join(dir, "edge", pki.JWTExternalPubFile))
	must(err)
	raw, err := readFile(filepath.Join(dir, pki.ClientDir, pki.ExternalTokenFile))
	must(err)
	m.external = strings.TrimSpace(raw)
	// One hour: longer than any benchmark run, so the token stays valid.
	m.internal, err = jwtauth.NewSigner(m.internalKey, time.Hour).Mint("user-1")
	must(err)
	return m
}

// Fixed work of the last hop (calibration of WORK_ROUNDS).

func BenchmarkWork1000Rounds(b *testing.B) {
	for i := 0; i < b.N; i++ {
		hop.Work(1000)
	}
}

// JWT: the primitives and the service's own verification and minting.

// Raw ES256 primitives, for decomposing the token costs below.
func BenchmarkECDSAP256Sign(b *testing.B) {
	m := setup(b)
	digest := sha256.Sum256([]byte("zt-bench"))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := ecdsa.SignASN1(rand.Reader, m.internalKey, digest[:]); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkECDSAP256Verify(b *testing.B) {
	m := setup(b)
	digest := sha256.Sum256([]byte("zt-bench"))
	sig, err := ecdsa.SignASN1(rand.Reader, m.internalKey, digest[:])
	if err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if !ecdsa.VerifyASN1(m.internalPub, digest[:], sig) {
			b.Fatal("signature does not verify")
		}
	}
}

// What every hop does per request: parse, verify the signature, validate
// the claims of the internal token.
func BenchmarkJWTVerifyInternal(b *testing.B) {
	m := setup(b)
	v := jwtauth.NewVerifier(m.internalPub, jwtauth.InternalIssuer, jwtauth.InternalAudience)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := v.Verify(m.internal); err != nil {
			b.Fatal(err)
		}
	}
}

// What Edge does per request, part 1: verify the external token.
func BenchmarkJWTVerifyExternal(b *testing.B) {
	m := setup(b)
	v := jwtauth.NewVerifier(m.externalPub, jwtauth.ExternalIssuer, jwtauth.ExternalAudience)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := v.Verify(m.external); err != nil {
			b.Fatal(err)
		}
	}
}

// What Edge does per request, part 2: mint the internal token.
func BenchmarkJWTMintInternal(b *testing.B) {
	m := setup(b)
	s := jwtauth.NewSigner(m.internalKey, time.Minute)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := s.Mint("user-1"); err != nil {
			b.Fatal(err)
		}
	}
}

// The security layers as registered in a node, around an empty handler.

type nopWriter struct{ h http.Header }

func (w *nopWriter) Header() http.Header         { return w.h }
func (w *nopWriter) Write(p []byte) (int, error) { return len(p), nil }
func (w *nopWriter) WriteHeader(int)             {}

var nopHandler = http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})

func layerRequest(auth string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "/hop", nil)
	if auth != "" {
		r.Header.Set("Authorization", auth)
	}
	return r
}

func benchLayer(b *testing.B, h http.Handler, r *http.Request, st *metrics.Stats) {
	b.Helper()
	w := &nopWriter{h: http.Header{}}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		h.ServeHTTP(w, r)
	}
	b.StopTimer()
	if st.AuthzDenied.Total() != 0 {
		b.Fatalf("layer denied %d requests; the benchmark measured the refusal path", st.AuthzDenied.Total())
	}
}

// Hop, JWT on: verify the internal token, check scope, keep it for the next hop.
func BenchmarkLayerJWTVerify(b *testing.B) {
	m := setup(b)
	st := metrics.New()
	v := jwtauth.NewVerifier(m.internalPub, jwtauth.InternalIssuer, jwtauth.InternalAudience)
	h := jwtauth.VerifyInternal(v, jwtauth.ScopeHopInvoke, st)(nopHandler)
	benchLayer(b, h, layerRequest("Bearer "+m.internal), st)
}

// Edge, JWT on: verify the external token and mint the internal one.
func BenchmarkLayerJWTExchange(b *testing.B) {
	m := setup(b)
	st := metrics.New()
	v := jwtauth.NewVerifier(m.externalPub, jwtauth.ExternalIssuer, jwtauth.ExternalAudience)
	h := jwtauth.ExchangeAtEdge(v, jwtauth.NewSigner(m.internalKey, time.Minute), jwtauth.ScopeHopInvoke, st)(nopHandler)
	benchLayer(b, h, layerRequest("Bearer "+m.external), st)
}

// Hop, mTLS on: authorize the caller by the SPIFFE ID of its verified certificate.
func BenchmarkLayerCallerAuthz(b *testing.B) {
	m := setup(b)
	st := metrics.New()
	wrap, err := mtls.RequireCaller(m.edge.ID(), st.AuthzDenied.Inc)
	if err != nil {
		b.Fatal(err)
	}
	edgeCert := loadCert(b, filepath.Join(m.dir, "edge", pki.TLSCertFile))
	r := layerRequest("")
	r.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{edgeCert}}}
	benchLayer(b, wrap(nopHandler), r, st)
}

// TLS on loopback, with the service's own TLS configuration.

func tlsClientConfig(m *material) *tls.Config {
	cfg := m.edge.ClientConfig(nil)
	cfg.ServerName = "s1" // the certificate names the service, the test dials 127.0.0.1
	return cfg
}

func serveTLS(b *testing.B, cfg *tls.Config, handle func(net.Conn)) net.Listener {
	b.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go handle(conn)
		}
	}()
	return ln
}

// handshakeOnly writes one byte: in TLS 1.3 the client learns that its
// certificate was accepted only on its first read.
func handshakeOnly(c net.Conn) {
	defer c.Close()
	if _, err := c.Write([]byte{1}); err != nil {
		return
	}
}

func benchHandshake(b *testing.B, serverCfg, clientCfg *tls.Config, wantResumed bool) {
	b.Helper()
	ln := serveTLS(b, serverCfg, handshakeOnly)
	addr := ln.Addr().String()
	one := make([]byte, 1)
	dial := func() tls.ConnectionState {
		conn, err := tls.Dial("tcp", addr, clientCfg)
		if err != nil {
			b.Fatal(err)
		}
		if _, err := io.ReadFull(conn, one); err != nil {
			b.Fatalf("server rejected the client: %v", err)
		}
		cs := conn.ConnectionState()
		conn.Close()
		return cs
	}
	dial() // warm up; with a session cache this also stores the ticket
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if cs := dial(); cs.DidResume != wantResumed {
			b.Fatalf("resumed = %t, want %t", cs.DidResume, wantResumed)
		}
	}
}

// TCP connect + full mTLS handshake, both sides.
func BenchmarkMTLSHandshakeFull(b *testing.B) {
	m := setup(b)
	benchHandshake(b, m.s1.ServerConfig(nil), tlsClientConfig(m), false)
}

// Reference only: the experiment disables resumption.
func BenchmarkMTLSHandshakeResumed(b *testing.B) {
	m := setup(b)
	serverCfg := m.s1.ServerConfig(nil)
	serverCfg.SessionTicketsDisabled = false
	clientCfg := tlsClientConfig(m)
	clientCfg.ClientSessionCache = tls.NewLRUClientSessionCache(1)
	benchHandshake(b, serverCfg, clientCfg, true)
}

// Baseline for the two above: TCP connect and close, no TLS.
func BenchmarkTCPConnect(b *testing.B) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go handshakeOnly(conn)
		}
	}()
	one := make([]byte, 1)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		conn, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			b.Fatal(err)
		}
		if _, err := io.ReadFull(conn, one); err != nil {
			b.Fatal(err)
		}
		conn.Close()
	}
}

// Approximate wire sizes of one request and response between hops.
const (
	wireRequestBytes  = 512
	wireResponseBytes = 384
)

func echo(c net.Conn) {
	defer c.Close()
	req, resp := make([]byte, wireRequestBytes), make([]byte, wireResponseBytes)
	for {
		if _, err := io.ReadFull(c, req); err != nil {
			return
		}
		if _, err := c.Write(resp); err != nil {
			return
		}
	}
}

func benchRoundTrip(b *testing.B, conn net.Conn) {
	b.Helper()
	defer conn.Close()
	req, resp := make([]byte, wireRequestBytes), make([]byte, wireResponseBytes)
	b.SetBytes(wireRequestBytes + wireResponseBytes)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := conn.Write(req); err != nil {
			b.Fatal(err)
		}
		if _, err := io.ReadFull(conn, resp); err != nil {
			b.Fatal(err)
		}
	}
}

// One exchange on an established connection, without and with TLS.
func BenchmarkRoundTripPlain(b *testing.B) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go echo(conn)
		}
	}()
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		b.Fatal(err)
	}
	benchRoundTrip(b, conn)
}

func BenchmarkRoundTripTLS(b *testing.B) {
	m := setup(b)
	ln := serveTLS(b, m.s1.ServerConfig(nil), echo)
	conn, err := tls.Dial("tcp", ln.Addr().String(), tlsClientConfig(m))
	if err != nil {
		b.Fatal(err)
	}
	benchRoundTrip(b, conn)
}

// One request crossing one hop boundary through net/http: a real last-hop
// node called over loopback by a client that behaves like the previous hop
// (HTTP/1.1, one kept-alive connection, a valid token and certificate).

func BenchmarkHopBoundary(b *testing.B) {
	for _, v := range []struct {
		name          string
		mtlsOn, jwtOn bool
	}{
		{"baseline", false, false},
		{"mtls", true, false},
		{"jwt", false, true},
		{"mtls+jwt", true, true},
	} {
		b.Run(v.name, func(b *testing.B) {
			m := setup(b)
			node, err := hop.New(config.Config{
				Role:                config.RoleHop,
				Name:                "s1",
				AdminAddr:           "127.0.0.1:0",
				WorkRounds:          0, // isolate the hop boundary from the fixed work
				ResponseBytes:       256,
				MaxIdleConnsPerHost: 1,
				MTLS:                v.mtlsOn,
				JWT:                 v.jwtOn,
				JWTTTL:              time.Minute,
				PKIDir:              filepath.Join(m.dir, "s1"),
				PrevHopID:           m.edge.ID(),
			})
			if err != nil {
				b.Fatal(err)
			}
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				b.Fatal(err)
			}
			go func() { _ = node.Serve(ln) }()
			b.Cleanup(func() { _ = node.Close() })

			protocols := new(http.Protocols)
			protocols.SetHTTP1(true)
			tr := &http.Transport{Protocols: protocols, MaxIdleConnsPerHost: 1, DisableCompression: true}
			scheme := "http"
			if v.mtlsOn {
				scheme = "https"
				tr.TLSClientConfig = tlsClientConfig(m)
			}
			b.Cleanup(tr.CloseIdleConnections)
			client := &http.Client{Transport: tr}
			url := scheme + "://" + ln.Addr().String() + "/hop"
			body := `{"payload":"0123456789abcdef"}`

			do := func() {
				req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, url, strings.NewReader(body))
				if err != nil {
					b.Fatal(err)
				}
				req.Header.Set("Content-Type", "application/json")
				if v.jwtOn {
					req.Header.Set("Authorization", "Bearer "+m.internal)
				}
				resp, err := client.Do(req)
				if err != nil {
					b.Fatal(err)
				}
				n, _ := io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				if resp.StatusCode != http.StatusOK || n != 256 {
					b.Fatalf("status %d, %d bytes", resp.StatusCode, n)
				}
			}
			do() // open the connection (and do the handshake) outside the timed loop
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				do()
			}
			b.StopTimer()

			// The loop must have measured the steady state: one connection,
			// no refusals, and exactly one verification per request.
			if got := node.Stats.ConnsAccepted.Load(); got != 1 {
				b.Fatalf("%d connections were opened, want 1 (keep-alive)", got)
			}
			if node.Stats.AuthzDenied.Total() != 0 {
				b.Fatalf("%d requests were denied", node.Stats.AuthzDenied.Total())
			}
			wantVerified := int64(0)
			if v.jwtOn {
				wantVerified = int64(b.N) + 1
			}
			if got := node.Stats.JWTVerifications.Load(); got != wantVerified {
				b.Fatalf("%d JWT verifications, want %d", got, wantVerified)
			}
		})
	}
}

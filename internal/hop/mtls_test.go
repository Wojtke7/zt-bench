package hop

import (
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Wojtke7/zt-bench/internal/config"
	"github.com/Wojtke7/zt-bench/internal/metrics"
	"github.com/Wojtke7/zt-bench/internal/mtls"
	"github.com/Wojtke7/zt-bench/internal/pki"
)

// testPKI lays out service directories like cmd/pki. Certificates get an
// extra IP SAN for 127.0.0.1 because test nodes call each other by address.
type testPKI struct {
	t         *testing.T
	ca        *pki.CA
	notBefore time.Time
	notAfter  time.Time
	root      string
	leaves    map[string]*pki.Leaf
}

func newTestPKI(t *testing.T) *testPKI {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	p := &testPKI{t: t, notBefore: now.Add(-pki.Backdate), notAfter: now.Add(time.Hour), root: t.TempDir(), leaves: map[string]*pki.Leaf{}}
	ca, err := pki.NewCA("test CA", p.notBefore, p.notAfter)
	if err != nil {
		t.Fatal(err)
	}
	p.ca = ca
	return p
}

func (p *testPKI) spec(name string) pki.LeafSpec {
	s := pki.ServiceSpec(name, p.notBefore, p.notAfter)
	s.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
	return s
}

func (p *testPKI) leaf(name string) *pki.Leaf {
	p.t.Helper()
	if l, ok := p.leaves[name]; ok {
		return l
	}
	l, err := p.ca.Issue(p.spec(name))
	if err != nil {
		p.t.Fatal(err)
	}
	p.leaves[name] = l
	return l
}

func (p *testPKI) writeDir(dirName string, leaf *pki.Leaf, ca *pki.CA) string {
	p.t.Helper()
	dir := filepath.Join(p.root, dirName)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		p.t.Fatal(err)
	}
	keyPEM, err := pki.PrivateKeyPEM(leaf.Key)
	if err != nil {
		p.t.Fatal(err)
	}
	for name, data := range map[string][]byte{
		pki.TLSCertFile: pki.CertPEM(leaf.Cert),
		pki.TLSKeyFile:  keyPEM,
		pki.CAFile:      pki.CertPEM(ca.Cert),
	} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			p.t.Fatal(err)
		}
	}
	return dir
}

func (p *testPKI) dir(name string) string { return p.writeDir(name, p.leaf(name), p.ca) }

func spiffe(name string) string { return pki.ServiceURI(pki.TrustDomain, name).String() }

func (p *testPKI) mtlsConfig(name, nextURL, prev string) config.Config {
	cfg := baseConfig(name, nextURL)
	cfg.MTLS = true
	cfg.PKIDir = p.dir(name)
	if prev != "" {
		cfg.PrevHopID = spiffe(prev)
	}
	return cfg
}

func startMTLSChain(t *testing.T, p *testPKI, n int) []*node {
	t.Helper()
	name := func(i int) string {
		if i == 0 {
			return "edge"
		}
		return fmt.Sprintf("s%d", i)
	}
	nodes := make([]*node, n+1)
	next := ""
	for i := n; i >= 0; i-- {
		prev := ""
		if i > 0 {
			prev = name(i - 1)
		}
		nodes[i] = startNode(t, p.mtlsConfig(name(i), next, prev))
		next = nodes[i].url
	}
	return nodes
}

// caller is a TLS client calling a hop directly; leaf nil = no certificate.
type caller struct {
	leaf      *pki.Leaf
	forceSend bool              // send the certificate even if the server did not ask for its issuer
	tweak     func(*tls.Config) // applied last
	keepAlive bool
}

func (p *testPKI) client(c caller) *http.Client {
	cfg := &tls.Config{RootCAs: p.ca.Pool(), MinVersion: tls.VersionTLS13}
	if c.leaf != nil {
		cert := c.leaf.TLSCertificate()
		if c.forceSend {
			cfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &cert, nil }
		} else {
			cfg.Certificates = []tls.Certificate{cert}
		}
	}
	if c.tweak != nil {
		c.tweak(cfg)
	}
	tr := &http.Transport{TLSClientConfig: cfg, Protocols: http1Only(), DisableKeepAlives: !c.keepAlive}
	p.t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr, Timeout: 5 * time.Second}
}

func call(c *http.Client, url string) (*http.Response, string, error) {
	resp, err := c.Post(url+"/hop", "application/json", strings.NewReader("{}"))
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp, string(body), nil
}

// The chain works with mTLS for every chain length, the response is the same
// as in baseline, and each pair of hops uses one connection and one handshake.
func TestMTLSChain(t *testing.T) {
	for _, n := range []int{1, 2, 4} {
		t.Run(fmt.Sprintf("N=%d", n), func(t *testing.T) {
			p := newTestPKI(t)
			nodes := startMTLSChain(t, p, n)
			plain := testClient(t) // the load generator: plain HTTP, no certificate

			const requests = 20
			for i := 0; i < requests; i++ {
				resp, body := post(t, plain, nodes[0].url, "application/json", []byte("{}"))
				if resp.StatusCode != http.StatusOK || len(body) != 256 || resp.ContentLength != 256 {
					t.Fatalf("request %d: status %d, %d bytes, Content-Length %d; want 200, 256, 256", i, resp.StatusCode, len(body), resp.ContentLength)
				}
				if resp.Proto != "HTTP/1.1" {
					t.Fatalf("proto = %s, want HTTP/1.1", resp.Proto)
				}
			}

			for i, nd := range nodes {
				isEdge, isLast := i == 0, i == n
				if nd.ServesTLS() == isEdge {
					t.Errorf("node %d: ServesTLS = %t; Edge must listen on plain HTTP, hops on TLS", i, nd.ServesTLS())
				}
				if got := nd.accepted(); got != 1 {
					t.Errorf("node %d accepted %d connections for %d sequential requests, want 1", i, got, requests)
				}
				wantServerHS, wantClient := int64(1), int64(1)
				if isEdge {
					wantServerHS = 0
				}
				if isLast {
					wantClient = 0
				}
				if got := nd.Stats.TLSHandshakesServer.Load(); got != wantServerHS {
					t.Errorf("node %d: %d server handshakes, want %d", i, got, wantServerHS)
				}
				if got := nd.Stats.ConnsDialed.Load(); got != wantClient {
					t.Errorf("node %d dialed %d connections, want %d", i, got, wantClient)
				}
				if got := nd.Stats.TLSHandshakesClient.Load(); got != wantClient {
					t.Errorf("node %d: %d client handshakes, want %d", i, got, wantClient)
				}
				if nd.Stats.AuthzDenied.Total() != 0 || nd.Stats.UpstreamErrors.Total() != 0 {
					t.Errorf("node %d: denied=%d upstream errors=%d, want 0 and 0", i, nd.Stats.AuthzDenied.Total(), nd.Stats.UpstreamErrors.Total())
				}
			}
		})
	}
}

// Which layers each role registers.
func TestMTLSLayersByRole(t *testing.T) {
	p := newTestPKI(t)
	cases := []struct {
		name       string
		cfg        config.Config
		wantServer []string
		wantTLS    bool
		wantClient bool // has an outbound TLS client
	}{
		{"edge", p.mtlsConfig("edge", "https://127.0.0.1:1", ""), nil, false, true},
		{"middle hop", p.mtlsConfig("s1", "https://127.0.0.1:1", "edge"), []string{"caller-authz"}, true, true},
		{"last hop", p.mtlsConfig("s2", "", "s1"), []string{"caller-authz"}, true, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			n, err := New(tc.cfg)
			if err != nil {
				t.Fatal(err)
			}
			server, client := n.LayerNames()
			if fmt.Sprint(server) != fmt.Sprint(tc.wantServer) {
				t.Errorf("server layers = %v, want %v", server, tc.wantServer)
			}
			if len(client) != 0 {
				t.Errorf("client layers = %v, want none (mTLS is a Transport setting)", client)
			}
			if n.ServesTLS() != tc.wantTLS || (n.server.TLSConfig != nil) != tc.wantTLS {
				t.Errorf("listener TLS = %t, want %t", n.ServesTLS(), tc.wantTLS)
			}
			f, isForwarder := n.handlerBase().(*forwarder)
			if isForwarder != tc.wantClient {
				t.Fatalf("has forwarder = %t, want %t", isForwarder, tc.wantClient)
			}
			if isForwarder {
				tr := f.client.Transport.(*http.Transport)
				if tr.TLSClientConfig == nil {
					t.Error("outbound client has no TLS configuration")
				}
				if tr.Protocols == nil || !tr.Protocols.HTTP1() || tr.Protocols.HTTP2() {
					t.Error("outbound client is not HTTP/1.1 only")
				}
			}
			if n.identity.ID() != spiffe(tc.cfg.Name) {
				t.Errorf("ID = %q, want %q", n.identity.ID(), spiffe(tc.cfg.Name))
			}
		})
	}
}

// Who may call s2 directly; s2 allows only s1.
func TestMTLSCallerAuthorization(t *testing.T) {
	p := newTestPKI(t)
	s3 := startNode(t, p.mtlsConfig("s3", "", "s2"))
	s2 := startNode(t, p.mtlsConfig("s2", s3.url, "s1"))

	negatives, err := pki.NegativeClientCerts(p.ca, "s1", p.notBefore, p.notAfter)
	if err != nil {
		t.Fatal(err)
	}

	type outcome int
	const (
		ok        outcome = iota // 200
		forbidden                // handshake succeeds, 403
		rejected                 // connection refused at TLS level
	)
	type tc struct {
		name   string
		caller caller
		want   outcome
		reason string // expected AuthzDenied label for forbidden
	}
	cases := []tc{
		{"previous hop (s1)", caller{leaf: p.leaf("s1")}, ok, ""},
		{"valid certificate, wrong caller (s3)", caller{leaf: p.leaf("s3")}, forbidden, metrics.ReasonCallerNotAllowed},
		{"skipping hops (edge calls s2)", caller{leaf: p.leaf("edge")}, forbidden, metrics.ReasonCallerNotAllowed},
		{"service calling itself (s2)", caller{leaf: p.leaf("s2")}, forbidden, metrics.ReasonCallerNotAllowed},
		{"no client certificate", caller{}, rejected, ""},
	}
	for _, n := range negatives {
		c := tc{name: "defective certificate: " + n.Name, caller: caller{leaf: n.Leaf, forceSend: n.ForceSend}}
		switch n.Expect {
		case pki.ExpectHandshakeRejected:
			c.want = rejected
		case pki.ExpectAuthzDenied:
			c.want, c.reason = forbidden, metrics.ReasonBadIdentity
		case pki.ExpectAccepted:
			c.want = ok // documented: Go accepts a certificate without EKU
		}
		cases = append(cases, c)
	}

	wantDenied := map[string]int64{}
	var wantHandshakes int64
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			resp, body, err := call(p.client(c.caller), s2.url)
			switch c.want {
			case ok:
				wantHandshakes++
				if err != nil {
					t.Fatalf("request failed: %v", err)
				}
				if resp.StatusCode != http.StatusOK || len(body) != 256 {
					t.Errorf("status %d with %d bytes, want 200 with 256", resp.StatusCode, len(body))
				}
			case forbidden:
				wantHandshakes++
				wantDenied[c.reason]++
				if err != nil {
					t.Fatalf("request failed at connection level, want 403: %v", err)
				}
				if resp.StatusCode != http.StatusForbidden {
					t.Errorf("status %d, want 403", resp.StatusCode)
				}
				if strings.TrimSpace(body) != "forbidden" {
					t.Errorf("403 body = %q, want fixed body", body)
				}
			case rejected:
				if err == nil {
					t.Fatalf("request succeeded with status %d, want the TLS handshake to be rejected", resp.StatusCode)
				}
				// TLS 1.3: the alert arrives when the client first reads.
				if !strings.Contains(err.Error(), "remote error: tls:") {
					t.Errorf("error = %v, want a TLS alert from the server", err)
				}
			}
		})
	}

	// The counters tell the same story as the responses.
	for _, reason := range s2.Stats.AuthzDenied.Labels() {
		if got := s2.Stats.AuthzDenied.Get(reason); got != wantDenied[reason] {
			t.Errorf("authz_denied{%s} = %d, want %d", reason, got, wantDenied[reason])
		}
	}
	if got := s2.Stats.TLSHandshakesServer.Load(); got != wantHandshakes {
		t.Errorf("completed server handshakes = %d, want %d (rejected ones must not count)", got, wantHandshakes)
	}
	if got := s2.accepted(); got != int64(len(cases)) {
		t.Errorf("accepted connections = %d, want %d (one per case)", got, len(cases))
	}
	// Only the two allowed requests may have reached s3.
	if got := s3.Stats.TLSHandshakesServer.Load(); got != 1 {
		t.Errorf("s3 saw %d handshakes from s2, want 1 (one pooled connection for the allowed requests)", got)
	}
}

// A denied request is not forwarded: the next hop is never contacted.
func TestMTLSDeniedRequestIsNotForwarded(t *testing.T) {
	p := newTestPKI(t)
	s3 := startNode(t, p.mtlsConfig("s3", "", "s2"))
	s2 := startNode(t, p.mtlsConfig("s2", s3.url, "s1"))

	resp, _, err := call(p.client(caller{leaf: p.leaf("edge")}), s2.url)
	if err != nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status/err = %v/%v, want 403", resp, err)
	}
	if s2.Stats.ConnsDialed.Load() != 0 || s3.accepted() != 0 {
		t.Errorf("denied request reached the next hop: s2 dialed %d, s3 accepted %d", s2.Stats.ConnsDialed.Load(), s3.accepted())
	}
}

// Authorization happens on every request, not once per connection: three
// requests on one keep-alive connection are three denials and one handshake.
func TestMTLSAuthorizationIsPerRequest(t *testing.T) {
	p := newTestPKI(t)
	s2 := startNode(t, p.mtlsConfig("s2", "", "s1"))
	c := p.client(caller{leaf: p.leaf("s3"), keepAlive: true})

	for i := 0; i < 3; i++ {
		resp, _, err := call(c, s2.url)
		if err != nil || resp.StatusCode != http.StatusForbidden {
			t.Fatalf("request %d: %v / %v, want 403", i, resp, err)
		}
	}
	if got := s2.Stats.AuthzDenied.Get(metrics.ReasonCallerNotAllowed); got != 3 {
		t.Errorf("denials = %d, want 3", got)
	}
	if hs, conns := s2.Stats.TLSHandshakesServer.Load(), s2.accepted(); hs != 1 || conns != 1 {
		t.Errorf("handshakes = %d, connections = %d; want 1 and 1", hs, conns)
	}
}

// The server enforces the pinned TLS parameters whatever the client offers.
func TestMTLSServerParameters(t *testing.T) {
	p := newTestPKI(t)
	s2 := startNode(t, p.mtlsConfig("s2", "", "s1"))
	s1 := p.leaf("s1")

	t.Run("negotiated parameters", func(t *testing.T) {
		// The client offers Go's defaults (hybrid post-quantum first) and
		// asks for HTTP/2; the server must still pick X25519 and HTTP/1.1.
		tr := &http.Transport{
			TLSClientConfig:   &tls.Config{RootCAs: p.ca.Pool(), Certificates: []tls.Certificate{s1.TLSCertificate()}},
			ForceAttemptHTTP2: true,
		}
		defer tr.CloseIdleConnections()
		resp, _, err := call(&http.Client{Transport: tr, Timeout: 5 * time.Second}, s2.url)
		if err != nil {
			t.Fatal(err)
		}
		if resp.Proto != "HTTP/1.1" || resp.TLS.NegotiatedProtocol != "http/1.1" {
			t.Errorf("proto %s, ALPN %q; want HTTP/1.1 and http/1.1", resp.Proto, resp.TLS.NegotiatedProtocol)
		}
		if resp.TLS.Version != tls.VersionTLS13 {
			t.Errorf("TLS version = %s, want TLS 1.3", tls.VersionName(resp.TLS.Version))
		}
		if resp.TLS.CurveID != tls.X25519 {
			t.Errorf("key exchange = %s, want X25519", resp.TLS.CurveID)
		}
		if resp.TLS.DidResume {
			t.Error("session was resumed")
		}
		if got := resp.TLS.PeerCertificates[0].URIs[0].String(); got != spiffe("s2") {
			t.Errorf("server identity = %s, want %s", got, spiffe("s2"))
		}
	})

	t.Run("TLS 1.2 client is refused", func(t *testing.T) {
		c := p.client(caller{leaf: s1, tweak: func(c *tls.Config) { c.MinVersion, c.MaxVersion = tls.VersionTLS12, tls.VersionTLS12 }})
		if resp, _, err := call(c, s2.url); err == nil {
			t.Errorf("TLS 1.2 request succeeded with status %d", resp.StatusCode)
		}
	})

	t.Run("client without X25519 is refused", func(t *testing.T) {
		c := p.client(caller{leaf: s1, tweak: func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.CurveP256} }})
		if resp, _, err := call(c, s2.url); err == nil {
			t.Errorf("request with P-256 key exchange succeeded with status %d", resp.StatusCode)
		}
	})

	t.Run("no session resumption even if the client tries", func(t *testing.T) {
		before := s2.Stats.TLSHandshakesServer.Load()
		c := p.client(caller{leaf: s1, tweak: func(c *tls.Config) { c.ClientSessionCache = tls.NewLRUClientSessionCache(8) }})
		for i := 0; i < 3; i++ { // keep-alive is off: three connections
			resp, _, err := call(c, s2.url)
			if err != nil {
				t.Fatal(err)
			}
			if resp.TLS.DidResume {
				t.Fatalf("connection %d resumed a session; every connection must be a full handshake", i)
			}
		}
		if got := s2.Stats.TLSHandshakesServer.Load() - before; got != 3 {
			t.Errorf("handshakes = %d, want 3", got)
		}
	})

	t.Run("plain HTTP on the TLS port", func(t *testing.T) {
		denied := s2.Stats.AuthzDenied.Total()
		plainURL := "http://" + strings.TrimPrefix(s2.url, "https://")
		resp, err := testClient(t).Post(plainURL+"/hop", "application/json", strings.NewReader("{}"))
		if err != nil {
			return // refusing the connection outright is fine too
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("plain HTTP request got status %d, want 400 from the TLS listener", resp.StatusCode)
		}
		if s2.Stats.AuthzDenied.Total() != denied {
			t.Error("plain HTTP request reached the handler chain")
		}
	})

	t.Run("client rejects a server with another name", func(t *testing.T) {
		// s2 presents a certificate for "s2" and 127.0.0.1; a caller that
		// expects "s9" must refuse it.
		c := p.client(caller{leaf: s1, tweak: func(c *tls.Config) { c.ServerName = "s9" }})
		if resp, _, err := call(c, s2.url); err == nil {
			t.Errorf("request succeeded with status %d although the server name does not match", resp.StatusCode)
		}
	})
}

// tlsStub stands in for the next hop and records how the node connected.
type tlsStub struct {
	url  string
	mu   sync.Mutex
	seen []stubRequest
}

type stubRequest struct {
	proto string
	tls   tls.ConnectionState
}

func (s *tlsStub) requests() []stubRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]stubRequest(nil), s.seen...)
}

func startTLSStub(t *testing.T, cfg *tls.Config) *tlsStub {
	t.Helper()
	stub := &tlsStub{}
	srv := &http.Server{
		Protocols: http1Only(),
		TLSConfig: cfg,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			stub.mu.Lock()
			stub.seen = append(stub.seen, stubRequest{r.Proto, *r.TLS})
			stub.mu.Unlock()
			_, _ = w.Write([]byte("ok"))
		}),
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.ServeTLS(ln, "", "") }()
	t.Cleanup(func() { _ = srv.Close() })
	stub.url = "https://" + ln.Addr().String()
	return stub
}

// The client side of a node: what it offers and what it insists on.
func TestMTLSClientSide(t *testing.T) {
	p := newTestPKI(t)
	plain := testClient(t)

	// A permissive server: any TLS version and key exchange, client
	// certificate required. Whatever is negotiated was chosen by the node.
	permissive := func() *tls.Config {
		return &tls.Config{
			Certificates: []tls.Certificate{p.leaf("s1").TLSCertificate()},
			ClientAuth:   tls.RequireAndVerifyClientCert,
			ClientCAs:    p.ca.Pool(),
			MinVersion:   tls.VersionTLS12,
		}
	}

	t.Run("presents its identity with pinned parameters", func(t *testing.T) {
		stub := startTLSStub(t, permissive())
		edge := startNode(t, p.mtlsConfig("edge", stub.url, ""))
		for i := 0; i < 5; i++ {
			if resp, _ := post(t, plain, edge.url, "application/json", []byte("{}")); resp.StatusCode != http.StatusOK {
				t.Fatalf("status %d, want 200", resp.StatusCode)
			}
		}
		seen := stub.requests()
		if len(seen) != 5 {
			t.Fatalf("stub saw %d requests, want 5", len(seen))
		}
		for _, r := range seen {
			if r.proto != "HTTP/1.1" {
				t.Errorf("proto = %s, want HTTP/1.1", r.proto)
			}
			if r.tls.Version != tls.VersionTLS13 || r.tls.CurveID != tls.X25519 || r.tls.DidResume {
				t.Errorf("TLS %s, key exchange %s, resumed %t; want TLS 1.3, X25519, false",
					tls.VersionName(r.tls.Version), r.tls.CurveID, r.tls.DidResume)
			}
			if got := r.tls.PeerCertificates[0].URIs[0].String(); got != spiffe("edge") {
				t.Errorf("client identity = %s, want %s", got, spiffe("edge"))
			}
		}
		if hs, dialed := edge.Stats.TLSHandshakesClient.Load(), edge.Stats.ConnsDialed.Load(); hs != 1 || dialed != 1 {
			t.Errorf("client handshakes = %d, dialed = %d; want 1 and 1", hs, dialed)
		}
	})

	// In each of the following the node must refuse the server, answer 502
	// and count one upstream error.
	refuses := func(name string, serverCfg func() *tls.Config) {
		t.Run(name, func(t *testing.T) {
			stub := startTLSStub(t, serverCfg())
			edge := startNode(t, p.mtlsConfig("edge", stub.url, ""))
			resp, body := post(t, plain, edge.url, "application/json", []byte("{}"))
			if resp.StatusCode != http.StatusBadGateway || strings.TrimSpace(string(body)) != upstreamErrorBody {
				t.Errorf("status %d body %q, want 502 %q", resp.StatusCode, body, upstreamErrorBody)
			}
			if len(stub.requests()) != 0 {
				t.Error("the request reached a server the node should not trust")
			}
			if got := edge.Stats.UpstreamErrors.Total(); got != 1 {
				t.Errorf("upstream errors = %d, want 1", got)
			}
			if got := edge.Stats.TLSHandshakesClient.Load(); got != 0 {
				t.Errorf("completed client handshakes = %d, want 0", got)
			}
		})
	}

	refuses("server certificate from a foreign CA", func() *tls.Config {
		foreign, err := pki.NewCA("foreign", p.notBefore, p.notAfter)
		if err != nil {
			t.Fatal(err)
		}
		leaf, err := foreign.Issue(p.spec("s1"))
		if err != nil {
			t.Fatal(err)
		}
		cfg := permissive()
		cfg.Certificates = []tls.Certificate{leaf.TLSCertificate()}
		return cfg
	})
	refuses("server certificate for another name", func() *tls.Config {
		// A production certificate of another service: DNS SAN only, and not
		// the name (here: address) the node is calling.
		leaf, err := p.ca.Issue(pki.ServiceSpec("s9", p.notBefore, p.notAfter))
		if err != nil {
			t.Fatal(err)
		}
		cfg := permissive()
		cfg.Certificates = []tls.Certificate{leaf.TLSCertificate()}
		return cfg
	})
	refuses("expired server certificate", func() *tls.Config {
		spec := p.spec("s1")
		spec.NotBefore, spec.NotAfter = p.notBefore.Add(-48*time.Hour), p.notBefore.Add(-24*time.Hour)
		leaf, err := p.ca.Issue(spec)
		if err != nil {
			t.Fatal(err)
		}
		cfg := permissive()
		cfg.Certificates = []tls.Certificate{leaf.TLSCertificate()}
		return cfg
	})
	refuses("server limited to TLS 1.2", func() *tls.Config {
		cfg := permissive()
		cfg.MaxVersion = tls.VersionTLS12
		return cfg
	})
	refuses("server without X25519", func() *tls.Config {
		cfg := permissive()
		cfg.CurvePreferences = []tls.CurveID{tls.CurveP256}
		return cfg
	})
}

// Startup fails loudly when the mTLS material or settings are wrong.
func TestMTLSSetupErrors(t *testing.T) {
	p := newTestPKI(t)

	t.Run("missing PKI directory", func(t *testing.T) {
		cfg := p.mtlsConfig("s1", "", "edge")
		cfg.PKIDir = filepath.Join(p.root, "does-not-exist")
		if _, err := New(cfg); err == nil {
			t.Error("New succeeded without certificates")
		}
	})
	t.Run("allowed caller is not a SPIFFE ID", func(t *testing.T) {
		cfg := p.mtlsConfig("s1", "", "edge")
		cfg.PrevHopID = "edge"
		if _, err := New(cfg); err == nil {
			t.Error("New accepted PREV_HOP_ID that is not a SPIFFE ID")
		}
	})
	t.Run("allowed caller from another trust domain", func(t *testing.T) {
		cfg := p.mtlsConfig("s1", "", "edge")
		cfg.PrevHopID = "spiffe://other.local/svc/edge"
		if _, err := New(cfg); err == nil {
			t.Error("New accepted PREV_HOP_ID from another trust domain")
		}
	})
	t.Run("unused in baseline", func(t *testing.T) {
		// Baseline must start without any PKI material, even if the
		// variables are set (the compose generator always sets them).
		cfg := baseConfig("s1", "")
		cfg.PKIDir = filepath.Join(p.root, "does-not-exist")
		cfg.PrevHopID = "garbage"
		if _, err := New(cfg); err != nil {
			t.Errorf("baseline New: %v", err)
		}
	})
}

// The identity loaded by a node is the one in its own directory.
func TestMTLSIdentityComesFromOwnDirectory(t *testing.T) {
	p := newTestPKI(t)
	id, err := mtls.LoadIdentity(p.dir("s4"))
	if err != nil {
		t.Fatal(err)
	}
	if id.ID() != spiffe("s4") {
		t.Errorf("ID = %s, want %s", id.ID(), spiffe("s4"))
	}
}

package hop

import (
	"crypto/ecdsa"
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

	"github.com/golang-jwt/jwt/v5"

	"github.com/Wojtke7/zt-bench/internal/config"
	"github.com/Wojtke7/zt-bench/internal/jwtauth"
	"github.com/Wojtke7/zt-bench/internal/metrics"
	"github.com/Wojtke7/zt-bench/internal/pki"
)

type tokenKeys struct {
	internal *ecdsa.PrivateKey // Edge signs internal tokens with it
	external *ecdsa.PrivateKey // the stand-in identity provider signs external tokens
}

var (
	tokenKeysMu sync.Mutex
	tokenKeysBy = map[*testPKI]*tokenKeys{}
)

func (p *testPKI) keys() *tokenKeys {
	p.t.Helper()
	tokenKeysMu.Lock()
	defer tokenKeysMu.Unlock()
	if k, ok := tokenKeysBy[p]; ok {
		return k
	}
	internal, err := pki.NewKey()
	if err != nil {
		p.t.Fatal(err)
	}
	external, err := pki.NewKey()
	if err != nil {
		p.t.Fatal(err)
	}
	k := &tokenKeys{internal: internal, external: external}
	tokenKeysBy[p] = k
	p.t.Cleanup(func() {
		tokenKeysMu.Lock()
		delete(tokenKeysBy, p)
		tokenKeysMu.Unlock()
	})
	return k
}

// fullDir adds the token keys of the service's role, as cmd/pki does.
func (p *testPKI) fullDir(name string) string {
	p.t.Helper()
	dir := p.dir(name)
	k := p.keys()
	files := map[string][]byte{}
	if name == "edge" {
		priv, err := pki.PrivateKeyPEM(k.internal)
		if err != nil {
			p.t.Fatal(err)
		}
		pub, err := pki.PublicKeyPEM(&k.external.PublicKey)
		if err != nil {
			p.t.Fatal(err)
		}
		files[pki.JWTInternalKeyFile], files[pki.JWTExternalPubFile] = priv, pub
	} else {
		pub, err := pki.PublicKeyPEM(&k.internal.PublicKey)
		if err != nil {
			p.t.Fatal(err)
		}
		files[pki.JWTInternalPubFile] = pub
	}
	for file, data := range files {
		if err := os.WriteFile(filepath.Join(dir, file), data, 0o600); err != nil {
			p.t.Fatal(err)
		}
	}
	return dir
}

func (p *testPKI) secureConfig(name, nextURL, prev string, mtlsOn, jwtOn bool) config.Config {
	cfg := baseConfig(name, nextURL)
	cfg.MTLS, cfg.JWT = mtlsOn, jwtOn
	cfg.JWTTTL = time.Minute
	cfg.PKIDir = p.fullDir(name)
	if prev != "" {
		cfg.PrevHopID = spiffe(prev) // set in every variant, like the compose generator does
	}
	return cfg
}

func startVariantChain(t *testing.T, p *testPKI, n int, mtlsOn, jwtOn bool) []*node {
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
		nodes[i] = startNode(t, p.secureConfig(name(i), next, prev, mtlsOn, jwtOn))
		next = nodes[i].url
	}
	return nodes
}

func (p *testPKI) externalToken() string {
	p.t.Helper()
	now := time.Now()
	tok, err := jwtauth.Sign(p.keys().external, jwtauth.NewExternalClaims("user-1", now.Add(-time.Hour), now.Add(time.Hour)))
	if err != nil {
		p.t.Fatal(err)
	}
	return tok
}

func internalClaims() jwtauth.Claims {
	now := time.Now()
	return jwtauth.Claims{
		Scope: jwtauth.ScopeHopInvoke,
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    jwtauth.InternalIssuer,
			Audience:  jwt.ClaimStrings{jwtauth.InternalAudience},
			Subject:   "user-1",
			IssuedAt:  jwt.NewNumericDate(now.Add(-time.Second)),
			ExpiresAt: jwt.NewNumericDate(now.Add(time.Minute)),
		},
	}
}

func sign(t *testing.T, key *ecdsa.PrivateKey, claims jwtauth.Claims) string {
	t.Helper()
	tok, err := jwtauth.Sign(key, claims)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func postAuth(t *testing.T, c *http.Client, url, authorization string) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, url+"/hop", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if authorization != "" {
		req.Header.Set("Authorization", authorization)
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatalf("POST %s: %v", url, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp, string(body)
}

// All four configurations work for every chain length, with the same
// response, and the load generator sends the same request in each of them.
func TestFourConfigurations(t *testing.T) {
	variants := []struct {
		name   string
		mtlsOn bool
		jwtOn  bool
	}{
		{"baseline", false, false},
		{"mTLS", true, false},
		{"JWT", false, true},
		{"mTLS+JWT", true, true},
	}
	const requests = 10
	for _, v := range variants {
		for _, n := range []int{1, 2, 4} {
			t.Run(fmt.Sprintf("%s/N=%d", v.name, n), func(t *testing.T) {
				p := newTestPKI(t)
				nodes := startVariantChain(t, p, n, v.mtlsOn, v.jwtOn)
				generator := testClient(t)
				auth := "Bearer " + p.externalToken() // always sent, also when JWT is off

				for i := 0; i < requests; i++ {
					resp, body := postAuth(t, generator, nodes[0].url, auth)
					if resp.StatusCode != http.StatusOK || len(body) != 256 || resp.ContentLength != 256 {
						t.Fatalf("request %d: status %d, %d bytes, Content-Length %d; want 200, 256, 256", i, resp.StatusCode, len(body), resp.ContentLength)
					}
					if resp.Proto != "HTTP/1.1" || len(resp.TransferEncoding) != 0 {
						t.Fatalf("proto %s, transfer encoding %v", resp.Proto, resp.TransferEncoding)
					}
				}

				for i, nd := range nodes {
					wantVerified, wantIssued := int64(0), int64(0)
					if v.jwtOn {
						wantVerified = requests // every hop verifies every request
						if i == 0 {
							wantIssued = requests // Edge mints one token per request
						}
					}
					if got := nd.Stats.JWTVerifications.Load(); got != wantVerified {
						t.Errorf("node %d: %d JWT verifications, want %d", i, got, wantVerified)
					}
					if got := nd.Stats.JWTIssued.Load(); got != wantIssued {
						t.Errorf("node %d: %d tokens issued, want %d", i, got, wantIssued)
					}
					if nd.Stats.AuthzDenied.Total() != 0 || nd.Stats.UpstreamErrors.Total() != 0 {
						t.Errorf("node %d: denied=%d upstream errors=%d, want 0", i, nd.Stats.AuthzDenied.Total(), nd.Stats.UpstreamErrors.Total())
					}
					if got := nd.accepted(); got != 1 {
						t.Errorf("node %d accepted %d connections, want 1", i, got)
					}
					wantHS := int64(0)
					if v.mtlsOn && i > 0 {
						wantHS = 1
					}
					if got := nd.Stats.TLSHandshakesServer.Load(); got != wantHS {
						t.Errorf("node %d: %d server handshakes, want %d", i, got, wantHS)
					}
				}
			})
		}
	}
}

// Which layers each role registers in each variant.
func TestLayersByRoleAndVariant(t *testing.T) {
	p := newTestPKI(t)
	cases := []struct {
		node          string
		next, prev    string
		mtlsOn, jwtOn bool
		wantServer    string
		wantClient    string
	}{
		{"edge", "s1", "", false, false, "[]", "[]"},
		{"s1", "s2", "edge", false, false, "[]", "[]"},
		{"s2", "", "s1", false, false, "[]", "[]"},

		{"edge", "s1", "", true, false, "[]", "[]"},
		{"s1", "s2", "edge", true, false, "[caller-authz]", "[]"},
		{"s2", "", "s1", true, false, "[caller-authz]", "[]"},

		{"edge", "s1", "", false, true, "[jwt-exchange]", "[jwt-propagate]"},
		{"s1", "s2", "edge", false, true, "[jwt-verify]", "[jwt-propagate]"},
		{"s2", "", "s1", false, true, "[jwt-verify]", "[]"},

		// Caller authorization is outermost: it runs before JWT verification.
		{"edge", "s1", "", true, true, "[jwt-exchange]", "[jwt-propagate]"},
		{"s1", "s2", "edge", true, true, "[caller-authz jwt-verify]", "[jwt-propagate]"},
		{"s2", "", "s1", true, true, "[caller-authz jwt-verify]", "[]"},
	}
	for _, tc := range cases {
		t.Run(fmt.Sprintf("%s/mtls=%t/jwt=%t", tc.node, tc.mtlsOn, tc.jwtOn), func(t *testing.T) {
			nextURL := ""
			if tc.next != "" {
				scheme := "http"
				if tc.mtlsOn {
					scheme = "https"
				}
				nextURL = scheme + "://127.0.0.1:1"
			}
			n, err := New(p.secureConfig(tc.node, nextURL, tc.prev, tc.mtlsOn, tc.jwtOn))
			if err != nil {
				t.Fatal(err)
			}
			server, client := n.LayerNames()
			if got := fmt.Sprint(append([]string{}, server...)); got != tc.wantServer {
				t.Errorf("server layers = %s, want %s", got, tc.wantServer)
			}
			if got := fmt.Sprint(append([]string{}, client...)); got != tc.wantClient {
				t.Errorf("client layers = %s, want %s", got, tc.wantClient)
			}
		})
	}
}

// Edge refuses bad external tokens.
func TestJWTNegativeAtEdge(t *testing.T) {
	p := newTestPKI(t)
	nodes := startVariantChain(t, p, 1, false, true)
	edge, s1 := nodes[0], nodes[1]
	c := testClient(t)
	k := p.keys()
	now := time.Now()

	external := func(mutate func(*jwtauth.Claims)) string {
		claims := jwtauth.NewExternalClaims("user-1", now.Add(-time.Hour), now.Add(time.Hour))
		if mutate != nil {
			mutate(&claims)
		}
		return "Bearer " + sign(t, k.external, claims)
	}
	internalToken, err := jwtauth.NewSigner(k.internal, time.Minute).Mint("user-1")
	if err != nil {
		t.Fatal(err)
	}
	forged := jwtauth.NewExternalClaims("user-1", now.Add(-time.Hour), now.Add(time.Hour))

	cases := []struct {
		name       string
		auth       string
		wantStatus int
		wantReason string
	}{
		{"no Authorization header", "", 401, metrics.ReasonTokenMissing},
		{"Basic instead of Bearer", "Basic dXNlcjpwYXNz", 401, metrics.ReasonTokenMissing},
		{"garbage", "Bearer garbage", 401, metrics.ReasonTokenInvalid},
		{"signed with another key", "Bearer " + sign(t, k.internal, forged), 401, metrics.ReasonTokenInvalid},
		{"expired", external(func(c *jwtauth.Claims) { c.ExpiresAt = jwt.NewNumericDate(now.Add(-time.Minute)) }), 401, metrics.ReasonTokenInvalid},
		{"wrong audience", external(func(c *jwtauth.Claims) { c.Audience = jwt.ClaimStrings{"someone-else"} }), 401, metrics.ReasonTokenInvalid},
		{"wrong issuer", external(func(c *jwtauth.Claims) { c.Issuer = "mallory" }), 401, metrics.ReasonTokenInvalid},
		{"issued in the future", external(func(c *jwtauth.Claims) { c.IssuedAt = jwt.NewNumericDate(now.Add(time.Hour)) }), 401, metrics.ReasonTokenInvalid},
		{"internal token presented to Edge", "Bearer " + internalToken, 401, metrics.ReasonTokenInvalid},
		{"valid token without the scope", external(func(c *jwtauth.Claims) { c.Scope = "something:else" }), 403, metrics.ReasonScopeMissing},
	}
	want := map[string]int64{}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp, _ := postAuth(t, c, edge.url, tc.auth)
			if resp.StatusCode != tc.wantStatus {
				t.Errorf("status = %d, want %d", resp.StatusCode, tc.wantStatus)
			}
			want[tc.wantReason]++
		})
	}
	for reason, n := range want {
		if got := edge.Stats.AuthzDenied.Get(reason); got != n {
			t.Errorf("edge denied{%s} = %d, want %d", reason, got, n)
		}
	}
	// Nothing was let through, minted or forwarded.
	if edge.Stats.JWTIssued.Load() != 0 || edge.Stats.ConnsDialed.Load() != 0 || s1.accepted() != 0 {
		t.Errorf("rejected requests had effects: issued=%d dialed=%d s1 accepted=%d",
			edge.Stats.JWTIssued.Load(), edge.Stats.ConnsDialed.Load(), s1.accepted())
	}
	// And the chain still serves a proper request.
	if resp, body := postAuth(t, c, edge.url, external(nil)); resp.StatusCode != 200 || len(body) != 256 {
		t.Errorf("valid request after the negative ones: status %d, %d bytes", resp.StatusCode, len(body))
	}
}

// A hop refuses bad internal tokens ("JWT only", calling s2 directly).
func TestJWTNegativeAtHop(t *testing.T) {
	p := newTestPKI(t)
	s3 := startNode(t, p.secureConfig("s3", "", "s2", false, true))
	s2 := startNode(t, p.secureConfig("s2", s3.url, "s1", false, true))
	c := testClient(t)
	k := p.keys()

	internal := func(mutate func(*jwtauth.Claims)) string {
		claims := internalClaims()
		if mutate != nil {
			mutate(&claims)
		}
		return "Bearer " + sign(t, k.internal, claims)
	}
	stranger, err := pki.NewKey()
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name       string
		auth       string
		wantStatus int
		wantReason string
	}{
		{"no Authorization header", "", 401, metrics.ReasonTokenMissing},
		{"garbage", "Bearer a.b.c", 401, metrics.ReasonTokenInvalid},
		{"forged signature", "Bearer " + sign(t, stranger, internalClaims()), 401, metrics.ReasonTokenInvalid},
		{"expired", internal(func(c *jwtauth.Claims) { c.ExpiresAt = jwt.NewNumericDate(time.Now().Add(-time.Second)) }), 401, metrics.ReasonTokenInvalid},
		{"no exp", internal(func(c *jwtauth.Claims) { c.ExpiresAt = nil }), 401, metrics.ReasonTokenInvalid},
		{"wrong audience", internal(func(c *jwtauth.Claims) { c.Audience = jwt.ClaimStrings{"edge"} }), 401, metrics.ReasonTokenInvalid},
		{"wrong issuer", internal(func(c *jwtauth.Claims) { c.Issuer = "s1" }), 401, metrics.ReasonTokenInvalid},
		{"external token presented to a hop", "Bearer " + p.externalToken(), 401, metrics.ReasonTokenInvalid},
		{"no scope", internal(func(c *jwtauth.Claims) { c.Scope = "" }), 403, metrics.ReasonScopeMissing},
	}
	want := map[string]int64{}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp, _ := postAuth(t, c, s2.url, tc.auth)
			if resp.StatusCode != tc.wantStatus {
				t.Errorf("status = %d, want %d", resp.StatusCode, tc.wantStatus)
			}
			want[tc.wantReason]++
		})
	}
	for reason, n := range want {
		if got := s2.Stats.AuthzDenied.Get(reason); got != n {
			t.Errorf("s2 denied{%s} = %d, want %d", reason, got, n)
		}
	}
	if s3.accepted() != 0 {
		t.Errorf("a rejected request was forwarded: s3 accepted %d connections", s3.accepted())
	}

	// Known weakness of the "JWT only" ablation: with no service
	// identity, anyone holding a valid internal token may call any hop
	// directly, skipping Edge and s1.
	t.Run("JWT only: direct call with a valid token is accepted", func(t *testing.T) {
		resp, body := postAuth(t, c, s2.url, internal(nil))
		if resp.StatusCode != 200 || len(body) != 256 {
			t.Errorf("status %d, %d bytes; want 200, 256", resp.StatusCode, len(body))
		}
		if s3.Stats.JWTVerifications.Load() != 1 {
			t.Errorf("s3 verified %d tokens, want 1 (the token travels on)", s3.Stats.JWTVerifications.Load())
		}
	})
}

// mTLS + JWT: caller authorization runs first, so a wrong caller is turned
// away without any token cryptography; and the same direct call that "JWT
// only" accepts is now refused.
func TestCallerAuthorizationRunsBeforeJWT(t *testing.T) {
	p := newTestPKI(t)
	s2 := startNode(t, p.secureConfig("s2", "", "s1", true, true))
	valid := "Bearer " + sign(t, p.keys().internal, internalClaims())

	asS1 := p.client(caller{leaf: p.leaf("s1")})
	asS3 := p.client(caller{leaf: p.leaf("s3")})

	resp, _ := postAuth(t, asS3, s2.url, valid)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("wrong caller with a valid token: status %d, want 403", resp.StatusCode)
	}
	if got := s2.Stats.JWTVerifications.Load(); got != 0 {
		t.Errorf("token was verified (%d times) for a caller that is not allowed", got)
	}
	if s2.Stats.AuthzDenied.Get(metrics.ReasonCallerNotAllowed) != 1 {
		t.Error("denial not counted as caller_not_allowed")
	}

	if resp, _ := postAuth(t, asS1, s2.url, ""); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("right caller without a token: status %d, want 401", resp.StatusCode)
	}
	if resp, _ := postAuth(t, asS1, s2.url, "Bearer "+p.externalToken()); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("right caller with an external token: status %d, want 401", resp.StatusCode)
	}
	if resp, body := postAuth(t, asS1, s2.url, valid); resp.StatusCode != http.StatusOK || len(body) != 256 {
		t.Errorf("right caller with a valid token: status %d, %d bytes", resp.StatusCode, len(body))
	}
}

// Edge mints one fresh internal token per request and every hop passes
// exactly that token on. With JWT off nothing is passed on at all.
func TestInternalTokenPropagation(t *testing.T) {
	var mu sync.Mutex
	var seen []string
	last := http.Server{Protocols: http1Only(), Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		mu.Lock()
		seen = append(seen, r.Header.Get("Authorization"))
		mu.Unlock()
		_, _ = w.Write([]byte("ok"))
	})}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = last.Serve(ln) }()
	t.Cleanup(func() { _ = last.Close() })
	stubURL := "http://" + ln.Addr().String()

	p := newTestPKI(t)
	c := testClient(t)
	externalAuth := "Bearer " + p.externalToken()

	t.Run("JWT on", func(t *testing.T) {
		s1 := startNode(t, p.secureConfig("s1", stubURL, "edge", false, true))
		edge := startNode(t, p.secureConfig("edge", s1.url, "", false, true))
		for i := 0; i < 2; i++ {
			if resp, _ := postAuth(t, c, edge.url, externalAuth); resp.StatusCode != 200 {
				t.Fatalf("status %d", resp.StatusCode)
			}
		}
		mu.Lock()
		got := append([]string(nil), seen...)
		seen = nil
		mu.Unlock()
		if len(got) != 2 {
			t.Fatalf("last server saw %d requests, want 2", len(got))
		}
		if got[0] == got[1] {
			t.Error("two requests carried the same internal token; Edge must mint one per request")
		}
		verifier := jwtauth.NewVerifier(&p.keys().internal.PublicKey, jwtauth.InternalIssuer, jwtauth.InternalAudience)
		for _, auth := range got {
			if auth == externalAuth {
				t.Fatal("the external token travelled past Edge")
			}
			claims, err := verifier.Verify(strings.TrimPrefix(auth, "Bearer "))
			if err != nil {
				t.Fatalf("token after two hops is not a valid internal token: %v", err)
			}
			if claims.Subject != "user-1" || claims.Scope != jwtauth.ScopeHopInvoke {
				t.Errorf("sub %q scope %q", claims.Subject, claims.Scope)
			}
			if ttl := claims.ExpiresAt.Sub(claims.IssuedAt.Time); ttl != time.Minute {
				t.Errorf("token lifetime = %v, want the configured 1m", ttl)
			}
		}
	})

	t.Run("JWT off: Edge ignores the token and passes nothing on", func(t *testing.T) {
		s1 := startNode(t, p.secureConfig("s1", stubURL, "edge", false, false))
		edge := startNode(t, p.secureConfig("edge", s1.url, "", false, false))
		// Even a useless token must not matter when JWT is off.
		for _, auth := range []string{externalAuth, "Bearer garbage", ""} {
			if resp, _ := postAuth(t, c, edge.url, auth); resp.StatusCode != 200 {
				t.Fatalf("auth %q: status %d, want 200", auth, resp.StatusCode)
			}
		}
		mu.Lock()
		defer mu.Unlock()
		for _, auth := range seen {
			if auth != "" {
				t.Errorf("Authorization %q reached the last server with JWT off", auth)
			}
		}
		if edge.Stats.JWTVerifications.Load() != 0 {
			t.Error("Edge verified a token with JWT off")
		}
	})
}

// Startup fails loudly when token keys are missing or belong to another role.
func TestJWTSetupErrors(t *testing.T) {
	p := newTestPKI(t)

	t.Run("no token keys in the directory", func(t *testing.T) {
		cfg := p.secureConfig("s1", "", "edge", false, true)
		cfg.PKIDir = p.dir("s9") // TLS material only
		if _, err := New(cfg); err == nil {
			t.Error("hop started with JWT on and no verification key")
		}
	})
	t.Run("hop directory given to Edge", func(t *testing.T) {
		cfg := p.secureConfig("edge", "http://127.0.0.1:1", "", false, true)
		cfg.PKIDir = p.fullDir("s1") // has no signing key
		if _, err := New(cfg); err == nil {
			t.Error("Edge started without the signing key")
		}
	})
	t.Run("Edge directory given to a hop", func(t *testing.T) {
		cfg := p.secureConfig("s1", "", "edge", false, true)
		cfg.PKIDir = p.fullDir("edge") // has the signing key, not the public key file
		if _, err := New(cfg); err == nil {
			t.Error("a hop started from Edge's directory")
		}
	})
	t.Run("baseline needs no token keys", func(t *testing.T) {
		cfg := baseConfig("s1", "")
		cfg.PKIDir = filepath.Join(p.root, "does-not-exist")
		if _, err := New(cfg); err != nil {
			t.Errorf("baseline New: %v", err)
		}
	})
}

package jwtauth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/Wojtke7/zt-bench/internal/metrics"
)

func newKey(t testing.TB) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

var testNow = time.Unix(1_800_000_000, 0)

func fixedClock() time.Time { return testNow }

func internalClaims() Claims {
	return Claims{
		Scope: ScopeHopInvoke,
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    InternalIssuer,
			Audience:  jwt.ClaimStrings{InternalAudience},
			Subject:   "user-1",
			IssuedAt:  jwt.NewNumericDate(testNow),
			ExpiresAt: jwt.NewNumericDate(testNow.Add(time.Minute)),
		},
	}
}

func mustSign(t testing.TB, method jwt.SigningMethod, key any, claims jwt.Claims) string {
	t.Helper()
	s, err := jwt.NewWithClaims(method, claims).SignedString(key)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	return s
}

func b64(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }

func TestVerify(t *testing.T) {
	key, otherKey := newKey(t), newKey(t)
	pubDER, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	v := newVerifier(&key.PublicKey, InternalIssuer, InternalAudience, fixedClock)

	with := func(mutate func(*Claims)) Claims {
		c := internalClaims()
		mutate(&c)
		return c
	}
	valid := mustSign(t, jwt.SigningMethodES256, key, internalClaims())
	parts := strings.Split(valid, ".")

	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tamperedPayload := b64(`{"scope":"hop:invoke admin","iss":"edge","aud":["internal"],"sub":"root","exp":9999999999}`)

	cases := []struct {
		name  string
		token string
		ok    bool
	}{
		{"valid", valid, true},
		{"forged signature (another key)", mustSign(t, jwt.SigningMethodES256, otherKey, internalClaims()), false},
		{"alg=none, no signature", b64(`{"alg":"none","typ":"JWT"}`) + "." + parts[1] + ".", false},
		{"alg=none, original signature kept", b64(`{"alg":"none","typ":"JWT"}`) + "." + parts[1] + "." + parts[2], false},
		{"algorithm confusion: HS256 keyed with the public key", mustSign(t, jwt.SigningMethodHS256, pubDER, internalClaims()), false},
		{"other curve (ES384)", mustSign(t, jwt.SigningMethodES384, p384, internalClaims()), false},
		{"header says ES384, signature is ES256", b64(`{"alg":"ES384","typ":"JWT"}`) + "." + parts[1] + "." + parts[2], false},
		{"payload replaced, signature kept", parts[0] + "." + tamperedPayload + "." + parts[2], false},
		{"signature truncated", valid[:len(valid)-4], false},
		{"expired one second ago", mustSign(t, jwt.SigningMethodES256, key, with(func(c *Claims) { c.ExpiresAt = jwt.NewNumericDate(testNow.Add(-time.Second)) })), false},
		{"no exp", mustSign(t, jwt.SigningMethodES256, key, with(func(c *Claims) { c.ExpiresAt = nil })), false},
		{"issued in the future", mustSign(t, jwt.SigningMethodES256, key, with(func(c *Claims) { c.IssuedAt = jwt.NewNumericDate(testNow.Add(time.Hour)) })), false},
		{"not valid yet (nbf)", mustSign(t, jwt.SigningMethodES256, key, with(func(c *Claims) { c.NotBefore = jwt.NewNumericDate(testNow.Add(time.Hour)) })), false},
		{"wrong audience", mustSign(t, jwt.SigningMethodES256, key, with(func(c *Claims) { c.Audience = jwt.ClaimStrings{"other"} })), false},
		{"no audience", mustSign(t, jwt.SigningMethodES256, key, with(func(c *Claims) { c.Audience = nil })), false},
		{"several audiences including ours", mustSign(t, jwt.SigningMethodES256, key, with(func(c *Claims) { c.Audience = jwt.ClaimStrings{InternalAudience, "other"} })), false},
		{"wrong issuer", mustSign(t, jwt.SigningMethodES256, key, with(func(c *Claims) { c.Issuer = "mallory" })), false},
		{"no issuer", mustSign(t, jwt.SigningMethodES256, key, with(func(c *Claims) { c.Issuer = "" })), false},
		// A correctly signed token of the other kind (same key on purpose:
		// iss/aud alone must be enough to tell the kinds apart).
		{"external token", mustSign(t, jwt.SigningMethodES256, key, NewExternalClaims("user-1", testNow, testNow.Add(time.Minute))), false},
		{"empty", "", false},
		{"garbage", "not-a-token", false},
		{"two parts", parts[0] + "." + parts[1], false},
		// The verifier does not judge scope; a token without it is valid here
		// and stopped by the middleware (403).
		{"valid without scope", mustSign(t, jwt.SigningMethodES256, key, with(func(c *Claims) { c.Scope = "" })), true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			claims, err := v.Verify(tc.token)
			if tc.ok && err != nil {
				t.Fatalf("rejected: %v", err)
			}
			if !tc.ok && err == nil {
				t.Fatalf("ACCEPTED a token that must be rejected; claims: %+v", claims)
			}
			if tc.ok && claims.Subject != "user-1" {
				t.Errorf("sub = %q", claims.Subject)
			}
		})
	}
}

// Algorithm confusion is blocked by independent layers; each one alone must
// be enough.
func TestAlgorithmConfusionLayers(t *testing.T) {
	key := newKey(t)
	pubDER, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	hs256 := mustSign(t, jwt.SigningMethodHS256, pubDER, internalClaims())
	none := b64(`{"alg":"none","typ":"JWT"}`) + "." + strings.Split(hs256, ".")[1] + "."
	clock := jwt.WithTimeFunc(fixedClock)

	// The trap itself: a keyfunc that hands the public key out as bytes,
	// with no allow-list, accepts the forged HS256 token.
	naive := func(*jwt.Token) (any, error) { return pubDER, nil }
	if _, err := jwt.NewParser(clock).Parse(hs256, naive); err != nil {
		t.Fatalf("the attack this test guards against no longer works (%v); re-check the test", err)
	}

	// The verifier as the service builds it; its two parts are tested
	// separately, each combined with a deliberately weak counterpart.
	v := newVerifier(&key.PublicKey, InternalIssuer, InternalAudience, fixedClock)

	t.Run("layer 1: the verifier's allow-list alone", func(t *testing.T) {
		if _, err := v.parser.Parse(hs256, naive); err == nil {
			t.Error("the verifier's parser accepted HS256 with a naive keyfunc: no allow-list")
		}
	})
	t.Run("layers 2+3: the verifier's keyfunc alone", func(t *testing.T) {
		p := jwt.NewParser(clock) // no allow-list
		for name, tok := range map[string]string{"HS256": hs256, "none": none} {
			if _, err := p.Parse(tok, v.keyfunc); err == nil {
				t.Errorf("keyfunc did not stop %s", name)
			}
		}
	})
	t.Run("layer 3: key type alone", func(t *testing.T) {
		// Even a keyfunc that forgets to check the method is safe as long
		// as it returns a typed ECDSA key.
		typed := func(*jwt.Token) (any, error) { return &key.PublicKey, nil }
		if _, err := jwt.NewParser(clock).Parse(hs256, typed); err == nil {
			t.Error("typed key did not stop HS256")
		}
	})
}

// No caching: the same token is accepted while valid and rejected once it
// has expired.
func TestVerifyChecksExpiryEveryTime(t *testing.T) {
	key := newKey(t)
	now := testNow
	v := newVerifier(&key.PublicKey, InternalIssuer, InternalAudience, func() time.Time { return now })
	token := mustSign(t, jwt.SigningMethodES256, key, internalClaims()) // lives one minute

	if _, err := v.Verify(token); err != nil {
		t.Fatalf("fresh token rejected: %v", err)
	}
	now = testNow.Add(59 * time.Second)
	if _, err := v.Verify(token); err != nil {
		t.Fatalf("token rejected before its expiry: %v", err)
	}
	now = testNow.Add(61 * time.Second)
	if _, err := v.Verify(token); err == nil {
		t.Fatal("token accepted after its expiry: a result was cached or exp is not checked")
	}
}

func TestSignerMintsInternalTokens(t *testing.T) {
	key := newKey(t)
	s := &Signer{key: key, ttl: 60 * time.Second, now: fixedClock}
	token, err := s.Mint("user-7")
	if err != nil {
		t.Fatal(err)
	}
	claims, err := newVerifier(&key.PublicKey, InternalIssuer, InternalAudience, fixedClock).Verify(token)
	if err != nil {
		t.Fatalf("minted token does not verify as internal: %v", err)
	}
	if claims.Subject != "user-7" || claims.Scope != ScopeHopInvoke {
		t.Errorf("sub %q scope %q, want user-7 and %s", claims.Subject, claims.Scope, ScopeHopInvoke)
	}
	if got := claims.ExpiresAt.Sub(claims.IssuedAt.Time); got != 60*time.Second {
		t.Errorf("lifetime = %v, want 60s", got)
	}
	// It is not acceptable as an external token.
	if _, err := newVerifier(&key.PublicKey, ExternalIssuer, ExternalAudience, fixedClock).Verify(token); err == nil {
		t.Error("internal token verified as an external one")
	}
	// ECDSA signatures are randomized: two tokens for one request differ.
	again, _ := s.Mint("user-7")
	if again == token {
		t.Error("two minted tokens are identical")
	}
}

func TestHasScope(t *testing.T) {
	cases := []struct {
		list, want string
		ok         bool
	}{
		{"hop:invoke", "hop:invoke", true},
		{"read hop:invoke write", "hop:invoke", true},
		{"read  hop:invoke", "hop:invoke", true}, // double space
		{"", "hop:invoke", false},
		{"hop:invoke2", "hop:invoke", false},
		{"xhop:invoke", "hop:invoke", false},
		{"hop:inv", "hop:invoke", false},
		{"hop:invoke,admin", "hop:invoke", false}, // comma is not a separator
		{"HOP:INVOKE", "hop:invoke", false},
		{"hop:invoke", "", false},
		{"   ", "hop:invoke", false},
	}
	for _, tc := range cases {
		if got := HasScope(tc.list, tc.want); got != tc.ok {
			t.Errorf("HasScope(%q, %q) = %t, want %t", tc.list, tc.want, got, tc.ok)
		}
	}
	if allocs := testing.AllocsPerRun(100, func() { HasScope("read hop:invoke write", "hop:invoke") }); allocs != 0 {
		t.Errorf("HasScope allocates %.0f objects, want 0", allocs)
	}
}

func TestBearerToken(t *testing.T) {
	cases := []struct {
		header string
		want   string
		ok     bool
	}{
		{"Bearer abc.def.ghi", "abc.def.ghi", true},
		{"bearer abc.def.ghi", "abc.def.ghi", true}, // scheme is case-insensitive (RFC 9110)
		{"", "", false},
		{"Bearer", "", false},
		{"Bearer ", "", false},
		{"Basic dXNlcjpwYXNz", "", false},
		{"abc.def.ghi", "", false},
		{"Token abc.def.ghi", "", false},
	}
	for _, tc := range cases {
		r := httptest.NewRequest(http.MethodPost, "/hop", nil)
		if tc.header != "" {
			r.Header.Set("Authorization", tc.header)
		}
		got, ok := bearerToken(r)
		if got != tc.want || ok != tc.ok {
			t.Errorf("bearerToken(%q) = %q, %t; want %q, %t", tc.header, got, ok, tc.want, tc.ok)
		}
	}
}

// The hop middleware: status codes, reasons, counters, and that the handler
// only runs for an authorized request.
func TestVerifyInternalMiddleware(t *testing.T) {
	key := newKey(t)
	v := newVerifier(&key.PublicKey, InternalIssuer, InternalAudience, fixedClock)
	valid := mustSign(t, jwt.SigningMethodES256, key, internalClaims())
	noScope := internalClaims()
	noScope.Scope = "other:thing"
	expired := internalClaims()
	expired.ExpiresAt = jwt.NewNumericDate(testNow.Add(-time.Second))

	cases := []struct {
		name       string
		header     string
		wantStatus int
		wantReason string
		verified   bool // did it get as far as signature verification
	}{
		{"valid token", "Bearer " + valid, http.StatusOK, "", true},
		{"no header", "", http.StatusUnauthorized, metrics.ReasonTokenMissing, false},
		{"not a bearer header", "Basic dXNlcjpwYXNz", http.StatusUnauthorized, metrics.ReasonTokenMissing, false},
		{"garbage token", "Bearer nonsense", http.StatusUnauthorized, metrics.ReasonTokenInvalid, true},
		{"expired token", "Bearer " + mustSign(t, jwt.SigningMethodES256, key, expired), http.StatusUnauthorized, metrics.ReasonTokenInvalid, true},
		{"valid token, wrong scope", "Bearer " + mustSign(t, jwt.SigningMethodES256, key, noScope), http.StatusForbidden, metrics.ReasonScopeMissing, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st := metrics.New()
			reached := false
			var forwarded string
			h := VerifyInternal(v, ScopeHopInvoke, st)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				reached = true
				forwarded, _ = r.Context().Value(ctxKey{}).(string)
			}))
			r := httptest.NewRequest(http.MethodPost, "/hop", nil)
			if tc.header != "" {
				r.Header.Set("Authorization", tc.header)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, r)

			if rec.Code != tc.wantStatus {
				t.Errorf("status = %d, want %d", rec.Code, tc.wantStatus)
			}
			if reached != (tc.wantStatus == http.StatusOK) {
				t.Errorf("handler reached = %t", reached)
			}
			if tc.wantReason == "" {
				if st.AuthzDenied.Total() != 0 {
					t.Errorf("denials = %d, want 0", st.AuthzDenied.Total())
				}
				if forwarded != tc.header {
					t.Errorf("token for the next hop = %q, want the received header unchanged", forwarded)
				}
			} else if st.AuthzDenied.Get(tc.wantReason) != 1 || st.AuthzDenied.Total() != 1 {
				t.Errorf("denied{%s} = %d of %d, want 1 of 1", tc.wantReason, st.AuthzDenied.Get(tc.wantReason), st.AuthzDenied.Total())
			}
			wantVerifications := int64(0)
			if tc.verified {
				wantVerifications = 1
			}
			if got := st.JWTVerifications.Load(); got != wantVerifications {
				t.Errorf("verifications = %d, want %d", got, wantVerifications)
			}
			body := strings.TrimSpace(rec.Body.String())
			if tc.wantStatus == http.StatusUnauthorized && body != "unauthorized" || tc.wantStatus == http.StatusForbidden && body != "forbidden" {
				t.Errorf("body = %q, want a fixed body without details", body)
			}
		})
	}
}

// The Edge middleware exchanges a valid external token for a fresh internal one.
func TestExchangeAtEdgeMiddleware(t *testing.T) {
	externalKey, internalKey := newKey(t), newKey(t)
	external := newVerifier(&externalKey.PublicKey, ExternalIssuer, ExternalAudience, fixedClock)
	internal := newVerifier(&internalKey.PublicKey, InternalIssuer, InternalAudience, fixedClock)
	signer := &Signer{key: internalKey, ttl: time.Minute, now: fixedClock}
	st := metrics.New()

	var forwarded []string
	h := ExchangeAtEdge(external, signer, ScopeHopInvoke, st)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		v, _ := r.Context().Value(ctxKey{}).(string)
		forwarded = append(forwarded, v)
	}))
	do := func(header string) int {
		r := httptest.NewRequest(http.MethodPost, "/hop", nil)
		if header != "" {
			r.Header.Set("Authorization", header)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		return rec.Code
	}

	externalToken := mustSign(t, jwt.SigningMethodES256, externalKey, NewExternalClaims("user-9", testNow, testNow.Add(time.Hour)))
	for i := 0; i < 2; i++ {
		if code := do("Bearer " + externalToken); code != http.StatusOK {
			t.Fatalf("valid external token: status %d", code)
		}
	}
	if len(forwarded) != 2 || forwarded[0] == forwarded[1] {
		t.Fatalf("want two different internal tokens for two requests, got %d (equal: %t)", len(forwarded), len(forwarded) == 2 && forwarded[0] == forwarded[1])
	}
	for _, header := range forwarded {
		if header == "Bearer "+externalToken {
			t.Fatal("Edge passed the external token on")
		}
		claims, err := internal.Verify(strings.TrimPrefix(header, "Bearer "))
		if err != nil {
			t.Fatalf("minted token is not a valid internal token: %v", err)
		}
		if claims.Subject != "user-9" {
			t.Errorf("sub = %q, want the subject of the external token", claims.Subject)
		}
	}
	if st.JWTVerifications.Load() != 2 || st.JWTIssued.Load() != 2 {
		t.Errorf("verifications = %d, issued = %d; want 2 and 2", st.JWTVerifications.Load(), st.JWTIssued.Load())
	}

	// An internal token is not accepted at Edge, even a perfectly valid one.
	internalToken, _ := signer.Mint("user-9")
	if code := do("Bearer " + internalToken); code != http.StatusUnauthorized {
		t.Errorf("internal token at Edge: status %d, want 401", code)
	}
	if code := do(""); code != http.StatusUnauthorized {
		t.Errorf("no token at Edge: status %d, want 401", code)
	}
	if st.JWTIssued.Load() != 2 {
		t.Errorf("issued = %d after rejected requests, want still 2", st.JWTIssued.Load())
	}
}

type captureRT struct{ got *http.Request }

func (c *captureRT) RoundTrip(r *http.Request) (*http.Response, error) {
	c.got = r
	return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}, nil
}

func TestPropagate(t *testing.T) {
	inner := &captureRT{}
	rt := Propagate(inner)

	ctx := context.WithValue(context.Background(), ctxKey{}, "Bearer tok")
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "http://next/hop", nil)
	req.Header.Set("Content-Type", "application/json")
	if _, err := rt.RoundTrip(req); err != nil {
		t.Fatal(err)
	}
	if got := inner.got.Header.Get("Authorization"); got != "Bearer tok" {
		t.Errorf("outbound Authorization = %q, want %q", got, "Bearer tok")
	}
	if inner.got.Header.Get("Content-Type") != "application/json" {
		t.Error("other headers were lost")
	}
	// The RoundTripper contract: the caller's request is not modified.
	if req.Header.Get("Authorization") != "" {
		t.Error("Propagate modified the request it was given")
	}
}

func TestLoadKeys(t *testing.T) {
	dir := t.TempDir()
	key := newKey(t)
	write := func(name, blockType string, der []byte) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der}), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	privDER, _ := x509.MarshalPKCS8PrivateKey(key)
	pubDER, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	privPath, pubPath := write("k.key", "PRIVATE KEY", privDER), write("k.pub", "PUBLIC KEY", pubDER)

	priv, err := LoadPrivateKey(privPath)
	if err != nil || !priv.Equal(key) {
		t.Errorf("LoadPrivateKey: %v", err)
	}
	pub, err := LoadPublicKey(pubPath)
	if err != nil || !pub.Equal(&key.PublicKey) {
		t.Errorf("LoadPublicKey: %v", err)
	}

	// Wrong kind of file in the wrong place must fail at startup.
	if _, err := LoadPublicKey(privPath); err == nil {
		t.Error("loaded a private key file as a public key")
	}
	if _, err := LoadPrivateKey(pubPath); err == nil {
		t.Error("loaded a public key file as a private key")
	}
	if _, err := LoadPublicKey(filepath.Join(dir, "missing")); err == nil {
		t.Error("loaded a missing file")
	}
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	p384DER, _ := x509.MarshalPKIXPublicKey(&p384.PublicKey)
	if _, err := LoadPublicKey(write("p384.pub", "PUBLIC KEY", p384DER)); err == nil {
		t.Error("loaded a P-384 key; only P-256 fits ES256")
	}
}

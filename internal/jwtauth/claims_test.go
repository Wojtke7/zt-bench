package jwtauth

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// The two token kinds must differ in issuer and audience, otherwise one could
// be replayed in place of the other.
func TestTokenKindsAreDistinct(t *testing.T) {
	if ExternalIssuer == InternalIssuer {
		t.Error("external and internal tokens share an issuer")
	}
	if ExternalAudience == InternalAudience {
		t.Error("external and internal tokens share an audience")
	}
}

func TestSignExternalToken(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	iat := time.Unix(1_800_000_000, 0)
	exp := iat.Add(time.Hour)
	token, err := Sign(key, NewExternalClaims("user-1", iat, exp))
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("token has %d parts, want 3", len(parts))
	}
	decode := func(part string) map[string]any {
		raw, err := base64.RawURLEncoding.DecodeString(part)
		if err != nil {
			t.Fatalf("decode: %v", err)
		}
		var m map[string]any
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		return m
	}

	header := decode(parts[0])
	if header["alg"] != "ES256" || header["typ"] != "JWT" {
		t.Errorf("header = %v, want alg ES256, typ JWT", header)
	}

	// The exact wire form of the claims: this is what Edge parses.
	payload := decode(parts[1])
	want := map[string]any{
		"iss":   ExternalIssuer,
		"aud":   []any{ExternalAudience},
		"sub":   "user-1",
		"scope": ScopeHopInvoke,
		"iat":   float64(iat.Unix()),
		"exp":   float64(exp.Unix()),
	}
	if len(payload) != len(want) {
		t.Errorf("payload has claims %v, want exactly %v", payload, want)
	}
	for k, v := range want {
		got := payload[k]
		if list, ok := v.([]any); ok {
			gotList, ok := got.([]any)
			if !ok || len(gotList) != len(list) || gotList[0] != list[0] {
				t.Errorf("claim %s = %v, want %v", k, got, v)
			}
			continue
		}
		if got != v {
			t.Errorf("claim %s = %v, want %v", k, got, v)
		}
	}

	// ES256 signature is the raw r||s form: 64 bytes.
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sig) != 64 {
		t.Errorf("signature is %d bytes (err %v), want 64", len(sig), err)
	}
}

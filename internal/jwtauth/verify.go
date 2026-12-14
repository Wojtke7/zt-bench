package jwtauth

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

var (
	errAlgorithm = errors.New("token is not signed with ES256")
	errAudience  = errors.New("token must have exactly one audience")
)

// Verifier checks signature, algorithm, iss, aud and exp of one token kind.
// Nothing is cached: every call verifies the signature.
type Verifier struct {
	parser  *jwt.Parser
	keyfunc jwt.Keyfunc
}

func NewVerifier(pub *ecdsa.PublicKey, issuer, audience string) *Verifier {
	return newVerifier(pub, issuer, audience, time.Now)
}

func newVerifier(pub *ecdsa.PublicKey, issuer, audience string, now func() time.Time) *Verifier {
	return &Verifier{
		parser: jwt.NewParser(
			jwt.WithValidMethods([]string{jwt.SigningMethodES256.Alg()}),
			jwt.WithIssuer(issuer),
			jwt.WithAudience(audience),
			jwt.WithExpirationRequired(),
			jwt.WithIssuedAt(),
			jwt.WithTimeFunc(now), // no leeway: the services share one clock
		),
		keyfunc: es256Keyfunc(pub),
	}
}

// es256Keyfunc refuses any method but ES256 and only ever returns an
// *ecdsa.PublicKey, which HMAC or "none" cannot use.
func es256Keyfunc(pub *ecdsa.PublicKey) jwt.Keyfunc {
	return func(t *jwt.Token) (any, error) {
		if t.Method != jwt.SigningMethodES256 {
			return nil, errAlgorithm
		}
		return pub, nil
	}
}

func (v *Verifier) Verify(token string) (*Claims, error) {
	claims := new(Claims)
	if _, err := v.parser.ParseWithClaims(token, claims, v.keyfunc); err != nil {
		return nil, err
	}
	// the library accepts any audience list that contains ours
	if len(claims.Audience) != 1 {
		return nil, errAudience
	}
	return claims, nil
}

// HasScope reports whether the space-separated list contains want, without allocating.
func HasScope(list, want string) bool {
	if want == "" {
		return false
	}
	for len(list) > 0 {
		end := 0
		for end < len(list) && list[end] != ' ' {
			end++
		}
		if list[:end] == want {
			return true
		}
		for end < len(list) && list[end] == ' ' {
			end++
		}
		list = list[end:]
	}
	return false
}

type Signer struct {
	key *ecdsa.PrivateKey
	ttl time.Duration
	now func() time.Time
}

func NewSigner(key *ecdsa.PrivateKey, ttl time.Duration) *Signer {
	return &Signer{key: key, ttl: ttl, now: time.Now}
}

// Mint signs an internal token carrying only the scope the chain needs.
func (s *Signer) Mint(subject string) (string, error) {
	now := s.now()
	return Sign(s.key, Claims{
		Scope: ScopeHopInvoke,
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    InternalIssuer,
			Audience:  jwt.ClaimStrings{InternalAudience},
			Subject:   subject,
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(s.ttl)),
		},
	})
}

func LoadPublicKey(path string) (*ecdsa.PublicKey, error) {
	der, err := readPEM(path, "PUBLIC KEY")
	if err != nil {
		return nil, err
	}
	key, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	pub, ok := key.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		return nil, fmt.Errorf("%s: want an ECDSA P-256 public key, got %T", path, key)
	}
	return pub, nil
}

func LoadPrivateKey(path string) (*ecdsa.PrivateKey, error) {
	der, err := readPEM(path, "PRIVATE KEY")
	if err != nil {
		return nil, err
	}
	key, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	priv, ok := key.(*ecdsa.PrivateKey)
	if !ok || priv.Curve != elliptic.P256() {
		return nil, fmt.Errorf("%s: want an ECDSA P-256 private key, got %T", path, key)
	}
	return priv, nil
}

func readPEM(path, blockType string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != blockType {
		return nil, fmt.Errorf("%s: no %s PEM block", path, blockType)
	}
	return block.Bytes, nil
}

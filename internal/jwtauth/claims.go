// Package jwtauth: the external token (from the client, verified by Edge) and
// the internal token (minted by Edge per request, verified by every hop) have
// separate key pairs and separate iss/aud, so neither passes for the other.
package jwtauth

import (
	"crypto/ecdsa"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const (
	ExternalIssuer   = "idp"
	ExternalAudience = "edge"

	InternalIssuer   = "edge"
	InternalAudience = "internal"

	ScopeHopInvoke = "hop:invoke"
)

type Claims struct {
	Scope string `json:"scope,omitempty"`
	jwt.RegisteredClaims
}

// NewExternalClaims has no nbf: the token is generated ahead of time,
// possibly on a machine with a different clock.
func NewExternalClaims(subject string, issuedAt, expiresAt time.Time) Claims {
	return Claims{
		Scope: ScopeHopInvoke,
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    ExternalIssuer,
			Audience:  jwt.ClaimStrings{ExternalAudience},
			Subject:   subject,
			IssuedAt:  jwt.NewNumericDate(issuedAt),
			ExpiresAt: jwt.NewNumericDate(expiresAt),
		},
	}
}

func Sign(key *ecdsa.PrivateKey, claims Claims) (string, error) {
	return jwt.NewWithClaims(jwt.SigningMethodES256, claims).SignedString(key)
}

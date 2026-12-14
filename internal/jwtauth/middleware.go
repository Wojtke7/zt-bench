package jwtauth

import (
	"context"
	"net/http"
	"strings"

	"github.com/Wojtke7/zt-bench/internal/metrics"
)

const bearerPrefix = "Bearer "

// ctxKey carries the outbound Authorization header from the middleware to
// the client decorator of the same node.
type ctxKey struct{}

// VerifyInternal is the hop middleware: 401 for a missing or invalid internal
// token, 403 without the scope. The token is passed on unchanged.
func VerifyInternal(v *Verifier, scope string, st *metrics.Stats) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if _, ok := authenticate(w, r, v, scope, st); !ok {
				return
			}
			ctx := context.WithValue(r.Context(), ctxKey{}, r.Header.Get("Authorization"))
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// ExchangeAtEdge verifies the external token and mints a fresh internal one
// for each request.
func ExchangeAtEdge(external *Verifier, signer *Signer, scope string, st *metrics.Stats) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			claims, ok := authenticate(w, r, external, scope, st)
			if !ok {
				return
			}
			token, err := signer.Mint(claims.Subject)
			if err != nil {
				http.Error(w, "token issue failed", http.StatusInternalServerError)
				return
			}
			st.JWTIssued.Add(1)
			ctx := context.WithValue(r.Context(), ctxKey{}, bearerPrefix+token)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

func authenticate(w http.ResponseWriter, r *http.Request, v *Verifier, scope string, st *metrics.Stats) (*Claims, bool) {
	token, ok := bearerToken(r)
	if !ok {
		st.AuthzDenied.Inc(metrics.ReasonTokenMissing)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return nil, false
	}
	st.JWTVerifications.Add(1)
	claims, err := v.Verify(token)
	if err != nil {
		st.AuthzDenied.Inc(metrics.ReasonTokenInvalid)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return nil, false
	}
	if !HasScope(claims.Scope, scope) {
		st.AuthzDenied.Inc(metrics.ReasonScopeMissing)
		http.Error(w, "forbidden", http.StatusForbidden)
		return nil, false
	}
	return claims, true
}

func bearerToken(r *http.Request) (string, bool) {
	h := r.Header.Get("Authorization")
	if len(h) <= len(bearerPrefix) || !strings.EqualFold(h[:len(bearerPrefix)], bearerPrefix) {
		return "", false
	}
	return h[len(bearerPrefix):], true
}

// Propagate attaches the internal token of the request being served to the
// call to the next hop.
func Propagate(next http.RoundTripper) http.RoundTripper {
	return propagator{next}
}

type propagator struct{ next http.RoundTripper }

func (p propagator) RoundTrip(req *http.Request) (*http.Response, error) {
	auth, _ := req.Context().Value(ctxKey{}).(string)
	if auth == "" {
		return p.next.RoundTrip(req)
	}
	// a RoundTripper must not modify its request
	out := new(http.Request)
	*out = *req
	out.Header = req.Header.Clone()
	out.Header.Set("Authorization", auth)
	return p.next.RoundTrip(out)
}

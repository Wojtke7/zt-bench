// Package metrics holds the counters of one node: they show after a run that
// nothing but the measured work happened (no denials, errors, or new
// connections inside the window).
package metrics

import (
	"sort"
	"sync/atomic"
)

const (
	ReasonNoClientCert     = "no_client_cert"
	ReasonBadIdentity      = "bad_identity"
	ReasonCallerNotAllowed = "caller_not_allowed"
	ReasonTokenMissing     = "token_missing"
	ReasonTokenInvalid     = "token_invalid"
	ReasonScopeMissing     = "scope_missing"
)

const (
	KindCanceled = "canceled"
	KindTimeout  = "timeout"
	KindConnect  = "connect"
	KindRelay    = "relay"
	KindOther    = "other"
)

type Stats struct {
	Requests            atomic.Int64 // reached the POST /hop handler; denominator of CPU per request
	ConnsAccepted       atomic.Int64
	ConnsDialed         atomic.Int64
	TLSHandshakesServer atomic.Int64
	TLSHandshakesClient atomic.Int64
	JWTVerifications    atomic.Int64
	JWTIssued           atomic.Int64

	AuthzDenied    *Labeled
	UpstreamErrors *Labeled
}

func New() *Stats {
	return &Stats{
		AuthzDenied: NewLabeled(ReasonNoClientCert, ReasonBadIdentity, ReasonCallerNotAllowed,
			ReasonTokenMissing, ReasonTokenInvalid, ReasonScopeMissing),
		UpstreamErrors: NewLabeled(KindCanceled, KindTimeout, KindConnect, KindRelay, KindOther),
	}
}

// Labeled is a counter with a fixed set of labels, so its map needs no lock.
type Labeled struct {
	counters map[string]*atomic.Int64
}

func NewLabeled(labels ...string) *Labeled {
	l := &Labeled{counters: make(map[string]*atomic.Int64, len(labels))}
	for _, name := range labels {
		l.counters[name] = new(atomic.Int64)
	}
	return l
}

func (l *Labeled) Inc(label string) { l.counters[label].Add(1) }

func (l *Labeled) Get(label string) int64 { return l.counters[label].Load() }

func (l *Labeled) Total() int64 {
	var total int64
	for _, c := range l.counters {
		total += c.Load()
	}
	return total
}

func (l *Labeled) Labels() []string {
	names := make([]string, 0, len(l.counters))
	for name := range l.counters {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

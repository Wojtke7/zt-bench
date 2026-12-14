package hop

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"runtime"
	"strconv"
	"sync/atomic"

	"github.com/Wojtke7/zt-bench/internal/config"
	"github.com/Wojtke7/zt-bench/internal/metrics"
)

type lastHop struct {
	requests      *atomic.Int64
	rounds        int
	body          []byte
	contentLength string
}

func newLastHop(cfg config.Config, requests *atomic.Int64) *lastHop {
	return &lastHop{
		requests:      requests,
		rounds:        cfg.WorkRounds,
		body:          bytes.Repeat([]byte("x"), cfg.ResponseBytes),
		contentLength: strconv.Itoa(cfg.ResponseBytes),
	}
}

func (l *lastHop) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	l.requests.Add(1)
	if _, err := io.Copy(io.Discard, http.MaxBytesReader(w, r.Body, MaxBodyBytes)); err != nil {
		http.Error(w, "read body", readErrorStatus(err))
		return
	}
	Work(l.rounds)
	h := w.Header()
	h.Set("Content-Type", "application/octet-stream")
	h.Set("Content-Length", l.contentLength) // never chunked
	w.Write(l.body)
}

type forwarder struct {
	requests *atomic.Int64
	errors   *metrics.Labeled
	client   *http.Client
	target   string
}

func (n *Node) newForwarder() *forwarder {
	return &forwarder{
		requests: &n.Stats.Requests,
		errors:   n.Stats.UpstreamErrors,
		client:   &http.Client{Transport: n.newRoundTripper(), Timeout: upstreamTimeout},
		target:   n.cfg.NextURL + "/hop",
	}
}

func (f *forwarder) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.requests.Add(1)
	in, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxBodyBytes))
	if err != nil {
		http.Error(w, "read body", readErrorStatus(err))
		return
	}

	req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, f.target, bytes.NewReader(in))
	if err != nil {
		http.Error(w, "build request", http.StatusInternalServerError)
		return
	}
	if ct := r.Header.Get("Content-Type"); ct != "" {
		req.Header.Set("Content-Type", ct)
	}

	resp, err := f.client.Do(req)
	if err != nil {
		f.fail(errorKind(err), err)
		http.Error(w, upstreamErrorBody, http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	h := w.Header()
	if ct := resp.Header.Get("Content-Type"); ct != "" {
		h.Set("Content-Type", ct)
	}
	if resp.ContentLength >= 0 {
		h.Set("Content-Length", strconv.FormatInt(resp.ContentLength, 10))
	}
	w.WriteHeader(resp.StatusCode)
	// Reading the whole body returns the connection to the pool.
	if _, err := io.Copy(w, resp.Body); err != nil {
		f.fail(metrics.KindRelay, err)
	}
}

func (f *forwarder) fail(kind string, err error) {
	f.errors.Inc(kind)
	log.Printf("upstream error kind=%s err=%v", kind, err)
}

func errorKind(err error) string {
	var netErr net.Error
	var opErr *net.OpError
	switch {
	case errors.Is(err, context.Canceled):
		return metrics.KindCanceled
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &netErr) && netErr.Timeout():
		return metrics.KindTimeout
	case errors.As(err, &opErr) && opErr.Op == "dial":
		return metrics.KindConnect
	default:
		return metrics.KindOther
	}
}

func readErrorStatus(err error) int {
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		return http.StatusRequestEntityTooLarge
	}
	return http.StatusBadRequest
}

// Work is the fixed CPU work of the last hop, the same in every configuration.
func Work(rounds int) {
	sum := sha256.Sum256([]byte("zt-bench"))
	for i := 0; i < rounds; i++ {
		sum = sha256.Sum256(sum[:])
	}
	runtime.KeepAlive(&sum)
}

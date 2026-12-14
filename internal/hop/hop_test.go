package hop

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Wojtke7/zt-bench/internal/config"
	"github.com/Wojtke7/zt-bench/internal/metrics"
)

type node struct {
	*Node
	url      string // main listener
	adminURL string // admin listener: /metrics, /healthz
}

func (n *node) accepted() int64 { return n.Stats.ConnsAccepted.Load() }

func baseConfig(name, nextURL string) config.Config {
	role := config.RoleHop
	if name == "edge" {
		role = config.RoleEdge
	}
	return config.Config{
		Role:                role,
		Name:                name,
		NextURL:             nextURL,
		WorkRounds:          10,
		ResponseBytes:       256,
		MaxIdleConnsPerHost: 64,
	}
}

func startNode(t *testing.T, cfg config.Config) *node {
	t.Helper()
	n, err := New(cfg)
	if err != nil {
		t.Fatalf("New(%s): %v", cfg.Name, err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	adminLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen admin: %v", err)
	}
	go func() { _ = n.Serve(ln) }()
	go func() { _ = n.ServeAdmin(adminLn) }()
	t.Cleanup(func() { _ = n.Close() })
	scheme := "http"
	if n.ServesTLS() {
		scheme = "https"
	}
	return &node{Node: n, url: scheme + "://" + ln.Addr().String(), adminURL: "http://" + adminLn.Addr().String()}
}

// startChain runs edge -> s1 -> ... -> sN; nodes[0] is edge.
func startChain(t *testing.T, n int, mutate func(*config.Config)) []*node {
	t.Helper()
	nodes := make([]*node, n+1)
	next := ""
	for i := n; i >= 0; i-- {
		name := fmt.Sprintf("s%d", i)
		if i == 0 {
			name = "edge"
		}
		cfg := baseConfig(name, next)
		if mutate != nil {
			mutate(&cfg)
		}
		nodes[i] = startNode(t, cfg)
		next = nodes[i].url
	}
	return nodes
}

func testClient(t *testing.T) *http.Client {
	t.Helper()
	tr := &http.Transport{Protocols: http1Only()}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr, Timeout: 5 * time.Second}
}

func post(t *testing.T, c *http.Client, url, contentType string, body []byte) (*http.Response, []byte) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, url+"/hop", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatalf("POST %s: %v", url, err)
	}
	defer resp.Body.Close()
	out, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	return resp, out
}

// The response has the same size and framing for every chain length.
func TestChainResponseIsConstantAcrossN(t *testing.T) {
	for _, size := range []int{256, 4096} { // 4096 does not fit net/http's write buffer
		for _, n := range []int{1, 2, 4} {
			t.Run(fmt.Sprintf("bytes=%d/N=%d", size, n), func(t *testing.T) {
				nodes := startChain(t, n, func(c *config.Config) { c.ResponseBytes = size })
				resp, body := post(t, testClient(t), nodes[0].url, "application/json", []byte("{}"))

				if resp.StatusCode != http.StatusOK {
					t.Fatalf("status = %d, want 200", resp.StatusCode)
				}
				if len(body) != size {
					t.Errorf("body = %d bytes, want %d", len(body), size)
				}
				if resp.ContentLength != int64(size) {
					t.Errorf("Content-Length = %d, want %d", resp.ContentLength, size)
				}
				if len(resp.TransferEncoding) != 0 {
					t.Errorf("Transfer-Encoding = %v, want none (no chunking)", resp.TransferEncoding)
				}
				if ct := resp.Header.Get("Content-Type"); ct != "application/octet-stream" {
					t.Errorf("Content-Type = %q", ct)
				}
				if resp.Proto != "HTTP/1.1" {
					t.Errorf("proto = %s, want HTTP/1.1", resp.Proto)
				}
			})
		}
	}
}

// HTTP/2 is not available, even when the client insists.
func TestServerRefusesHTTP2(t *testing.T) {
	nodes := startChain(t, 1, nil)

	h2 := new(http.Protocols)
	h2.SetUnencryptedHTTP2(true) // HTTP/2 with prior knowledge, no HTTP/1.1 fallback
	tr := &http.Transport{Protocols: h2}
	defer tr.CloseIdleConnections()
	c := &http.Client{Transport: tr, Timeout: 5 * time.Second}

	resp, err := c.Post(nodes[0].url+"/hop", "application/json", strings.NewReader("{}"))
	if err == nil {
		resp.Body.Close()
		t.Fatalf("HTTP/2 request succeeded with proto %s; server must speak HTTP/1.1 only", resp.Proto)
	}
}

// What a hop actually sends to the next hop.
func TestForwardedRequest(t *testing.T) {
	type seen struct {
		proto  string
		header http.Header
		body   []byte
	}
	got := make(chan seen, 1)
	next := http.Server{Protocols: http1Only(), Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got <- seen{r.Proto, r.Header.Clone(), b}
		_, _ = w.Write([]byte("ok"))
	})}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = next.Serve(ln) }()
	t.Cleanup(func() { _ = next.Close() })

	edge := startNode(t, baseConfig("edge", "http://"+ln.Addr().String()))
	c := testClient(t)

	t.Run("with content type", func(t *testing.T) {
		req, _ := http.NewRequest(http.MethodPost, edge.url+"/hop", strings.NewReader(`{"a":1}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer abc.def.ghi")
		req.Header.Set("X-Request-Id", "42")
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()

		s := <-got
		if s.proto != "HTTP/1.1" {
			t.Errorf("hop-to-hop proto = %s, want HTTP/1.1", s.proto)
		}
		if string(s.body) != `{"a":1}` {
			t.Errorf("forwarded body = %q", s.body)
		}
		if ct := s.header.Get("Content-Type"); ct != "application/json" {
			t.Errorf("Content-Type = %q, want application/json", ct)
		}
		// Baseline forwards no caller headers: propagating the token is part
		// of the JWT mechanism and is added only when JWT is on.
		for _, h := range []string{"Authorization", "X-Request-Id", "Accept-Encoding"} {
			if v, ok := s.header[h]; ok {
				t.Errorf("header %s = %q forwarded in baseline, want absent", h, v)
			}
		}
	})

	t.Run("without content type", func(t *testing.T) {
		req, _ := http.NewRequest(http.MethodPost, edge.url+"/hop", nil)
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()

		s := <-got
		if v, ok := s.header["Content-Type"]; ok {
			t.Errorf("Content-Type = %q, want header absent (not empty)", v)
		}
	})
}

// Sequential requests reuse one connection per pair of hops.
func TestSequentialRequestsReuseOneConnectionPerHop(t *testing.T) {
	const n, requests = 4, 50
	nodes := startChain(t, n, nil)
	c := testClient(t)
	for i := 0; i < requests; i++ {
		if resp, _ := post(t, c, nodes[0].url, "application/json", []byte("{}")); resp.StatusCode != http.StatusOK {
			t.Fatalf("request %d: status %d", i, resp.StatusCode)
		}
	}
	for i, nd := range nodes {
		if got := nd.accepted(); got != 1 {
			t.Errorf("node %d accepted %d connections for %d sequential requests, want 1", i, got, requests)
		}
		wantDialed := int64(1)
		if i == len(nodes)-1 {
			wantDialed = 0 // the last hop calls nobody
		}
		if got := nd.Stats.ConnsDialed.Load(); got != wantDialed {
			t.Errorf("node %d dialed %d connections, want %d", i, got, wantDialed)
		}
		if nd.Stats.TLSHandshakesServer.Load() != 0 || nd.Stats.TLSHandshakesClient.Load() != 0 {
			t.Errorf("node %d counted TLS handshakes in baseline", i)
		}
	}
}

// A failing hop yields 502 with a fixed, detail-free body, relayed unchanged.
func TestUpstreamFailureIsRelayedAs502(t *testing.T) {
	// Reserve a port and close it again: nothing listens there.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dead := "http://" + ln.Addr().String()
	ln.Close()

	s1 := startNode(t, baseConfig("s1", dead))
	edge := startNode(t, baseConfig("edge", s1.url))

	resp, body := post(t, testClient(t), edge.url, "application/json", []byte("{}"))
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", resp.StatusCode)
	}
	if got := strings.TrimSpace(string(body)); got != upstreamErrorBody {
		t.Errorf("body = %q, want %q (no internal details)", got, upstreamErrorBody)
	}
	if strings.Contains(string(body), "127.0.0.1") {
		t.Errorf("error body leaks the upstream address: %q", body)
	}
	// The failure is counted where it happened (s1), not where it was relayed.
	if got := s1.Stats.UpstreamErrors.Get(metrics.KindConnect); got != 1 {
		t.Errorf("s1 upstream connect errors = %d, want 1", got)
	}
	if got := edge.Stats.UpstreamErrors.Total(); got != 0 {
		t.Errorf("edge upstream errors = %d, want 0 (it only relayed a 502)", got)
	}
}

// Cancellation by the caller propagates down the chain.
func TestClientCancellationReachesNextHop(t *testing.T) {
	started := make(chan struct{})
	canceled := make(chan struct{})
	next := http.Server{Protocols: http1Only(), Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// net/http only notices a closed client connection once the request
		// body has been read to the end.
		_, _ = io.Copy(io.Discard, r.Body)
		close(started)
		<-r.Context().Done()
		close(canceled)
	})}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = next.Serve(ln) }()
	t.Cleanup(func() { _ = next.Close() })

	s1 := startNode(t, baseConfig("s1", "http://"+ln.Addr().String()))
	edge := startNode(t, baseConfig("edge", s1.url))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, edge.url+"/hop", strings.NewReader("{}"))
	errc := make(chan error, 1)
	go func() {
		resp, err := testClient(t).Do(req)
		if err == nil {
			resp.Body.Close()
		}
		errc <- err
	}()

	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("request never reached the last server")
	}
	cancel()
	select {
	case <-canceled:
	case <-time.After(5 * time.Second):
		t.Fatal("cancellation did not reach the last server")
	}
	if err := <-errc; err == nil {
		t.Error("client request succeeded after cancellation")
	}
}

func TestOversizedBodyIsRejected(t *testing.T) {
	big := bytes.Repeat([]byte("a"), MaxBodyBytes+1)
	c := testClient(t)

	t.Run("last hop", func(t *testing.T) {
		last := startNode(t, baseConfig("s1", ""))
		if resp, _ := post(t, c, last.url, "application/octet-stream", big); resp.StatusCode != http.StatusRequestEntityTooLarge {
			t.Errorf("status = %d, want 413", resp.StatusCode)
		}
	})
	t.Run("forwarder", func(t *testing.T) {
		nodes := startChain(t, 1, nil)
		if resp, _ := post(t, c, nodes[0].url, "application/octet-stream", big); resp.StatusCode != http.StatusRequestEntityTooLarge {
			t.Errorf("status = %d, want 413", resp.StatusCode)
		}
		// The oversized request must not have been forwarded.
		if got := nodes[1].accepted(); got != 0 {
			t.Errorf("last hop accepted %d connections, want 0", got)
		}
	})
}

func TestRoutes(t *testing.T) {
	nodes := startChain(t, 1, nil)
	c := testClient(t)

	// The main listener carries measured traffic only.
	for _, path := range []string{"/healthz", "/metrics", "/"} {
		resp, err := c.Get(nodes[0].url + path)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Errorf("GET %s on the main listener = %d, want 404", path, resp.StatusCode)
		}
	}

	resp, err := c.Get(nodes[0].url + "/hop")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("GET /hop = %d, want 405", resp.StatusCode)
	}
}

// With every flag off nothing wraps the request path: the bare handler and
// the bare *http.Transport.
func TestBaselineHasNoLayers(t *testing.T) {
	for _, cfg := range []config.Config{
		baseConfig("edge", "http://s1:8080"),
		baseConfig("s1", "http://s2:8080"),
		baseConfig("s2", ""),
	} {
		t.Run(cfg.Name, func(t *testing.T) {
			n, err := New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			server, client := n.LayerNames()
			if len(server) != 0 || len(client) != 0 {
				t.Errorf("baseline registers layers server=%v client=%v, want none", server, client)
			}
			if n.ServesTLS() || n.server.TLSConfig != nil {
				t.Error("baseline listener has TLS configured")
			}

			switch h := n.handler.(type) {
			case *forwarder:
				if cfg.NextURL == "" {
					t.Error("last hop built a forwarder")
				}
				tr, ok := h.client.Transport.(*http.Transport)
				if !ok {
					t.Fatalf("baseline client transport is %T, want bare *http.Transport", h.client.Transport)
				}
				if tr.TLSClientConfig != nil {
					t.Error("baseline client has TLS configured")
				}
			case *lastHop:
				if cfg.NextURL != "" {
					t.Error("hop with NEXT_URL built a last hop")
				}
			default:
				t.Errorf("baseline handler is %T, want bare *forwarder or *lastHop", h)
			}
		})
	}
}

func TestTransportSettings(t *testing.T) {
	cfg := baseConfig("s1", "http://s2:8080")
	cfg.MaxIdleConnsPerHost = 2048
	n, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	tr := n.newTransport()

	if tr.MaxIdleConnsPerHost != 2048 || tr.MaxIdleConns != 2048 {
		t.Errorf("pool = %d per host / %d total, want 2048 / 2048", tr.MaxIdleConnsPerHost, tr.MaxIdleConns)
	}
	if tr.MaxConnsPerHost != 0 {
		t.Errorf("MaxConnsPerHost = %d, want 0 (no client-side queueing)", tr.MaxConnsPerHost)
	}
	if !tr.DisableCompression {
		t.Error("compression must be disabled")
	}
	if tr.Protocols == nil || !tr.Protocols.HTTP1() || tr.Protocols.HTTP2() || tr.Protocols.UnencryptedHTTP2() {
		t.Errorf("client protocols = %v, want HTTP/1.1 only", tr.Protocols)
	}
	if tr.IdleConnTimeout >= serverIdleTimeout {
		t.Errorf("client idle timeout %v must be shorter than the server's %v", tr.IdleConnTimeout, serverIdleTimeout)
	}
}

func TestServerSettings(t *testing.T) {
	n, err := New(baseConfig("s1", ""))
	if err != nil {
		t.Fatal(err)
	}
	srv := n.server
	if srv.Protocols == nil || !srv.Protocols.HTTP1() || srv.Protocols.HTTP2() || srv.Protocols.UnencryptedHTTP2() {
		t.Errorf("server protocols = %v, want HTTP/1.1 only", srv.Protocols)
	}
}

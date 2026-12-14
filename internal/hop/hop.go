// Package hop is one node of the chain: load generator -> Edge -> S1 -> ... -> SN.
//
// A node forwards POST /hop to the next hop and relays the response; the last
// hop does fixed work and returns a fixed-size body. Security mechanisms are
// never branches in the handler: they are attached once, at construction,
// as server middleware (serverLayers), client decorators (clientLayers) and
// TLS settings. With every flag off there are no layers and no TLS.
//
// Edge always listens on plain HTTP, so the generator -> Edge segment is the
// same in every configuration; with mTLS on it is only a TLS client.
package hop

import (
	"context"
	"crypto/tls"
	"fmt"
	"log"
	"net"
	"net/http"
	"path/filepath"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Wojtke7/zt-bench/internal/config"
	"github.com/Wojtke7/zt-bench/internal/jwtauth"
	"github.com/Wojtke7/zt-bench/internal/metrics"
	"github.com/Wojtke7/zt-bench/internal/mtls"
	"github.com/Wojtke7/zt-bench/internal/pki"
)

const (
	MaxBodyBytes    = 1 << 20
	upstreamTimeout = 10 * time.Second
	dialTimeout     = 5 * time.Second
	// The client drops idle connections before the server does, so it never
	// picks one the server is closing.
	serverIdleTimeout = 10 * time.Minute
	clientIdleTimeout = 5 * time.Minute

	upstreamErrorBody = "upstream error"
)

type serverLayer struct {
	name string
	wrap func(http.Handler) http.Handler
}

type clientLayer struct {
	name string
	wrap func(http.RoundTripper) http.RoundTripper
}

type Node struct {
	Stats *metrics.Stats

	cfg      config.Config
	identity *mtls.Identity // nil unless MTLS
	jwtLayer *serverLayer   // nil unless JWT
	server   *http.Server
	admin    *http.Server
	base     http.Handler // POST /hop without layers
	handler  http.Handler // POST /hop with layers

	serverLayerNames []string
	clientLayerNames []string
}

func New(cfg config.Config) (*Node, error) {
	n := &Node{Stats: metrics.New(), cfg: cfg}

	if cfg.MTLS {
		id, err := mtls.LoadIdentity(cfg.PKIDir)
		if err != nil {
			return nil, err
		}
		n.identity = id
	}
	if cfg.JWT {
		layer, err := n.newJWTLayer()
		if err != nil {
			return nil, err
		}
		n.jwtLayer = layer
	}

	if cfg.NextURL == "" {
		n.base = newLastHop(cfg, &n.Stats.Requests)
	} else {
		n.base = n.newForwarder()
	}
	layers, err := n.serverLayers()
	if err != nil {
		return nil, err
	}
	n.handler = n.base
	for i := len(layers) - 1; i >= 0; i-- {
		n.handler = layers[i].wrap(n.handler)
	}
	for _, l := range layers {
		n.serverLayerNames = append(n.serverLayerNames, l.name)
	}
	for _, l := range n.clientLayers() {
		n.clientLayerNames = append(n.clientLayerNames, l.name)
	}

	mux := http.NewServeMux()
	mux.Handle("POST /hop", n.handler)
	n.server = &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           mux,
		Protocols:         http1Only(),
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       serverIdleTimeout,
	}
	if n.ServesTLS() {
		n.server.TLSConfig = n.identity.ServerConfig(
			handshakeObserver("server", &n.Stats.TLSHandshakesServer))
	}
	n.admin = n.newAdminServer()
	return n, nil
}

func (n *Node) newAdminServer() *http.Server {
	exporter := &metrics.Exporter{
		Stats: n.Stats,
		Build: metrics.Build{
			Service: n.cfg.Name,
			Role:    string(n.cfg.Role),
			MTLS:    n.cfg.MTLS,
			JWT:     n.cfg.JWT,
		},
	}
	if bi, ok := debug.ReadBuildInfo(); ok {
		exporter.Build.GoVersion = bi.GoVersion
		for _, s := range bi.Settings {
			switch s.Key {
			case "vcs.revision":
				exporter.Build.Revision = s.Value
			case "vcs.modified":
				exporter.Build.Modified = s.Value == "true"
			}
		}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	mux.Handle("GET /metrics", exporter)
	return &http.Server{
		Addr:              n.cfg.AdminAddr,
		Handler:           mux,
		Protocols:         http1Only(),
		ReadHeaderTimeout: 5 * time.Second,
	}
}

// ServesTLS reports whether the main listener requires mutual TLS. Edge never does.
func (n *Node) ServesTLS() bool { return n.cfg.MTLS && n.cfg.Role == config.RoleHop }

// serverLayers, outermost first. Caller authorization runs before JWT
// verification: it needs no cryptography.
func (n *Node) serverLayers() ([]serverLayer, error) {
	var layers []serverLayer
	if n.ServesTLS() {
		wrap, err := mtls.RequireCaller(n.cfg.PrevHopID, n.Stats.AuthzDenied.Inc)
		if err != nil {
			return nil, fmt.Errorf("PREV_HOP_ID: %w", err)
		}
		layers = append(layers, serverLayer{"caller-authz", wrap})
	}
	if n.jwtLayer != nil {
		layers = append(layers, *n.jwtLayer)
	}
	return layers, nil
}

// newJWTLayer: Edge exchanges the external token for an internal one, every
// other node verifies the internal token.
func (n *Node) newJWTLayer() (*serverLayer, error) {
	file := func(name string) string { return filepath.Join(n.cfg.PKIDir, name) }

	if n.cfg.Role == config.RoleEdge {
		externalPub, err := jwtauth.LoadPublicKey(file(pki.JWTExternalPubFile))
		if err != nil {
			return nil, err
		}
		internalKey, err := jwtauth.LoadPrivateKey(file(pki.JWTInternalKeyFile))
		if err != nil {
			return nil, err
		}
		external := jwtauth.NewVerifier(externalPub, jwtauth.ExternalIssuer, jwtauth.ExternalAudience)
		signer := jwtauth.NewSigner(internalKey, n.cfg.JWTTTL)
		return &serverLayer{"jwt-exchange", jwtauth.ExchangeAtEdge(external, signer, jwtauth.ScopeHopInvoke, n.Stats)}, nil
	}

	internalPub, err := jwtauth.LoadPublicKey(file(pki.JWTInternalPubFile))
	if err != nil {
		return nil, err
	}
	internal := jwtauth.NewVerifier(internalPub, jwtauth.InternalIssuer, jwtauth.InternalAudience)
	return &serverLayer{"jwt-verify", jwtauth.VerifyInternal(internal, jwtauth.ScopeHopInvoke, n.Stats)}, nil
}

// clientLayers, outermost first. mTLS needs none: it lives in the Transport.
func (n *Node) clientLayers() []clientLayer {
	if n.cfg.JWT && n.cfg.NextURL != "" {
		return []clientLayer{{"jwt-propagate", jwtauth.Propagate}}
	}
	return nil
}

func (n *Node) LayerNames() (server, client []string) {
	return n.serverLayerNames, n.clientLayerNames
}

func (n *Node) handlerBase() http.Handler { return n.base }

func (n *Node) ListenAndServe() error {
	ln, err := net.Listen("tcp", n.cfg.ListenAddr)
	if err != nil {
		return err
	}
	adminLn, err := net.Listen("tcp", n.cfg.AdminAddr)
	if err != nil {
		ln.Close()
		return err
	}
	go n.ServeAdmin(adminLn)
	return n.Serve(ln)
}

func (n *Node) ServeAdmin(ln net.Listener) error { return n.admin.Serve(ln) }

func (n *Node) Serve(ln net.Listener) error {
	ln = &countingListener{Listener: ln, accepted: &n.Stats.ConnsAccepted}
	if n.ServesTLS() {
		return n.server.ServeTLS(ln, "", "")
	}
	return n.server.Serve(ln)
}

func (n *Node) Shutdown(ctx context.Context) error {
	err := n.server.Shutdown(ctx)
	n.admin.Shutdown(ctx)
	return err
}

func (n *Node) Close() error {
	n.admin.Close()
	return n.server.Close()
}

// http1Only: without it Go would negotiate HTTP/2 whenever TLS is on, and
// baseline vs mTLS would become a protocol comparison.
func http1Only() *http.Protocols {
	p := new(http.Protocols)
	p.SetHTTP1(true)
	return p
}

func (n *Node) newRoundTripper() http.RoundTripper {
	var rt http.RoundTripper = n.newTransport()
	layers := n.clientLayers()
	for i := len(layers) - 1; i >= 0; i-- {
		rt = layers[i].wrap(rt)
	}
	return rt
}

// newTransport has an explicit idle pool and no MaxConnsPerHost: the pool
// grows with concurrency, and every new connection is counted so a run can
// show that none was opened while measuring.
func (n *Node) newTransport() *http.Transport {
	dialer := &net.Dialer{Timeout: dialTimeout, KeepAlive: 30 * time.Second}
	dialed := &n.Stats.ConnsDialed

	tr := &http.Transport{
		Protocols: http1Only(),
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			conn, err := dialer.DialContext(ctx, network, addr)
			if err == nil {
				dialed.Add(1)
			}
			return conn, err
		},
		MaxIdleConns:        n.cfg.MaxIdleConnsPerHost,
		MaxIdleConnsPerHost: n.cfg.MaxIdleConnsPerHost,
		IdleConnTimeout:     clientIdleTimeout,
		DisableCompression:  true, // no Accept-Encoding: gzip on forwarded requests
	}
	if n.identity != nil {
		tr.TLSClientConfig = n.identity.ClientConfig(
			handshakeObserver("client", &n.Stats.TLSHandshakesClient))
		tr.TLSHandshakeTimeout = dialTimeout
	}
	return tr
}

type countingListener struct {
	net.Listener
	accepted *atomic.Int64
}

func (l *countingListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err == nil {
		l.accepted.Add(1)
	}
	return conn, err
}

// handshakeObserver counts handshakes and logs the parameters of the first
// one (TLS 1.3 cipher suites cannot be configured in Go).
func handshakeObserver(side string, counter *atomic.Int64) mtls.HandshakeObserver {
	var once sync.Once
	return func(cs tls.ConnectionState) {
		counter.Add(1)
		once.Do(func() {
			log.Printf("tls side=%s version=%s cipher=%s curve=%s resumed=%t",
				side, tls.VersionName(cs.Version), tls.CipherSuiteName(cs.CipherSuite), cs.CurveID, cs.DidResume)
		})
	}
}

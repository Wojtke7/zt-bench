// Package config reads the service configuration from the environment. The
// same binary runs every node; the variant is chosen only here.
package config

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

type Role string

const (
	RoleEdge Role = "edge"
	RoleHop  Role = "hop"
)

type Config struct {
	Role       Role
	Name       string
	ListenAddr string // POST /hop
	AdminAddr  string // GET /metrics, GET /healthz; always plain HTTP
	NextURL    string // empty on the last hop

	WorkRounds    int // SHA-256 rounds on the last hop
	ResponseBytes int // fixed response size, relayed unchanged

	// The net/http default of 2 idle connections per host would cause new
	// connections (and handshakes) under load.
	MaxIdleConnsPerHost int

	MTLS      bool
	JWT       bool
	JWTTTL    time.Duration // lifetime of the internal token
	PKIDir    string        // this service's directory from cmd/pki
	PrevHopID string        // SPIFFE ID of the only allowed caller (hops with MTLS)
}

func Load() (Config, error) {
	c := Config{
		Role:       Role(getenv("ROLE", "hop")),
		Name:       getenv("SERVICE_NAME", "hop"),
		ListenAddr: getenv("LISTEN_ADDR", ":8080"),
		AdminAddr:  getenv("ADMIN_ADDR", ":9090"),
		NextURL:    strings.TrimRight(os.Getenv("NEXT_URL"), "/"),
		PKIDir:     getenv("PKI_DIR", "/pki"),
		PrevHopID:  os.Getenv("PREV_HOP_ID"),
	}
	var err error
	if c.WorkRounds, err = getint("WORK_ROUNDS", 1000); err != nil {
		return c, err
	}
	if c.ResponseBytes, err = getint("RESPONSE_BYTES", 256); err != nil {
		return c, err
	}
	if c.MaxIdleConnsPerHost, err = getint("MAX_IDLE_CONNS_PER_HOST", 2048); err != nil {
		return c, err
	}
	if c.MTLS, err = getbool("MTLS"); err != nil {
		return c, err
	}
	if c.JWT, err = getbool("JWT"); err != nil {
		return c, err
	}
	if c.JWTTTL, err = time.ParseDuration(getenv("JWT_TTL", "60s")); err != nil {
		return c, fmt.Errorf("JWT_TTL: %w", err)
	}
	return c, nil
}

func getenv(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func getint(key string, def int) (int, error) {
	n, err := strconv.Atoi(getenv(key, strconv.Itoa(def)))
	if err != nil {
		return 0, fmt.Errorf("%s: %w", key, err)
	}
	return n, nil
}

func getbool(key string) (bool, error) {
	switch v := os.Getenv(key); v {
	case "", "off":
		return false, nil
	case "on":
		return true, nil
	default:
		return false, fmt.Errorf("%s must be on or off, got %q", key, v)
	}
}

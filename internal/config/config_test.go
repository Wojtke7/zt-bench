package config

import (
	"testing"
	"time"
)

func TestLoad(t *testing.T) {
	for _, k := range []string{"ROLE", "SERVICE_NAME", "LISTEN_ADDR", "ADMIN_ADDR", "NEXT_URL",
		"WORK_ROUNDS", "RESPONSE_BYTES", "MAX_IDLE_CONNS_PER_HOST", "MTLS", "JWT", "JWT_TTL", "PKI_DIR", "PREV_HOP_ID"} {
		t.Setenv(k, "")
	}
	t.Setenv("NEXT_URL", "https://s2:8080/")
	t.Setenv("MTLS", "on")

	got, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	want := Config{
		Role: RoleHop, Name: "hop", ListenAddr: ":8080", AdminAddr: ":9090", NextURL: "https://s2:8080",
		WorkRounds: 1000, ResponseBytes: 256, MaxIdleConnsPerHost: 2048,
		MTLS: true, JWTTTL: 60 * time.Second, PKIDir: "/pki",
	}
	if got != want {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}

	t.Setenv("JWT", "yes")
	if _, err := Load(); err == nil {
		t.Error("JWT=yes accepted")
	}
}

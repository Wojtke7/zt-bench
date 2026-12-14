package pki

import (
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/pem"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Wojtke7/zt-bench/internal/jwtauth"
)

func generate(t *testing.T, hops int) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "out")
	if err := Generate(dir, Options{Hops: hops, Validity: 24 * time.Hour, Subject: "user-1"}); err != nil {
		t.Fatal(err)
	}
	return dir
}

func listTree(t *testing.T, dir string) []string {
	t.Helper()
	var files []string
	filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			rel, _ := filepath.Rel(dir, path)
			files = append(files, filepath.ToSlash(rel))
		}
		return err
	})
	slices.Sort(files)
	return files
}

func readKey(t *testing.T, path string) any {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(data)
	if block.Type == "PRIVATE KEY" {
		k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		return &k.(*ecdsa.PrivateKey).PublicKey
	}
	k, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// Each service directory holds its own key and nothing it should not have;
// the internal signing key exists only at Edge.
func TestGenerateLayout(t *testing.T) {
	dir := generate(t, 2)
	want := []string{
		"ca.crt",
		"client/external.jwt",
		"edge/ca.crt", "edge/jwt-external.pub", "edge/jwt-internal.key", "edge/tls.crt", "edge/tls.key",
		"idp/jwt-external.key",
		"s1/ca.crt", "s1/jwt-internal.pub", "s1/tls.crt", "s1/tls.key",
		"s2/ca.crt", "s2/jwt-internal.pub", "s2/tls.crt", "s2/tls.key",
	}
	if got := listTree(t, dir); !slices.Equal(got, want) {
		t.Errorf("files:\n got  %v\n want %v", got, want)
	}
	for _, rel := range want {
		info, _ := os.Stat(filepath.Join(dir, rel))
		secret := strings.HasSuffix(rel, ".key") || strings.HasSuffix(rel, ".jwt")
		if secret != (info.Mode().Perm() == 0o600) {
			t.Errorf("%s has mode %o", rel, info.Mode().Perm())
		}
	}
}

func TestGeneratedTokenKeys(t *testing.T) {
	dir := generate(t, 2)
	internal := readKey(t, filepath.Join(dir, "edge", JWTInternalKeyFile)).(*ecdsa.PublicKey)
	external := readKey(t, filepath.Join(dir, "idp", JWTExternalKeyFile)).(*ecdsa.PublicKey)
	if internal.Equal(external) {
		t.Fatal("internal and external tokens share a key pair")
	}
	if !external.Equal(readKey(t, filepath.Join(dir, "edge", JWTExternalPubFile))) {
		t.Error("edge/jwt-external.pub does not match idp/jwt-external.key")
	}
	for _, hop := range []string{"s1", "s2"} {
		if !internal.Equal(readKey(t, filepath.Join(dir, hop, JWTInternalPubFile))) {
			t.Errorf("%s/jwt-internal.pub does not match Edge's signing key", hop)
		}
	}

	token, _ := os.ReadFile(filepath.Join(dir, ClientDir, ExternalTokenFile))
	v := jwtauth.NewVerifier(external, jwtauth.ExternalIssuer, jwtauth.ExternalAudience)
	claims, err := v.Verify(strings.TrimSpace(string(token)))
	if err != nil {
		t.Fatalf("external token: %v", err)
	}
	if claims.Subject != "user-1" || claims.Scope != jwtauth.ScopeHopInvoke || claims.NotBefore != nil {
		t.Errorf("claims %+v", claims)
	}
	if _, err := jwtauth.NewVerifier(internal, jwtauth.InternalIssuer, jwtauth.InternalAudience).Verify(string(token)); err == nil {
		t.Error("external token accepted as internal")
	}
}

func TestGenerateOverwrite(t *testing.T) {
	opt := Options{Hops: 1, Validity: time.Hour, Subject: "u"}
	dir := filepath.Join(t.TempDir(), "out")
	if err := Generate(dir, opt); err != nil {
		t.Fatal(err)
	}
	if err := Generate(dir, opt); err == nil {
		t.Error("existing output replaced without force")
	}
	opt.Force = true
	if err := Generate(dir, opt); err != nil {
		t.Errorf("with force: %v", err)
	}

	foreign := t.TempDir()
	os.WriteFile(filepath.Join(foreign, "notes.txt"), nil, 0o644)
	if err := Generate(foreign, opt); err == nil {
		t.Error("a directory that is not an earlier output was replaced")
	}
}

package bench

import (
	"crypto/x509"
	"encoding/pem"
	"io"
	"log"
	"os"
	"testing"
)

func readFile(path string) (string, error) {
	data, err := os.ReadFile(path)
	return string(data), err
}

func loadCert(b *testing.B, path string) *x509.Certificate {
	b.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		b.Fatal(err)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		b.Fatalf("%s: no PEM block", path)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		b.Fatal(err)
	}
	return cert
}

// TestMain silences the service's log: its lines ("tls first handshake ...")
// would be interleaved with the benchmark results and break their format.
func TestMain(m *testing.M) {
	log.SetOutput(io.Discard)
	os.Exit(m.Run())
}

// Package pki issues the CA and the service certificates (ECDSA P-256, URI SAN
// spiffe://thesis.local/svc/<name>, DNS SAN <name>, EKU serverAuth+clientAuth).
package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"time"
)

const TrustDomain = "thesis.local"

// Backdate moves NotBefore and the token's iat into the past, for machines
// whose clocks are slightly behind the one that generated the keys.
const Backdate = time.Hour

func ServiceURI(trustDomain, name string) *url.URL {
	return &url.URL{Scheme: "spiffe", Host: trustDomain, Path: "/svc/" + name}
}

func ServiceNames(n int) []string {
	names := []string{"edge"}
	for i := 1; i <= n; i++ {
		names = append(names, fmt.Sprintf("s%d", i))
	}
	return names
}

func NewKey() (*ecdsa.PrivateKey, error) {
	return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
}

type CA struct {
	Cert *x509.Certificate
	Key  *ecdsa.PrivateKey
}

func NewCA(commonName string, notBefore, notAfter time.Time) (*CA, error) {
	key, err := NewKey()
	if err != nil {
		return nil, err
	}
	serial, err := newSerial()
	if err != nil {
		return nil, err
	}
	tpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: commonName},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLenZero:        true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return nil, fmt.Errorf("create CA certificate: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &CA{Cert: cert, Key: key}, nil
}

func (ca *CA) Pool() *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(ca.Cert)
	return pool
}

// LeafSpec describes a leaf certificate; tests change single fields of
// ServiceSpec to build defective ones.
type LeafSpec struct {
	CommonName  string
	URIs        []*url.URL
	DNSNames    []string
	IPAddresses []net.IP
	ExtKeyUsage []x509.ExtKeyUsage
	NotBefore   time.Time
	NotAfter    time.Time
}

func ServiceSpec(name string, notBefore, notAfter time.Time) LeafSpec {
	return LeafSpec{
		CommonName:  name,
		URIs:        []*url.URL{ServiceURI(TrustDomain, name)},
		DNSNames:    []string{name},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		NotBefore:   notBefore,
		NotAfter:    notAfter,
	}
}

type Leaf struct {
	Cert *x509.Certificate
	Key  *ecdsa.PrivateKey
}

func (ca *CA) Issue(spec LeafSpec) (*Leaf, error) {
	key, err := NewKey()
	if err != nil {
		return nil, err
	}
	serial, err := newSerial()
	if err != nil {
		return nil, err
	}
	tpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: spec.CommonName},
		NotBefore:    spec.NotBefore,
		NotAfter:     spec.NotAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  spec.ExtKeyUsage,
		URIs:         spec.URIs,
		DNSNames:     spec.DNSNames,
		IPAddresses:  spec.IPAddresses,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca.Cert, &key.PublicKey, ca.Key)
	if err != nil {
		return nil, fmt.Errorf("issue certificate for %q: %w", spec.CommonName, err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &Leaf{Cert: cert, Key: key}, nil
}

func (l *Leaf) TLSCertificate() tls.Certificate {
	return tls.Certificate{Certificate: [][]byte{l.Cert.Raw}, PrivateKey: l.Key, Leaf: l.Cert}
}

// Expectation is what a hop with mTLS must do with a defective client certificate.
type Expectation string

const (
	ExpectHandshakeRejected Expectation = "handshake-rejected"
	ExpectAuthzDenied       Expectation = "authz-denied"
	ExpectAccepted          Expectation = "accepted" // Go treats a missing EKU as "any usage"
)

// Negative is a client certificate with exactly one defect.
type Negative struct {
	Name        string
	Description string
	Expect      Expectation
	Leaf        *Leaf
	// Go's client does not send a certificate from an issuer the server did
	// not ask for; this case has to be forced with GetClientCertificate.
	ForceSend bool
}

// NegativeClientCerts issues the defective client certificates for the tests.
func NegativeClientCerts(ca *CA, identity string, notBefore, notAfter time.Time) ([]Negative, error) {
	foreignCA, err := NewCA("zt-bench foreign CA", notBefore, notAfter)
	if err != nil {
		return nil, err
	}
	std := func() LeafSpec { return ServiceSpec(identity, notBefore, notAfter) }

	serverAuthOnly := std()
	serverAuthOnly.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}

	noEKU := std()
	noEKU.ExtKeyUsage = nil

	expired := std()
	expired.NotBefore = notBefore.Add(-48 * time.Hour)
	expired.NotAfter = notBefore.Add(-24 * time.Hour)

	wrongDomain := std()
	wrongDomain.URIs = []*url.URL{ServiceURI("other.local", identity)}

	twoURIs := std()
	twoURIs.URIs = append(twoURIs.URIs, ServiceURI(TrustDomain, identity+"-alias"))

	cases := []struct {
		neg    Negative
		issuer *CA
		spec   LeafSpec
	}{
		{Negative{Name: "foreign-ca", Description: "valid certificate issued by a CA the services do not trust", Expect: ExpectHandshakeRejected, ForceSend: true}, foreignCA, std()},
		{Negative{Name: "server-auth-only", Description: "EKU serverAuth only: not allowed to authenticate as a client", Expect: ExpectHandshakeRejected}, ca, serverAuthOnly},
		{Negative{Name: "expired", Description: "validity period ended", Expect: ExpectHandshakeRejected}, ca, expired},
		{Negative{Name: "wrong-trust-domain", Description: "URI SAN from another trust domain", Expect: ExpectAuthzDenied}, ca, wrongDomain},
		{Negative{Name: "two-uris", Description: "two URI SANs: identity is ambiguous", Expect: ExpectAuthzDenied}, ca, twoURIs},
		{Negative{Name: "no-eku", Description: "no EKU extension at all: Go treats this as 'any usage' and accepts it", Expect: ExpectAccepted}, ca, noEKU},
	}

	out := make([]Negative, 0, len(cases))
	for _, c := range cases {
		leaf, err := c.issuer.Issue(c.spec)
		if err != nil {
			return nil, err
		}
		c.neg.Leaf = leaf
		out = append(out, c.neg)
	}
	return out, nil
}

func CertPEM(cert *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
}

func PrivateKeyPEM(key *ecdsa.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

func PublicKeyPEM(pub *ecdsa.PublicKey) ([]byte, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), nil
}

func newSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 127)
	n, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, err
	}
	return n.Add(n, big.NewInt(1)), nil
}

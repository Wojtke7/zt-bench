package pki

import (
	"crypto/ecdsa"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/Wojtke7/zt-bench/internal/jwtauth"
)

const (
	CAFile      = "ca.crt"
	TLSCertFile = "tls.crt"
	TLSKeyFile  = "tls.key"

	JWTInternalKeyFile = "jwt-internal.key" // Edge only
	JWTInternalPubFile = "jwt-internal.pub" // every hop
	JWTExternalKeyFile = "jwt-external.key" // the stand-in identity provider, mounted nowhere
	JWTExternalPubFile = "jwt-external.pub" // Edge only

	EdgeDir           = "edge"
	IdPDir            = "idp"
	ClientDir         = "client"
	ExternalTokenFile = "external.jwt"
)

type Options struct {
	Hops     int
	Validity time.Duration
	Subject  string // sub of the external token
	Force    bool
	Now      time.Time // zero: time.Now()
}

// Generate writes into dir:
//
//	ca.crt
//	edge/                tls.crt tls.key ca.crt jwt-internal.key jwt-external.pub
//	s1/ .. sN/           tls.crt tls.key ca.crt jwt-internal.pub
//	client/external.jwt  the token the load generator sends
//	idp/jwt-external.key
//
// Each service mounts only its own directory. The CA key is not stored.
func Generate(dir string, opt Options) error {
	if opt.Hops < 1 || opt.Validity <= 0 || opt.Subject == "" {
		return errors.New("hops, validity and subject must be set")
	}
	now := opt.Now
	if now.IsZero() {
		now = time.Now()
	}
	now = now.UTC().Truncate(time.Second)
	notBefore, notAfter := now.Add(-Backdate), now.Add(opt.Validity)

	if err := prepareDir(dir, opt.Force); err != nil {
		return err
	}

	ca, err := NewCA("zt-bench CA", notBefore, notAfter)
	if err != nil {
		return err
	}
	internalKey, err := NewKey()
	if err != nil {
		return err
	}
	externalKey, err := NewKey()
	if err != nil {
		return err
	}
	internalPub, err := PublicKeyPEM(&internalKey.PublicKey)
	if err != nil {
		return err
	}
	externalPub, err := PublicKeyPEM(&externalKey.PublicKey)
	if err != nil {
		return err
	}

	w := &treeWriter{root: dir}
	caPEM := CertPEM(ca.Cert)
	w.public(CAFile, caPEM)

	for _, name := range ServiceNames(opt.Hops) {
		leaf, err := ca.Issue(ServiceSpec(name, notBefore, notAfter))
		if err != nil {
			return err
		}
		w.leaf(name, leaf)
		w.public(filepath.Join(name, CAFile), caPEM)
		if name == EdgeDir {
			w.privateKey(filepath.Join(name, JWTInternalKeyFile), internalKey)
			w.public(filepath.Join(name, JWTExternalPubFile), externalPub)
		} else {
			w.public(filepath.Join(name, JWTInternalPubFile), internalPub)
		}
	}

	token, err := jwtauth.Sign(externalKey, jwtauth.NewExternalClaims(opt.Subject, notBefore, notAfter))
	if err != nil {
		return fmt.Errorf("sign external token: %w", err)
	}
	w.private(filepath.Join(ClientDir, ExternalTokenFile), []byte(token+"\n"))
	w.privateKey(filepath.Join(IdPDir, JWTExternalKeyFile), externalKey)
	return w.err
}

// prepareDir leaves dir existing and empty. A non-empty dir is replaced only
// with force and only if it looks like a previous output (has ca.crt).
func prepareDir(dir string, force bool) error {
	entries, err := os.ReadDir(dir)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return os.MkdirAll(dir, 0o755)
	case err != nil:
		return err
	case len(entries) == 0:
		return nil
	}
	if !force {
		return fmt.Errorf("%s is not empty; use -force to replace it", dir)
	}
	if _, err := os.Stat(filepath.Join(dir, CAFile)); err != nil {
		return fmt.Errorf("%s is not a previous output, refusing to delete it", dir)
	}
	if err := os.RemoveAll(dir); err != nil {
		return err
	}
	return os.MkdirAll(dir, 0o755)
}

// treeWriter keeps the first error so Generate can write without checking each file.
type treeWriter struct {
	root string
	err  error
}

func (w *treeWriter) public(rel string, data []byte)  { w.write(rel, data, 0o644) }
func (w *treeWriter) private(rel string, data []byte) { w.write(rel, data, 0o600) }

func (w *treeWriter) privateKey(rel string, key *ecdsa.PrivateKey) {
	data, err := PrivateKeyPEM(key)
	if err != nil && w.err == nil {
		w.err = err
	}
	w.private(rel, data)
}

func (w *treeWriter) leaf(rel string, l *Leaf) {
	w.public(filepath.Join(rel, TLSCertFile), CertPEM(l.Cert))
	w.privateKey(filepath.Join(rel, TLSKeyFile), l.Key)
}

func (w *treeWriter) write(rel string, data []byte, perm fs.FileMode) {
	if w.err != nil {
		return
	}
	path := filepath.Join(w.root, rel)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		w.err = err
		return
	}
	w.err = os.WriteFile(path, data, perm)
}

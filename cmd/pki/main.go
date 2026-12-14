// Command pki writes the CA, per-service certificates and keys, the JWT key
// pairs and the external token into pki/out.
//
//	go run ./cmd/pki [-n 8] [-force]
package main

import (
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/Wojtke7/zt-bench/internal/pki"
)

func main() {
	dir := flag.String("out", "pki/out", "output directory")
	hops := flag.Int("n", 8, "certificates for edge and s1..sN")
	validity := flag.Duration("validity", 30*24*time.Hour, "lifetime of certificates and the external token")
	force := flag.Bool("force", false, "replace a previous output")
	flag.Parse()

	err := pki.Generate(*dir, pki.Options{Hops: *hops, Validity: *validity, Subject: "user-1", Force: *force})
	if err != nil {
		fmt.Fprintln(os.Stderr, "pki:", err)
		os.Exit(1)
	}
	fmt.Println("wrote", *dir)
}

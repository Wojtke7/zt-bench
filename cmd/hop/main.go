// Command hop is the single binary of every node of the chain; the role and
// the variant come from environment variables (internal/config).
package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"syscall"
	"time"

	"github.com/Wojtke7/zt-bench/internal/config"
	"github.com/Wojtke7/zt-bench/internal/hop"
)

func main() {
	cfg, err := config.Load()
	if err != nil {
		log.Fatal(err)
	}
	node, err := hop.New(cfg)
	if err != nil {
		log.Fatal(err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		node.Shutdown(shutdownCtx)
	}()

	serverLayers, clientLayers := node.LayerNames()
	log.Printf("start name=%s role=%s next=%q mtls=%t jwt=%t server_layers=%v client_layers=%v work_rounds=%d gomaxprocs=%d go=%s",
		cfg.Name, cfg.Role, cfg.NextURL, cfg.MTLS, cfg.JWT, serverLayers, clientLayers,
		cfg.WorkRounds, runtime.GOMAXPROCS(0), runtime.Version())

	if err := node.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}

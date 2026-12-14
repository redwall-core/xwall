//go:build !windows

package main

import (
	"context"
	"os"
	"os/signal"
	"sync"
	"syscall"

	"github.com/redwall-core/xwall/v2/internal/carrier/h2"
	"github.com/redwall-core/xwall/v2/internal/config"
	"github.com/redwall-core/xwall/v2/internal/crypto"
	"github.com/redwall-core/xwall/v2/internal/mux"
)

func startSIGHUPReloader(ctx context.Context, cfgPath string, initialCfg *config.ServerConfig, srvCtx *crypto.ServerContext, registry *mux.ServerRegistry, h2Srv *h2.Server, adminMu *sync.Mutex) {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGHUP)
	go func() {
		defer signal.Stop(ch)
		for {
			select {
			case <-ctx.Done():
				return
			case <-ch:
				_ = reloadServerUsers(cfgPath, initialCfg, srvCtx, registry, h2Srv, adminMu)
			}
		}
	}()
}

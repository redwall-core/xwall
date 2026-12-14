//go:build windows

package main

import (
	"context"
	"sync"

	"github.com/redwall-core/xwall/v2/internal/carrier/h2"
	"github.com/redwall-core/xwall/v2/internal/config"
	"github.com/redwall-core/xwall/v2/internal/crypto"
	"github.com/redwall-core/xwall/v2/internal/mux"
)

func startSIGHUPReloader(context.Context, string, *config.ServerConfig, *crypto.ServerContext, *mux.ServerRegistry, *h2.Server, *sync.Mutex) {
}

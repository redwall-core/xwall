// Command xwall is the CLI entrypoint of the Red Wall transport (HTTP/2, XDrop & XMINE):
//
//	xwall keygen                  generate a server keypair and PSK
//	xwall gentoken                generate a 32-byte Control API Bearer token
//	xwall adduser [name]          generate a named user PSK block and URI
//	xwall check -c config.json    validate a server or client JSON config
//	xwall ctl -c server.json ...  query or manage a running server via Control API
//	xwall server -c server.json   run a server endpoint
//	xwall client -c client.json   run a client endpoint
//	xwall client -u xwall://...   run a client from a share URI
//	xwall version                 print build version metadata
package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"runtime/debug"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/redwall-core/xwall/v2/internal/carrier"
	"github.com/redwall-core/xwall/v2/internal/carrier/h2"
	"github.com/redwall-core/xwall/v2/internal/carrier/xdrop"
	"github.com/redwall-core/xwall/v2/internal/carrier/xmine"
	"github.com/redwall-core/xwall/v2/internal/config"
	"github.com/redwall-core/xwall/v2/internal/crypto"
	"github.com/redwall-core/xwall/v2/internal/mux"
	"github.com/redwall-core/xwall/v2/internal/proxy"
)

const shutdownTimeout = 10 * time.Second

func usageText() string {
	return fmt.Sprintf(`xwall — Red Wall E2E PQ transport (HTTP/2, XDrop & XMINE) (%s)

Usage:
  xwall keygen                               Generate X25519 server keypair and PSK
  xwall gentoken                             Generate a 32-byte Control API Bearer token
  xwall adduser [-transport=all|h2|xmine] [name]
                                             Generate user PSK JSON block and URI template(s)
  xwall check -c config.json                 Validate server or client JSON configuration
  xwall ctl -c server.json <cmd>             Manage running server via local Control API:
                                               status | users | useradd <name> | userdel <name> | kick <name>
  xwall server -c server.json                Run server endpoint
  xwall client -c client.json [-l addr]      Run client endpoint from JSON config
  xwall client -u "xwall://..." [-l addr]    Run client endpoint from share URI
  xwall version                              Print build version information
`, version)
}

// Build metadata stamped via -ldflags "-X main.version=..." at release time;
// the defaults identify development builds and fall back to runtime/debug VCS info.
var (
	version   = "dev"
	commit    = "none"
	buildDate = "unknown"
)

func resolvedBuildInfo() (ver, rev, built string) {
	ver, rev, built = version, commit, buildDate
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		return ver, rev, built
	}
	var vcsRev, vcsTime string
	var vcsModified bool
	for _, s := range bi.Settings {
		switch s.Key {
		case "vcs.revision":
			vcsRev = s.Value
		case "vcs.time":
			vcsTime = s.Value
		case "vcs.modified":
			vcsModified = s.Value == "true"
		}
	}
	if rev == "none" && vcsRev != "" {
		if len(vcsRev) > 12 {
			vcsRev = vcsRev[:12]
		}
		if vcsModified {
			vcsRev += "-dirty"
		}
		rev = vcsRev
	}
	if built == "unknown" && vcsTime != "" {
		built = vcsTime
	}
	return ver, rev, built
}

func main() {
	os.Exit(run(os.Args[1:]))
}

// run dispatches subcommands and returns the process exit code so main
// stays trivially testable.
func run(args []string) int {
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, usageText())
		return 2
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var err error
	switch args[0] {
	case "keygen":
		err = runKeygen(args[1:])
	case "gentoken":
		err = runGenToken(args[1:])
	case "adduser":
		err = runAddUser(args[1:])
	case "check":
		err = runCheck(args[1:])
	case "ctl":
		err = runCtl(ctx, args[1:])
	case "version", "-version", "--version":
		ver, rev, built := resolvedBuildInfo()
		fmt.Printf("xwall %s (commit %s, built %s)\n", ver, rev, built)
	case "server":
		err = runServer(ctx, args[1:])
	case "client":
		err = runClient(ctx, args[1:])
	default:
		fmt.Fprint(os.Stderr, usageText())
		return 2
	}
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		fmt.Fprintf(os.Stderr, "xwall: %v\n", err)
		return 1
	}
	return 0
}

// runKeygen prints a fresh server keypair and pre-shared key encoded as raw
// base64url, matching the server.json and xwall:// formats.
func runKeygen(args []string) error {
	if len(args) > 0 {
		return fmt.Errorf("keygen accepts no arguments")
	}
	priv, pub, err := crypto.GenerateServerKeypair()
	if err != nil {
		return err
	}
	psk, err := crypto.GeneratePSK()
	if err != nil {
		return err
	}
	enc := base64.RawURLEncoding
	fmt.Printf("private_key: %s\n", enc.EncodeToString(priv))
	fmt.Printf("public_key:  %s\n", enc.EncodeToString(pub))
	fmt.Printf("psk:         %s\n", enc.EncodeToString(psk[:]))
	return nil
}

// runGenToken generates a fresh 32-byte random Bearer token for api_token and
// prints it in raw base64url (43 characters).
func runGenToken(args []string) error {
	if len(args) > 0 {
		return fmt.Errorf("gentoken accepts no arguments")
	}
	var tok [32]byte
	if _, err := rand.Read(tok[:]); err != nil {
		return fmt.Errorf("generate token: %w", err)
	}
	fmt.Println(base64.RawURLEncoding.EncodeToString(tok[:]))
	return nil
}

// runAddUser generates a fresh PSK for a named user and prints a ready-to-paste
// server.json user entry alongside example xwall:// share URI(s).
func runAddUser(args []string) error {
	fs := flag.NewFlagSet("adduser", flag.ContinueOnError)
	transport := fs.String("transport", "all", "URI template transport: all, h2, or xmine")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 1 {
		return errors.New("adduser accepts at most one [name] argument")
	}
	tr := strings.ToLower(strings.TrimSpace(*transport))
	switch tr {
	case "all", "h2", "xmine":
	default:
		return fmt.Errorf("invalid -transport %q, want all, h2, or xmine", *transport)
	}
	name := "user1"
	if fs.NArg() == 1 {
		name = fs.Arg(0)
	}
	if err := config.ValidateUserName(name); err != nil {
		return err
	}
	psk, err := crypto.GeneratePSK()
	if err != nil {
		return err
	}
	pskB64 := base64.RawURLEncoding.EncodeToString(psk[:])
	entry := struct {
		Name string `json:"name"`
		PSK  string `json:"psk"`
	}{
		Name: name,
		PSK:  pskB64,
	}
	rawJSON, err := json.MarshalIndent(entry, "", "  ")
	if err != nil {
		return err
	}
	fmt.Printf("%s\n", rawJSON)
	if tr == "all" || tr == "h2" {
		fmt.Printf("\nH2 URI example:\nxwall://%s@<host>:443?pbk=<server_pub_key>&sni=<domain>&path=<secret_path>#%s\n", pskB64, name)
	}
	if tr == "all" || tr == "xmine" {
		fmt.Printf("\nXMINE URI example:\nxwall://%s@<host>:25565?mode=xmine&pbk=<server_pub_key>&mc_ver=%d&mc_user=<mc_user>&ul_mbps=0&pool=1#%s\n",
			pskB64, config.DefaultXMineProtocolVersion, name)
	}
	return nil
}

// runServer starts the configured carrier server (HTTP/2, XDrop, or XMINE),
// Control API / stats endpoints, and gracefully drains on ctx cancellation.
func runServer(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("server", flag.ContinueOnError)
	cfgPath := fs.String("c", "", "path to server JSON configuration")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *cfgPath == "" || fs.NArg() != 0 {
		return errors.New("server requires -c <server.json>")
	}

	cfg, err := config.LoadServerConfig(*cfgPath)
	if err != nil {
		return err
	}
	srvCtx, err := crypto.NewServerContextWithUsers(cfg.PrivateKeyBytes[:], cfg.UserCredentials)
	if err != nil {
		return err
	}
	defer srvCtx.ClearKeys()
	clear(cfg.PrivateKeyBytes[:])
	clear(cfg.PSKBytes[:])
	for i := range cfg.UserCredentials {
		clear(cfg.UserCredentials[i].PSK[:])
	}
	initSnap := snapshotInitialServerConfig(cfg)
	apiToken := cfg.APIToken
	cfg.PrivateKey = ""
	cfg.PSK = ""
	cfg.APIToken = ""
	for i := range cfg.Users {
		cfg.Users[i].PSK = ""
	}

	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()

	maxMemMB := cfg.EffectiveMaxMemoryMB()
	if maxMemMB == 0 {
		maxMemMB = -1 // explicit 0 in server.json disables the ring memory budget
	}
	decoyTarget := ""
	if cfg.DecoyURL != "" {
		if u, uerr := url.Parse(cfg.DecoyURL); uerr == nil && u.Host != "" {
			decoyTarget = u.Host
		}
	}
	var serverMaxUploadMbps float64
	if cfg.Transport == "xmine" && cfg.XMine != nil {
		serverMaxUploadMbps = cfg.XMine.MaxUploadMbps
	}
	registry := mux.NewServerRegistry(runCtx, mux.ServerConfig{
		Accept:        proxy.NewOutboundHandlerWithConfig(runCtx, decoyTarget, cfg.AllowPrivateTargets),
		AcceptUDP:     proxy.NewUDPOutboundHandlerWithConfig(runCtx, decoyTarget, cfg.AllowPrivateTargets),
		IdleTimeout:   time.Duration(cfg.SessionIdleTimeoutSec) * time.Second,
		MaxMemoryMB:   maxMemMB,
		MaxUploadMbps: serverMaxUploadMbps,
		UserAllowed:   srvCtx.IsCredentialActive,
	})
	registry.RegisterUsers(cfg.UserNames())
	srvCtx.SetUserQuotaChecker(registry.CheckSessionQuota)

	var (
		h2Srv    *h2.Server
		xdropLn  *xdrop.ServerListener
		xmineSrv *xmine.Server
	)
	switch cfg.Transport {
	case "xdrop":
		bCfg := cfg.XDrop.ToBackendConfig()
		if xdrop.ResolveDiscoveryMode(cfg.XDrop.DiscoveryMode, len(cfg.UserCredentials)) == xdrop.DiscoveryGet {
			bCfg.S3.Allow403NotFound = true
		}
		backend, berr := xdrop.NewBackend(bCfg)
		if berr != nil {
			cancelRun()
			_ = registry.Close()
			return berr
		}
		xdropLn, err = xdrop.NewServerListener(xdrop.ServerConfig{
			Config:    cfg.XDrop.ToXDropConfig(),
			Backend:   backend,
			ServerCtx: srvCtx,
		})
		if err != nil {
			cancelRun()
			_ = backend.Close()
			_ = registry.Close()
			return err
		}
	case "xmine":
		xmineSrv, err = xmine.NewServer(xmine.ServerConfig{
			Listen: cfg.Listen,
			SrvCtx: srvCtx,
			OnLink: func(link carrier.Link, peer *crypto.PeerInfo, sealer *crypto.Sealer, opener *crypto.Opener) error {
				return registry.AttachLink(link, sealer, opener, peer)
			},
			ProtocolVersion:    cfg.XMine.ProtocolVersion,
			VersionName:        cfg.XMine.VersionName,
			MOTD:               cfg.XMine.MOTD,
			MaxPlayers:         cfg.XMine.MaxPlayers,
			FakeOnlinePlayers:  cfg.XMine.FakeOnlinePlayers,
			EnforcesSecureChat: cfg.XMine.EnforcesSecureChat,
			FaviconPath:        cfg.XMine.FaviconPath,
			KickMessage:        cfg.XMine.KickMessage,
			FallbackAddr:       cfg.XMine.FallbackAddr,
			ProxyProtocol:      cfg.XMine.ProxyProtocol,
			TrustProxyHeaders:  cfg.TrustProxyHeaders,
		})
		if err != nil {
			cancelRun()
			_ = registry.Close()
			return err
		}
	default:
		h2Srv, err = h2.NewServer(buildServerH2Config(cfg, srvCtx, func(link carrier.Link, peer *crypto.PeerInfo, sealer *crypto.Sealer, opener *crypto.Opener) error {
			return registry.AttachLink(link, sealer, opener, peer)
		}))
		if err != nil {
			cancelRun()
			_ = registry.Close()
			return err
		}
	}

	closeCarrier := func() {
		if h2Srv != nil {
			_ = h2Srv.Close()
		}
		if xdropLn != nil {
			_ = xdropLn.Close()
		}
		if xmineSrv != nil {
			_ = xmineSrv.Close()
		}
	}

	adminMu := &sync.Mutex{}
	startSIGHUPReloader(runCtx, *cfgPath, initSnap, srvCtx, registry, h2Srv, adminMu)

	var lc net.ListenConfig
	lc.KeepAlive = -1
	lc.SetMultipathTCP(false)

	var statsSrv *http.Server
	if cfg.StatsListen != "" {
		statsLn, serr := lc.Listen(ctx, "tcp", cfg.StatsListen)
		if serr != nil {
			cancelRun()
			closeCarrier()
			_ = registry.Close()
			return fmt.Errorf("listen stats %s: %w", cfg.StatsListen, serr)
		}
		statsSrv = newStatsHTTPServer(registry)
		log.Printf("xwall stats endpoint listening on http://%s/stats", statsLn.Addr())
		go func() {
			if herr := statsSrv.Serve(statsLn); herr != nil && !errors.Is(herr, http.ErrServerClosed) && runCtx.Err() == nil {
				log.Printf("xwall stats server error: %v", herr)
			}
		}()
	}

	var apiSrv *http.Server
	if cfg.APIListen != "" {
		apiLn, aerr := lc.Listen(ctx, "tcp", cfg.APIListen)
		if aerr != nil {
			cancelRun()
			closeCarrier()
			if statsSrv != nil {
				shutCtx, cancelShut := context.WithTimeout(context.Background(), shutdownTimeout)
				_ = statsSrv.Shutdown(shutCtx)
				cancelShut()
			}
			_ = registry.Close()
			return fmt.Errorf("listen api %s: %w", cfg.APIListen, aerr)
		}
		apiSrv = newControlAPIHTTPServer(srvCtx, registry, apiToken, adminMu)
		log.Printf("xwall control API listening on http://%s/api/v1/", apiLn.Addr())
		go func() {
			if herr := apiSrv.Serve(apiLn); herr != nil && !errors.Is(herr, http.ErrServerClosed) && runCtx.Err() == nil {
				log.Printf("xwall control API error: %v", herr)
			}
		}()
	}

	switch {
	case xdropLn != nil:
		log.Printf("xwall v2 server starting (transport=xdrop, backend=%s)", cfg.XDrop.Backend)
	case xmineSrv != nil:
		log.Printf("xwall v2 server starting on %s (transport=xmine, proto=%d, version=%s)", cfg.Listen, cfg.XMine.ProtocolVersion, cfg.XMine.VersionName)
	default:
		log.Printf("xwall v2 server starting on %s (transport=%s)", cfg.Listen, cfg.Transport)
	}
	errCh := make(chan error, 1)
	go func() {
		defer close(errCh)
		var serr error
		switch {
		case xdropLn != nil:
			serr = serveXDropListener(runCtx, xdropLn, srvCtx, registry)
		case xmineSrv != nil:
			serr = xmineSrv.Start(runCtx)
		default:
			serr = h2Srv.Start(runCtx)
		}
		if serr != nil && runCtx.Err() == nil {
			errCh <- serr
		}
	}()

	var runErr error
	select {
	case <-ctx.Done():
	case runErr = <-errCh:
	}
	cancelRun()

	log.Printf("xwall server shutting down")
	closeCarrier()
	if statsSrv != nil {
		shutCtx, cancelShut := context.WithTimeout(context.Background(), shutdownTimeout)
		_ = statsSrv.Shutdown(shutCtx)
		cancelShut()
	}
	if apiSrv != nil {
		shutCtx, cancelShut := context.WithTimeout(context.Background(), shutdownTimeout)
		_ = apiSrv.Shutdown(shutCtx)
		cancelShut()
	}

	done := make(chan error, 1)
	go func() {
		_ = registry.Close()
		done <- <-errCh
	}()
	select {
	case serr := <-done:
		if serr != nil && runErr == nil {
			runErr = serr
		}
	case <-time.After(shutdownTimeout):
		log.Printf("xwall server shutdown timed out after %s", shutdownTimeout)
	}
	return runErr
}

// runClient starts the pooled mux session over HTTP/2 + uTLS and the local
// SOCKS5/HTTP CONNECT proxy, draining gracefully on ctx cancellation.
func runClient(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("client", flag.ContinueOnError)
	cfgPath := fs.String("c", "", "path to client JSON configuration")
	uriStr := fs.String("u", "", "xwall:// share URI")
	listenOverride := fs.String("l", "", "override local SOCKS5/HTTP CONNECT listen address")
	bindOverride := fs.String("bind", "", "optional local source IP to bind outbound sockets")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if (*cfgPath == "" && *uriStr == "") || (*cfgPath != "" && *uriStr != "") || fs.NArg() != 0 {
		return errors.New("client requires exactly one of -c <client.json> or -u <xwall://...>")
	}

	var cfg *config.ClientConfig
	var err error
	if *uriStr != "" {
		cfg, _, err = config.ParseURI(*uriStr)
		if err != nil {
			return err
		}
	} else {
		cfg, err = config.LoadClientConfig(*cfgPath)
		if err != nil {
			return err
		}
	}
	if *listenOverride != "" {
		cfg.Socks5Listen = *listenOverride
	}
	if *bindOverride != "" {
		cfg.BindAddr = *bindOverride
	}
	if *listenOverride != "" || *bindOverride != "" {
		if verr := cfg.Validate(); verr != nil {
			return verr
		}
	}

	var tr carrier.Transport
	switch {
	case cfg.IsXDrop():
		bCfg := cfg.XDrop.ToBackendConfig()
		bCfg.S3.Allow403NotFound = true
		if bCfg.S3.BindAddr == "" {
			bCfg.S3.BindAddr = cfg.BindAddr
		}
		if bCfg.GDrive.BindAddr == "" {
			bCfg.GDrive.BindAddr = cfg.BindAddr
		}
		backend, berr := xdrop.NewBackend(bCfg)
		if berr != nil {
			return berr
		}
		tr, err = xdrop.NewClientTransport(xdrop.ClientConfig{
			Config:       cfg.XDrop.ToXDropConfig(),
			Backend:      backend,
			ServerPubKey: cfg.ServerPubKeyBytes[:],
			PSK:          cfg.PSKBytes[:],
		})
		if err != nil {
			_ = backend.Close()
			return err
		}
	case cfg.IsXMine():
		tr, err = xmine.NewClientTransport(xmine.ClientConfig{
			ServerAddr:      cfg.ServerAddr,
			ServerAddress:   cfg.XMine.ServerAddress,
			ProtocolVersion: cfg.XMine.ProtocolVersion,
			Username:        cfg.XMine.Username,
			ServerPubKey:    cfg.ServerPubKeyBytes[:],
			PSK:             cfg.PSKBytes[:],
			MaxUploadMbps:   cfg.XMine.MaxUploadMbps,
			BindAddr:        cfg.BindAddr,
		})
		if err != nil {
			return err
		}
	default:
		tr, err = h2.NewClientTransport(buildClientH2Config(cfg))
		if err != nil {
			return err
		}
	}

	idlePoolTimeout := cfg.IdlePoolTimeoutDuration
	if idlePoolTimeout == 0 {
		idlePoolTimeout = -1 // explicit "0s" disables idle pool scale-down
	}
	var startTimeout time.Duration
	if cfg.IsXDrop() {
		startTimeout = 45 * time.Second
	}
	// Keep the session parent context alive across SIGINT/SIGTERM/CTRL_BREAK so
	// activeSess.Close() can seal and upload EnvelopeFlagSessionClose over async
	// cloud storage before session goroutines are force-cancelled.
	sessBaseCtx, cancelSessBase := context.WithCancel(context.Background())
	defer cancelSessBase()

	newStartedSession := func(startCtx context.Context) (*mux.Session, error) {
		newSID, gerr := crypto.GenerateSessionID()
		if gerr != nil {
			return nil, gerr
		}
		s, nerr := mux.NewClientSession(sessBaseCtx, mux.ClientConfig{
			Dial: proxy.NewLinkDialer(
				tr,
				cfg.ServerPubKeyBytes[:],
				cfg.PSKBytes[:],
				newSID,
				cfg.CarrierMode(),
				cfg.CipherSuite,
			),
			SessionID:       newSID,
			PoolSize:        cfg.PoolSize,
			StartTimeout:    startTimeout,
			Split:           false,
			IdlePoolTimeout: idlePoolTimeout,
		})
		if nerr != nil {
			return nil, nerr
		}
		var serr error
		startDone := make(chan struct{})
		go func() {
			serr = s.Start()
			close(startDone)
		}()
		select {
		case <-startDone:
			if serr != nil {
				_ = s.Close()
				return nil, serr
			}
			return s, nil
		case <-startCtx.Done():
			_ = s.Close()
			<-startDone
			return nil, startCtx.Err()
		}
	}
	sess, err := newStartedSession(ctx)
	if err != nil {
		_ = tr.Close()
		return err
	}

	var sessMu sync.Mutex
	curSess := sess
	sessClosing := false
	getSession := func(reqCtx context.Context, prev *mux.Session) (*mux.Session, error) {
		if err := reqCtx.Err(); err != nil {
			return nil, err
		}
		sessMu.Lock()
		defer sessMu.Unlock()
		if sessClosing || ctx.Err() != nil {
			return nil, mux.ErrSessionClosed
		}
		if prev != nil && curSess == prev {
			_ = curSess.Close()
			curSess = nil
		}
		if curSess != nil {
			return curSess, nil
		}
		next, nerr := newStartedSession(reqCtx)
		if nerr != nil {
			return nil, nerr
		}
		curSess = next
		return curSess, nil
	}

	if !isLoopbackListenAddr(cfg.Socks5Listen) {
		log.Printf("WARNING: socks5_listen %s is bound to a non-loopback address without authentication", cfg.Socks5Listen)
	}
	switch {
	case cfg.IsXDrop():
		log.Printf("xwall v2 client listening on %s (transport=xdrop backend=%s preset=%s pool=%d)",
			cfg.Socks5Listen, cfg.XDrop.Backend, cfg.XDrop.Preset, cfg.PoolSize)
	case cfg.IsXMine():
		log.Printf("xwall v2 client listening on %s -> %s (transport=xmine proto=%d pool=%d)",
			cfg.Socks5Listen, cfg.ServerAddr, cfg.XMine.ProtocolVersion, cfg.PoolSize)
	default:
		log.Printf("xwall v2 client listening on %s -> %s (mode=%s fp=%s pool=%d h2_streams=%d)",
			cfg.Socks5Listen, cfg.ServerAddr, cfg.H2Mode, cfg.Fingerprint, cfg.PoolSize, cfg.H2Streams)
	}

	proxyCtx, cancelProxy := context.WithCancel(ctx)
	defer cancelProxy()

	serveErrCh := make(chan error, 1)
	go func() {
		serveErrCh <- proxy.ListenAndServeProvider(proxyCtx, cfg.Socks5Listen, getSession)
	}()

	var runErr error
	select {
	case <-ctx.Done():
	case runErr = <-serveErrCh:
		cancelProxy()
	}

	log.Printf("xwall client shutting down")
	cancelProxy()

	done := make(chan struct{})
	go func() {
		sessMu.Lock()
		sessClosing = true
		activeSess := curSess
		curSess = nil
		sessMu.Unlock()
		if activeSess != nil {
			_ = activeSess.Close()
		}
		_ = tr.Close()
		if runErr == nil {
			if serr := <-serveErrCh; serr != nil && ctx.Err() == nil {
				log.Printf("xwall client proxy stopped: %v", serr)
			}
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(shutdownTimeout):
		log.Printf("xwall client shutdown timed out after %s", shutdownTimeout)
	}
	return runErr
}

func serveXDropListener(ctx context.Context, ln *xdrop.ServerListener, srvCtx *crypto.ServerContext, registry *mux.ServerRegistry) error {
	for {
		lnk, err := ln.AcceptLink(ctx)
		if err != nil {
			if errors.Is(err, carrier.ErrListenerClosed) || ctx.Err() != nil {
				return nil //nolint:nilerr // graceful shutdown on listener close or context cancellation
			}
			return err
		}
		go func(l carrier.Link) {
			hsCtx, cancel := context.WithTimeout(ctx, crypto.AsyncStorageHandshakeTTL)
			peer, sealer, opener, herr := crypto.ServerHandshakeLink(hsCtx, l, srvCtx)
			cancel()
			if herr != nil {
				_ = l.Close()
				return
			}
			if peer.Mode != crypto.CarrierBlobAsync || peer.Role != crypto.RoleBidirectional {
				peer.ClearKeys()
				sealer.ClearKeys()
				opener.ClearKeys()
				_ = l.Close()
				return
			}
			if aerr := registry.AttachLink(l, sealer, opener, peer); aerr != nil {
				peer.ClearKeys()
				sealer.ClearKeys()
				opener.ClearKeys()
				_ = l.Close()
			}
		}(lnk)
	}
}

func buildServerH2Config(
	cfg *config.ServerConfig,
	srvCtx *crypto.ServerContext,
	onLink func(link carrier.Link, peer *crypto.PeerInfo, sealer *crypto.Sealer, opener *crypto.Opener) error,
) h2.ServerConfig {
	return h2.ServerConfig{
		Listen:               cfg.Listen,
		Transport:            cfg.Transport,
		Path:                 cfg.Path,
		SplitPath:            cfg.SplitPath,
		TLSCert:              cfg.TLSCert,
		TLSKey:               cfg.TLSKey,
		DecoyRoot:            cfg.DecoyRoot,
		DecoyURL:             cfg.DecoyURL,
		SrvCtx:               srvCtx,
		OnLink:               onLink,
		SplitH1EarlyResponse: cfg.SplitH1EarlyResponse,
		TrustProxyHeaders:    cfg.TrustProxyHeaders,
		AllowPrivateTargets:  cfg.AllowPrivateTargets,
	}
}

func buildClientH2Config(cfg *config.ClientConfig) h2.ClientConfig {
	return h2.ClientConfig{
		ServerAddr:            cfg.ServerAddr,
		DownlinkAddr:          cfg.DownlinkAddr,
		DownlinkSNI:           cfg.DownlinkSNI,
		ServerPubKey:          cfg.ServerPubKeyBytes[:],
		PSK:                   cfg.PSKBytes[:],
		SNI:                   cfg.SNI,
		Path:                  cfg.Path,
		SplitPath:             cfg.SplitPath,
		SplitMode:             cfg.IsSplitMode(),
		PacketUpMode:          cfg.IsPacketUpMode(),
		MaxEachPostBytes:      cfg.MaxEachPostBytes,
		PacketUpConcurrency:   cfg.PacketUpConcurrency,
		Fingerprint:           cfg.Fingerprint,
		H2Streams:             cfg.H2Streams,
		BindAddr:              cfg.BindAddr,
		TLSCertSHA256:         cfg.TLSCertSHA256,
		DownlinkTLSCertSHA256: cfg.DownlinkTLSCertSHA256,
	}
}

func newStatsHTTPServer(registry *mux.ServerRegistry) *http.Server {
	muxHTTP := http.NewServeMux()
	muxHTTP.HandleFunc("/stats", func(w http.ResponseWriter, r *http.Request) {
		if !isAllowedStatsHost(r.Host) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		snap := registry.Stats()
		if err := json.NewEncoder(w).Encode(snap); err != nil {
			log.Printf("xwall stats encode error: %v", err)
		}
	})
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !isAllowedStatsHost(r.Host) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if _, hasOrigin := r.Header["Origin"]; hasOrigin {
			http.Error(w, "origin header not allowed", http.StatusForbidden)
			return
		}
		muxHTTP.ServeHTTP(w, r)
	})
	return &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout:      5 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    8192,
	}
}

func isAllowedStatsHost(rawHost string) bool {
	if rawHost == "" {
		return false
	}
	host := rawHost
	if h, port, err := net.SplitHostPort(rawHost); err == nil {
		if port == "" {
			return false
		}
		host = h
	} else if strings.HasPrefix(rawHost, "[") && strings.HasSuffix(rawHost, "]") {
		host = rawHost[1 : len(rawHost)-1]
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	u := addr.Unmap()
	return u.IsLoopback()
}

func isLoopbackListenAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

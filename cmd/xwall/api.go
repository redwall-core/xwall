package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"time"

	"github.com/redwall-core/xwall/v2/internal/carrier/h2"
	"github.com/redwall-core/xwall/v2/internal/config"
	"github.com/redwall-core/xwall/v2/internal/crypto"
	"github.com/redwall-core/xwall/v2/internal/mux"
)

const (
	maxAPIRequestBodyBytes = 16384
	apiReadTimeout         = 10 * time.Second
	apiWriteTimeout        = 10 * time.Second
)

type apiErrorResponse struct {
	Error string `json:"error"`
}

type apiAddUserRequest struct {
	Name string `json:"name"`
	PSK  string `json:"psk"`
}

type apiStatsResetRequest struct {
	User string `json:"user"`
}

func newControlAPIHTTPServer(srvCtx *crypto.ServerContext, registry *mux.ServerRegistry, token string, adminMu *sync.Mutex) *http.Server {
	if adminMu == nil {
		adminMu = &sync.Mutex{}
	}
	wantHash := sha256.Sum256([]byte(token))

	muxHTTP := http.NewServeMux()
	muxHTTP.HandleFunc("GET /api/v1/health", func(w http.ResponseWriter, _ *http.Request) {
		writeAPIJSON(w, http.StatusOK, map[string]string{
			"status":  "ok",
			"version": version,
		})
	})

	muxHTTP.HandleFunc("GET /api/v1/stats", func(w http.ResponseWriter, _ *http.Request) {
		writeAPIJSON(w, http.StatusOK, registry.Stats())
	})

	muxHTTP.HandleFunc("POST /api/v1/stats/reset", func(w http.ResponseWriter, r *http.Request) {
		var req apiStatsResetRequest
		if code, msg := decodeOptionalAPIJSON(w, r, &req); code != 0 {
			writeAPIError(w, code, msg)
			return
		}
		if req.User != "" {
			if err := config.ValidateUserName(req.User); err != nil {
				writeAPIError(w, http.StatusBadRequest, err.Error())
				return
			}
		}
		snap, ok := registry.StatsAndReset(req.User)
		if !ok {
			writeAPIError(w, http.StatusNotFound, "user not found")
			return
		}
		writeAPIJSON(w, http.StatusOK, snap)
	})

	muxHTTP.HandleFunc("GET /api/v1/users", func(w http.ResponseWriter, _ *http.Request) {
		snap := registry.Stats()
		activeNames := srvCtx.UserNames()
		byName := make(map[string]mux.UserStatsSnapshot, len(snap.Users))
		for _, u := range snap.Users {
			byName[u.Name] = u
		}
		users := make([]mux.UserStatsSnapshot, 0, len(activeNames))
		for _, name := range activeNames {
			if u, ok := byName[name]; ok {
				users = append(users, u)
			} else {
				users = append(users, mux.UserStatsSnapshot{Name: name})
			}
		}
		writeAPIJSON(w, http.StatusOK, map[string]any{"users": users})
	})

	// POST /api/v1/users registers a user in memory only (not persisted to
	// server.json; cleared on restart or SIGHUP reload).
	muxHTTP.HandleFunc("POST /api/v1/users", func(w http.ResponseWriter, r *http.Request) {
		var req apiAddUserRequest
		if code, msg := decodeStrictAPIJSON(w, r, &req); code != 0 {
			writeAPIError(w, code, msg)
			return
		}
		if err := config.ValidateUserName(req.Name); err != nil {
			writeAPIError(w, http.StatusBadRequest, err.Error())
			return
		}
		psk, err := config.DecodePSK(req.PSK)
		if err != nil {
			writeAPIError(w, http.StatusBadRequest, err.Error())
			return
		}
		defer clear(psk[:])
		adminMu.Lock()
		_, err = srvCtx.AddUser(req.Name, psk)
		if err == nil {
			registry.RegisterUser(req.Name)
		}
		adminMu.Unlock()
		if err != nil {
			switch {
			case errors.Is(err, crypto.ErrTooManyUsers):
				writeAPIError(w, http.StatusTooManyRequests, err.Error())
			case errors.Is(err, crypto.ErrUserExists), errors.Is(err, crypto.ErrDuplicatePSK):
				writeAPIError(w, http.StatusConflict, err.Error())
			default:
				writeAPIError(w, http.StatusInternalServerError, "internal error")
			}
			return
		}
		log.Printf("xwall api add_user user=%s", req.Name)
		writeAPIJSON(w, http.StatusCreated, map[string]any{
			"name":       req.Name,
			"persistent": false,
		})
	})

	// DELETE /api/v1/users/{name} revokes a user in memory only (not persisted
	// to server.json; server.json remains authoritative on restart/SIGHUP).
	muxHTTP.HandleFunc("DELETE /api/v1/users/{name}", func(w http.ResponseWriter, r *http.Request) {
		name := r.PathValue("name")
		if err := config.ValidateUserName(name); err != nil {
			writeAPIError(w, http.StatusBadRequest, err.Error())
			return
		}
		adminMu.Lock()
		deleted := srvCtx.DeleteUser(name)
		var detached []*mux.Session
		if deleted {
			detached = registry.DetachUserSessions(name, true)
		}
		adminMu.Unlock()
		if !deleted {
			writeAPIError(w, http.StatusNotFound, "user not found")
			return
		}
		for _, sess := range detached {
			_ = sess.Close()
		}
		kicked := len(detached)
		log.Printf("xwall api delete_user user=%s kicked_sessions=%d", name, kicked) // #nosec G706 -- name is strictly validated by config.ValidateUserName
		writeAPIJSON(w, http.StatusOK, map[string]any{
			"name":            name,
			"kicked_sessions": kicked,
			"persistent":      false,
		})
	})

	muxHTTP.HandleFunc("POST /api/v1/users/{name}/kick", func(w http.ResponseWriter, r *http.Request) {
		name := r.PathValue("name")
		if err := config.ValidateUserName(name); err != nil {
			writeAPIError(w, http.StatusBadRequest, err.Error())
			return
		}
		adminMu.Lock()
		exists := srvCtx.HasUser(name)
		var detached []*mux.Session
		if exists {
			detached = registry.DetachUserSessions(name, false)
		}
		adminMu.Unlock()
		if !exists {
			writeAPIError(w, http.StatusNotFound, "user not found")
			return
		}
		for _, sess := range detached {
			_ = sess.Close()
		}
		kicked := len(detached)
		log.Printf("xwall api kick_user user=%s kicked_sessions=%d", name, kicked) // #nosec G706 -- name is strictly validated by config.ValidateUserName
		writeAPIJSON(w, http.StatusOK, map[string]any{
			"name":            name,
			"kicked_sessions": kicked,
		})
	})

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Content-Type-Options", "nosniff")

		if !isAllowedStatsHost(r.Host) {
			writeAPIError(w, http.StatusForbidden, "forbidden")
			return
		}
		if _, hasOrigin := r.Header["Origin"]; hasOrigin {
			writeAPIError(w, http.StatusForbidden, "origin header not allowed")
			return
		}
		gotToken, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || gotToken == "" {
			writeAPIError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		gotHash := sha256.Sum256([]byte(gotToken))
		if subtle.ConstantTimeCompare(gotHash[:], wantHash[:]) != 1 {
			writeAPIError(w, http.StatusUnauthorized, "unauthorized")
			return
		}

		muxHTTP.ServeHTTP(w, r)
	})

	return &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       apiReadTimeout,
		WriteTimeout:      apiWriteTimeout,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    8192,
	}
}

var errDuplicateJSONKey = errors.New("duplicate json key")

func checkJSONValueNoDupKeys(dec *json.Decoder, tok json.Token) error {
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := make(map[string]struct{})
		for dec.More() {
			kTok, err := dec.Token()
			if err != nil {
				return err
			}
			key, ok := kTok.(string)
			if !ok {
				return errors.New("non-string json key")
			}
			normKey := strings.ToLower(key)
			if _, dup := seen[normKey]; dup {
				return errDuplicateJSONKey
			}
			seen[normKey] = struct{}{}
			vTok, err := dec.Token()
			if err != nil {
				return err
			}
			if err := checkJSONValueNoDupKeys(dec, vTok); err != nil {
				return err
			}
		}
		_, err := dec.Token() // consume '}'
		return err
	case '[':
		for dec.More() {
			vTok, err := dec.Token()
			if err != nil {
				return err
			}
			if err := checkJSONValueNoDupKeys(dec, vTok); err != nil {
				return err
			}
		}
		_, err := dec.Token() // consume ']'
		return err
	default:
		return nil
	}
}

func rejectDuplicateJSONKeys(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	return checkJSONValueNoDupKeys(dec, tok)
}

func decodeStrictAPIJSON(w http.ResponseWriter, r *http.Request, dst any) (int, string) {
	r.Body = http.MaxBytesReader(w, r.Body, maxAPIRequestBodyBytes)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return http.StatusRequestEntityTooLarge, "request body too large"
		}
		return http.StatusBadRequest, "invalid json body"
	}
	if err := rejectDuplicateJSONKeys(raw); err != nil {
		if errors.Is(err, errDuplicateJSONKey) {
			return http.StatusBadRequest, "duplicate json key"
		}
		return http.StatusBadRequest, "invalid json body"
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return http.StatusBadRequest, "invalid json body"
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return http.StatusBadRequest, "trailing json data"
	}
	return 0, ""
}

func decodeOptionalAPIJSON(w http.ResponseWriter, r *http.Request, dst any) (int, string) {
	r.Body = http.MaxBytesReader(w, r.Body, maxAPIRequestBodyBytes)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return http.StatusRequestEntityTooLarge, "request body too large"
		}
		return http.StatusBadRequest, "invalid json body"
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return 0, ""
	}
	if err := rejectDuplicateJSONKeys(raw); err != nil {
		if errors.Is(err, errDuplicateJSONKey) {
			return http.StatusBadRequest, "duplicate json key"
		}
		return http.StatusBadRequest, "invalid json body"
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return http.StatusBadRequest, "invalid json body"
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return http.StatusBadRequest, "trailing json data"
	}
	return 0, ""
}

func writeAPIError(w http.ResponseWriter, code int, msg string) {
	writeAPIJSON(w, code, apiErrorResponse{Error: msg})
}

func writeAPIJSON(w http.ResponseWriter, code int, v any) {
	w.WriteHeader(code)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		log.Printf("xwall api encode error: %v", err)
	}
}

// initialServerSnapshot retains non-secret restart-only fields and SHA-256
// hashes of sensitive secrets for SIGHUP diffing without keeping plaintext
// PrivateKey/PSK/APIToken strings resident on the heap.
type initialServerSnapshot struct {
	Listen                string
	Transport             string
	Path                  string
	SplitPath             string
	PrivateKeySHA256      [32]byte
	DecoyRoot             string
	DecoyURL              string
	APIListen             string
	StatsListen           string
	TLSCert               string
	TLSKey                string
	APITokenSHA256        [32]byte
	AllowPrivateTargets   bool
	SessionIdleTimeoutSec int
	MaxMemoryMB           int
	XDrop                 *config.XDropConfig
	XMine                 *config.XMineServerConfig
}

func snapshotInitialServerConfig(cfg *config.ServerConfig) *initialServerSnapshot {
	if cfg == nil {
		return nil
	}
	snap := &initialServerSnapshot{
		Listen:                cfg.Listen,
		Transport:             cfg.Transport,
		Path:                  cfg.Path,
		SplitPath:             cfg.SplitPath,
		PrivateKeySHA256:      sha256.Sum256([]byte(cfg.PrivateKey)),
		DecoyRoot:             cfg.DecoyRoot,
		DecoyURL:              cfg.DecoyURL,
		APIListen:             cfg.APIListen,
		StatsListen:           cfg.StatsListen,
		TLSCert:               cfg.TLSCert,
		TLSKey:                cfg.TLSKey,
		APITokenSHA256:        sha256.Sum256([]byte(cfg.APIToken)),
		AllowPrivateTargets:   cfg.AllowPrivateTargets,
		SessionIdleTimeoutSec: cfg.SessionIdleTimeoutSec,
		MaxMemoryMB:           cfg.EffectiveMaxMemoryMB(),
	}
	if cfg.XDrop != nil {
		xd := *cfg.XDrop
		snap.XDrop = &xd
	}
	if cfg.XMine != nil {
		xm := *cfg.XMine
		snap.XMine = &xm
	}
	return snap
}

//nolint:unparam // h2Srv is non-nil on Unix SIGHUP reload (reload_unix.go)
func reloadServerUsers(cfgPath string, initialCfg *initialServerSnapshot, srvCtx *crypto.ServerContext, registry *mux.ServerRegistry, h2Srv *h2.Server, adminMu *sync.Mutex) error {
	newCfg, err := config.LoadServerConfig(cfgPath)
	if err != nil {
		log.Printf("xwall sighup reload failed: %v", err)
		return err
	}
	defer func() {
		clear(newCfg.PrivateKeyBytes[:])
		clear(newCfg.PSKBytes[:])
		for i := range newCfg.UserCredentials {
			clear(newCfg.UserCredentials[i].PSK[:])
		}
		newCfg.PrivateKey = ""
		newCfg.PSK = ""
		newCfg.APIToken = ""
		for i := range newCfg.Users {
			newCfg.Users[i].PSK = ""
		}
	}()
	if initialCfg != nil {
		warnIfRestartFieldChanged("listen", initialCfg.Listen, newCfg.Listen)
		warnIfRestartFieldChanged("transport", initialCfg.Transport, newCfg.Transport)
		warnIfRestartFieldChanged("path", initialCfg.Path, newCfg.Path)
		warnIfRestartFieldChanged("split_path", initialCfg.SplitPath, newCfg.SplitPath)
		newPrivHash := sha256.Sum256([]byte(newCfg.PrivateKey))
		warnIfRestartValueChanged("private_key", initialCfg.PrivateKeySHA256 != newPrivHash)
		warnIfRestartFieldChanged("decoy_root", initialCfg.DecoyRoot, newCfg.DecoyRoot)
		warnIfRestartFieldChanged("decoy_url", initialCfg.DecoyURL, newCfg.DecoyURL)
		warnIfRestartFieldChanged("api_listen", initialCfg.APIListen, newCfg.APIListen)
		warnIfRestartFieldChanged("stats_listen", initialCfg.StatsListen, newCfg.StatsListen)
		warnIfRestartFieldChanged("tls_cert", initialCfg.TLSCert, newCfg.TLSCert)
		warnIfRestartFieldChanged("tls_key", initialCfg.TLSKey, newCfg.TLSKey)

		newTokenHash := sha256.Sum256([]byte(newCfg.APIToken))
		warnIfRestartValueChanged("api_token", initialCfg.APITokenSHA256 != newTokenHash)
		warnIfRestartValueChanged("allow_private_targets", initialCfg.AllowPrivateTargets != newCfg.AllowPrivateTargets)
		warnIfRestartValueChanged("session_idle_timeout_sec", initialCfg.SessionIdleTimeoutSec != newCfg.SessionIdleTimeoutSec)
		warnIfRestartValueChanged("max_memory_mb", initialCfg.MaxMemoryMB != newCfg.EffectiveMaxMemoryMB())
		warnIfRestartValueChanged("xdrop", !reflect.DeepEqual(initialCfg.XDrop, newCfg.XDrop))
		warnIfRestartValueChanged("xmine", !reflect.DeepEqual(initialCfg.XMine, newCfg.XMine))
	}
	if h2Srv != nil {
		if rerr := h2Srv.ReloadTLS(); rerr != nil {
			log.Printf("xwall sighup tls reload failed: %v", rerr)
		}
	}

	if adminMu != nil {
		adminMu.Lock()
	}
	added, removedOrRotated, err := srvCtx.ReplaceUsers(newCfg.UserCredentials)
	if err != nil {
		if adminMu != nil {
			adminMu.Unlock()
		}
		log.Printf("xwall sighup replace users failed: %v", err)
		return err
	}
	var detached []*mux.Session
	for _, name := range added {
		registry.RegisterUser(name)
	}
	for _, name := range removedOrRotated {
		if srvCtx.HasUser(name) {
			registry.RegisterUser(name)
			detached = append(detached, registry.DetachUserSessions(name, false)...)
		} else {
			detached = append(detached, registry.DetachUserSessions(name, true)...)
		}
	}
	if adminMu != nil {
		adminMu.Unlock()
	}
	for _, sess := range detached {
		_ = sess.Close()
	}
	log.Printf("xwall sighup reload added=%d removed_or_rotated=%d", len(added), len(removedOrRotated))
	return nil
}

func warnIfRestartFieldChanged(field, oldVal, newVal string) {
	warnIfRestartValueChanged(field, oldVal != newVal)
}

func warnIfRestartValueChanged(field string, changed bool) {
	if changed {
		log.Printf("WARNING: %s changed on SIGHUP reload; server restart required to apply", field)
	}
}

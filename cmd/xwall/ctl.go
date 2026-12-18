package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/redwall-core/xwall/v2/internal/config"
	"github.com/redwall-core/xwall/v2/internal/crypto"
)

// runCheck validates a server or client JSON configuration file and prints a
// short confirmation summary on success.
func runCheck(args []string) error {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	cfgPath := fs.String("c", "", "path to server or client JSON configuration")
	kind := fs.String("type", "auto", "config type: auto, server, or client")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *cfgPath == "" || fs.NArg() != 0 {
		return errors.New("check requires -c <config.json>")
	}

	mode := strings.ToLower(strings.TrimSpace(*kind))
	switch mode {
	case "server":
		cfg, err := config.LoadServerConfig(*cfgPath)
		if err != nil {
			return err
		}
		fmt.Printf("OK (server, transport=%s, users=%d)\n", cfg.Transport, len(cfg.UserCredentials))
		return nil
	case "client":
		cfg, err := config.LoadClientConfig(*cfgPath)
		if err != nil {
			return err
		}
		fmt.Printf("OK (client, transport=%s)\n", cfg.Transport)
		return nil
	case "auto":
		data, err := os.ReadFile(filepath.Clean(*cfgPath)) // #nosec G304 -- operator-supplied config path
		if err != nil {
			return fmt.Errorf("read config: %w", err)
		}
		var probe map[string]json.RawMessage
		if uerr := json.Unmarshal(data, &probe); uerr != nil {
			return fmt.Errorf("parse config: %w", uerr)
		}
		_, hasPriv := probe["private_key"]
		_, hasListen := probe["listen"]
		_, hasServerPub := probe["server_pub_key"]
		if hasPriv || (hasListen && !hasServerPub) {
			cfg, lerr := config.LoadServerConfig(*cfgPath)
			if lerr != nil {
				return lerr
			}
			fmt.Printf("OK (server, transport=%s, users=%d)\n", cfg.Transport, len(cfg.UserCredentials))
			return nil
		}
		cfg, cerr := config.LoadClientConfig(*cfgPath)
		if cerr != nil {
			return cerr
		}
		fmt.Printf("OK (client, transport=%s)\n", cfg.Transport)
		return nil
	default:
		return fmt.Errorf("invalid -type %q, want auto, server, or client", *kind)
	}
}

// runCtl is a thin CLI client for the local Control API reading api_listen and
// api_token directly from -c <server.json>.
func runCtl(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("ctl", flag.ContinueOnError)
	cfgPath := fs.String("c", "", "path to server JSON configuration")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *cfgPath == "" || fs.NArg() == 0 {
		return errors.New("ctl requires -c <server.json> <status|users|useradd <name>|userdel <name>|kick <name>>")
	}

	cfg, err := config.LoadServerConfig(*cfgPath)
	if err != nil {
		return err
	}
	defer func() {
		clear(cfg.PrivateKeyBytes[:])
		clear(cfg.PSKBytes[:])
		for i := range cfg.UserCredentials {
			clear(cfg.UserCredentials[i].PSK[:])
		}
	}()
	if cfg.APIListen == "" || cfg.APIToken == "" {
		return errors.New("server config does not have api_listen and api_token configured")
	}

	httpClient := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			Proxy: nil, // always talk directly to loopback Control API
		},
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	baseURL := "http://" + cfg.APIListen

	cmd := strings.ToLower(fs.Arg(0))
	rest := fs.Args()[1:]
	switch cmd {
	case "status":
		if len(rest) != 0 {
			return errors.New("ctl status accepts no extra arguments")
		}
		return doCtlRequest(ctx, httpClient, http.MethodGet, baseURL+"/api/v1/stats", cfg.APIToken, nil)
	case "users":
		if len(rest) != 0 {
			return errors.New("ctl users accepts no extra arguments")
		}
		return doCtlRequest(ctx, httpClient, http.MethodGet, baseURL+"/api/v1/users", cfg.APIToken, nil)
	case "useradd":
		ufs := flag.NewFlagSet("ctl useradd", flag.ContinueOnError)
		pskFlag := ufs.String("psk", "", "optional base64url PSK (auto-generated if omitted)")
		// Support both "useradd <name> [-psk ...]" and "useradd [-psk ...] <name>".
		var name string
		if len(rest) > 0 && !strings.HasPrefix(rest[0], "-") {
			name = rest[0]
			if err := ufs.Parse(rest[1:]); err != nil {
				return err
			}
			if ufs.NArg() != 0 {
				return errors.New("ctl useradd requires <name> [-psk <base64url>]")
			}
		} else {
			if err := ufs.Parse(rest); err != nil {
				return err
			}
			if ufs.NArg() != 1 {
				return errors.New("ctl useradd requires <name> [-psk <base64url>]")
			}
			name = ufs.Arg(0)
		}
		if err := config.ValidateUserName(name); err != nil {
			return err
		}
		pskStr := strings.TrimSpace(*pskFlag)
		generated := false
		if pskStr == "" {
			psk, gerr := crypto.GeneratePSK()
			if gerr != nil {
				return gerr
			}
			pskStr = base64.RawURLEncoding.EncodeToString(psk[:])
			clear(psk[:])
			generated = true
		}
		body, err := json.Marshal(apiAddUserRequest{Name: name, PSK: pskStr})
		if err != nil {
			return err
		}
		if err := doCtlRequest(ctx, httpClient, http.MethodPost, baseURL+"/api/v1/users", cfg.APIToken, body); err != nil {
			return err
		}
		if generated {
			fmt.Printf("generated_psk: %s\n", pskStr)
		}
		return nil
	case "userdel":
		if len(rest) != 1 {
			return errors.New("ctl userdel requires <name>")
		}
		name := rest[0]
		if err := config.ValidateUserName(name); err != nil {
			return err
		}
		return doCtlRequest(ctx, httpClient, http.MethodDelete, baseURL+"/api/v1/users/"+url.PathEscape(name), cfg.APIToken, nil)
	case "kick":
		if len(rest) != 1 {
			return errors.New("ctl kick requires <name>")
		}
		name := rest[0]
		if err := config.ValidateUserName(name); err != nil {
			return err
		}
		return doCtlRequest(ctx, httpClient, http.MethodPost, baseURL+"/api/v1/users/"+url.PathEscape(name)+"/kick", cfg.APIToken, nil)
	default:
		return fmt.Errorf("unknown ctl command %q (want status, users, useradd, userdel, or kick)", cmd)
	}
}

func doCtlRequest(ctx context.Context, client *http.Client, method, endpoint, token string, body []byte) error {
	var bodyReader io.Reader
	if body != nil {
		bodyReader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, bodyReader)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return fmt.Errorf("control API %s %s returned unexpected redirect HTTP %d (redirects are disabled)", method, endpoint, resp.StatusCode)
	}
	var pretty bytes.Buffer
	if json.Indent(&pretty, raw, "", "  ") == nil {
		fmt.Println(pretty.String())
	} else if len(raw) > 0 {
		fmt.Println(strings.TrimSpace(string(raw)))
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("control API %s %s returned HTTP %d", method, endpoint, resp.StatusCode)
	}
	return nil
}

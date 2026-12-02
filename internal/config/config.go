// Package config loads CentralMCP settings from the environment.
package config

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Config holds every runtime setting. All values come from environment
// variables so the container needs no config file.
type Config struct {
	// Addr is the listen address, e.g. ":8080".
	Addr string
	// DataDir holds the SQLite database.
	DataDir string
	// PublicURL is the externally reachable base URL. It is used to build the
	// OAuth redirect URI for upstream servers, so OAuth providers must be
	// able to reach PublicURL + "/oauth/callback".
	PublicURL *url.URL
	// SecretKey encrypts secrets at rest (bearer tokens, OAuth tokens).
	// 32 bytes, base64 encoded in the environment.
	SecretKey []byte
	// AdminPassword protects the admin UI. AdminPasswordHash is the
	// alternative: a bcrypt hash of the password, so the password itself is
	// not in the environment. Exactly one of them is set.
	AdminPassword     string
	AdminPasswordHash string
	// LazyConnect opens upstream sessions on first use instead of when a
	// server is added or changed.
	LazyConnect bool
	// WebhookURL receives outage notifications. Optional. It is a secret
	// (it often carries a token): never log or show it.
	WebhookURL string
	// WebhookAfter is how long a server must stay down before the webhook
	// is called. Default 5 minutes.
	WebhookAfter time.Duration
	// OAuthCIMD turns on the client ID metadata document client type. The
	// provider fetches <PublicURL>/oauth/client-metadata.json itself, so
	// that path must be reachable by it.
	OAuthCIMD bool
	// OAuthAllowPrivate lets the OAuth flows of every server reach private
	// and tailnet addresses (CENTRALMCP_OAUTH_ALLOW_PRIVATE). Default off;
	// a server can also opt in by itself.
	OAuthAllowPrivate bool
	// AdminMCP turns on the admin MCP endpoint at /admin/mcp. Default off.
	AdminMCP bool
	// Metrics serves /metrics (Prometheus text format) on the private
	// listeners. Default off.
	Metrics bool
	// MetricsToken, if set, must be sent as a bearer token to read
	// /metrics. It is a secret: never log or show it.
	MetricsToken string
	// CallLog records one row of metadata per tool call (never arguments
	// or results). Default off.
	CallLog bool
	// CallLogDays is how long the call log keeps calls. Default 30.
	CallLogDays int
	// TSEnable starts the built-in Tailscale node (tsnet). Default off.
	TSEnable bool
	// TSHostname is the node's name on the tailnet. Default "centralmcp".
	TSHostname string
	// TSAuthKey registers the node on first start. It is a secret: never log
	// or show it. Optional once the state directory holds the node's state.
	TSAuthKey string
	// TSFunnel exposes the public routes (OAuth callback and client
	// metadata document) through Tailscale Funnel. Needs TSEnable.
	TSFunnel bool
	// TSLogUpload lets the Tailscale node upload its logs to Tailscale's log
	// service. Default off.
	TSLogUpload bool
	// TSControlURL is the coordination server of a self-hosted control
	// plane. Empty: Tailscale's own.
	TSControlURL string

	// Warnings are settings that are accepted but have no effect or look
	// like a mistake. They name variables only, never values, so they can
	// be logged as they are.
	Warnings []string
}

var hostLabelRE = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)

// Load reads the configuration from the environment.
func Load() (*Config, error) {
	return load(os.Getenv)
}

func load(getenv func(string) string) (*Config, error) {
	cfg := &Config{
		Addr:              valueOr(getenv("CENTRALMCP_ADDR"), ":8080"),
		DataDir:           valueOr(getenv("CENTRALMCP_DATA_DIR"), "/data"),
		AdminPassword:     getenv("CENTRALMCP_ADMIN_PASSWORD"),
		AdminPasswordHash: strings.TrimSpace(getenv("CENTRALMCP_ADMIN_PASSWORD_HASH")),
	}

	var errs []error

	if v := strings.TrimSpace(getenv("CENTRALMCP_OAUTH_CIMD")); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			errs = append(errs, fmt.Errorf("CENTRALMCP_OAUTH_CIMD must be true or false, got %q", v))
		}
		cfg.OAuthCIMD = b
	}

	if v := strings.TrimSpace(getenv("CENTRALMCP_OAUTH_ALLOW_PRIVATE")); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			errs = append(errs, fmt.Errorf("CENTRALMCP_OAUTH_ALLOW_PRIVATE must be true or false, got %q", v))
		}
		cfg.OAuthAllowPrivate = b
	}

	if v := strings.TrimSpace(getenv("CENTRALMCP_ADMIN_MCP")); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			errs = append(errs, fmt.Errorf("CENTRALMCP_ADMIN_MCP must be true or false, got %q", v))
		}
		cfg.AdminMCP = b
	}

	if v := strings.TrimSpace(getenv("CENTRALMCP_METRICS")); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			errs = append(errs, fmt.Errorf("CENTRALMCP_METRICS must be true or false, got %q", v))
		}
		cfg.Metrics = b
	}
	// A secret: kept out of every message.
	cfg.MetricsToken = strings.TrimSpace(getenv("CENTRALMCP_METRICS_TOKEN"))

	if v := strings.TrimSpace(getenv("CENTRALMCP_CALL_LOG")); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			errs = append(errs, fmt.Errorf("CENTRALMCP_CALL_LOG must be true or false, got %q", v))
		}
		cfg.CallLog = b
	}
	cfg.CallLogDays = 30
	if v := strings.TrimSpace(getenv("CENTRALMCP_CALL_LOG_DAYS")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 3650 {
			errs = append(errs, fmt.Errorf("CENTRALMCP_CALL_LOG_DAYS must be a number of days from 1 to 3650, got %q", v))
		} else {
			cfg.CallLogDays = n
		}
	}

	if v := strings.TrimSpace(getenv("CENTRALMCP_TS_ENABLE")); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			errs = append(errs, fmt.Errorf("CENTRALMCP_TS_ENABLE must be true or false, got %q", v))
		}
		cfg.TSEnable = b
	}
	if v := strings.TrimSpace(getenv("CENTRALMCP_TS_FUNNEL")); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			errs = append(errs, fmt.Errorf("CENTRALMCP_TS_FUNNEL must be true or false, got %q", v))
		}
		cfg.TSFunnel = b
	}
	if v := strings.TrimSpace(getenv("CENTRALMCP_TS_LOG_UPLOAD")); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			errs = append(errs, fmt.Errorf("CENTRALMCP_TS_LOG_UPLOAD must be true or false, got %q", v))
		}
		cfg.TSLogUpload = b
	}
	if v := strings.TrimSpace(getenv("CENTRALMCP_TS_CONTROL_URL")); v != "" {
		if u, err := url.Parse(v); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			errs = append(errs, errors.New("CENTRALMCP_TS_CONTROL_URL must be an absolute http(s) URL"))
		} else {
			cfg.TSControlURL = v
		}
	}
	if cfg.TSFunnel && !cfg.TSEnable {
		errs = append(errs, errors.New("CENTRALMCP_TS_FUNNEL needs CENTRALMCP_TS_ENABLE=true"))
	}
	cfg.TSHostname = valueOr(strings.TrimSpace(getenv("CENTRALMCP_TS_HOSTNAME")), "centralmcp")
	if !hostLabelRE.MatchString(cfg.TSHostname) {
		errs = append(errs, fmt.Errorf("CENTRALMCP_TS_HOSTNAME must be a DNS label (letters, digits and '-', at most 63), got %q", cfg.TSHostname))
	}
	// A secret: kept out of every message.
	cfg.TSAuthKey = strings.TrimSpace(getenv("CENTRALMCP_TS_AUTHKEY"))

	rawURL := valueOr(getenv("CENTRALMCP_PUBLIC_URL"), "http://localhost:8080")
	publicURL, err := url.Parse(strings.TrimRight(rawURL, "/"))
	if err != nil || (publicURL.Scheme != "http" && publicURL.Scheme != "https") || publicURL.Host == "" {
		errs = append(errs, fmt.Errorf("CENTRALMCP_PUBLIC_URL must be an absolute http(s) URL, got %q", rawURL))
	} else {
		cfg.PublicURL = publicURL
		// Warnings, not errors: a gateway without OAuth servers works with
		// such a URL, and must keep starting. The URL is not quoted, since
		// user info may hold a password.
		if publicURL.User != nil {
			// Dropped, so it is never logged, sent in a webhook or put in a
			// redirect URI.
			publicURL.User = nil
			cfg.Warnings = append(cfg.Warnings, "CENTRALMCP_PUBLIC_URL contains a user name or password: it is ignored; remove it")
		}
		if publicURL.RawQuery != "" || publicURL.ForceQuery || publicURL.Fragment != "" {
			// Paths are appended to it (/oauth/callback), which a query or
			// a fragment swallows.
			cfg.Warnings = append(cfg.Warnings, "CENTRALMCP_PUBLIC_URL has a query or a fragment: OAuth redirect URIs built from it are broken; remove it")
		}
	}
	if cfg.OAuthCIMD && cfg.PublicURL != nil && cfg.PublicURL.Scheme != "https" {
		cfg.Warnings = append(cfg.Warnings, "CENTRALMCP_OAUTH_CIMD is ignored: client ID metadata documents need an https CENTRALMCP_PUBLIC_URL")
	}
	if !cfg.TSEnable {
		var unused []string
		for _, k := range []string{"CENTRALMCP_TS_HOSTNAME", "CENTRALMCP_TS_AUTHKEY", "CENTRALMCP_TS_CONTROL_URL", "CENTRALMCP_TS_LOG_UPLOAD"} {
			if strings.TrimSpace(getenv(k)) != "" {
				unused = append(unused, k)
			}
		}
		if len(unused) > 0 {
			cfg.Warnings = append(cfg.Warnings, strings.Join(unused, ", ")+" ignored: CENTRALMCP_TS_ENABLE is not true")
		}
	}

	// Trimmed: a key read from a file often ends with a newline.
	rawKey := strings.TrimSpace(getenv("CENTRALMCP_SECRET_KEY"))
	key, err := base64.StdEncoding.DecodeString(rawKey)
	switch {
	case rawKey == "":
		errs = append(errs, errors.New("CENTRALMCP_SECRET_KEY is required (32 random bytes, base64)"))
	case err != nil || len(key) != 32:
		errs = append(errs, errors.New("CENTRALMCP_SECRET_KEY must be 32 bytes encoded as base64"))
	default:
		cfg.SecretKey = key
	}

	if v := getenv("CENTRALMCP_LAZY_CONNECT"); v != "" {
		lazy, err := strconv.ParseBool(v)
		if err != nil {
			errs = append(errs, errors.New("CENTRALMCP_LAZY_CONNECT must be true or false"))
		}
		cfg.LazyConnect = lazy
	}

	cfg.WebhookAfter = 5 * time.Minute
	if v := getenv("CENTRALMCP_WEBHOOK_AFTER"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d <= 0 {
			errs = append(errs, errors.New("CENTRALMCP_WEBHOOK_AFTER must be a positive duration such as 5m"))
		} else {
			cfg.WebhookAfter = d
		}
	}

	// The value is a secret, so neither it nor the parse error (which quotes
	// it) goes into the message.
	if v := getenv("CENTRALMCP_WEBHOOK_URL"); v != "" {
		if u, err := url.Parse(v); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			errs = append(errs, errors.New("CENTRALMCP_WEBHOOK_URL must be an absolute http(s) URL"))
		} else {
			cfg.WebhookURL = v
		}
	}

	switch {
	case cfg.AdminPassword != "" && cfg.AdminPasswordHash != "":
		errs = append(errs, errors.New("set CENTRALMCP_ADMIN_PASSWORD or CENTRALMCP_ADMIN_PASSWORD_HASH, not both"))
	case cfg.AdminPasswordHash != "":
		// The hash is not quoted: it is a secret too.
		if err := ValidatePasswordHash(cfg.AdminPasswordHash); err != nil {
			errs = append(errs, fmt.Errorf("CENTRALMCP_ADMIN_PASSWORD_HASH: %w", err))
		}
	case cfg.AdminPassword == "":
		errs = append(errs, errors.New("CENTRALMCP_ADMIN_PASSWORD (or CENTRALMCP_ADMIN_PASSWORD_HASH) is required"))
	}

	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	return cfg, nil
}

// TSStateDir is where the Tailscale node keeps its state. It is created only
// when Tailscale is enabled.
func (c *Config) TSStateDir() string {
	return filepath.Join(c.DataDir, "tsnet")
}

// OAuthRedirectURI is the callback every upstream OAuth client registers.
func (c *Config) OAuthRedirectURI() string {
	return c.PublicURL.String() + "/oauth/callback"
}

func valueOr(v, fallback string) string {
	if v == "" {
		return fallback
	}
	return v
}

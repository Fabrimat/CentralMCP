// Package config loads CentralMCP settings from the environment.
package config

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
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
	// AdminPassword protects the admin UI.
	AdminPassword string
	// OAuthCIMD turns on the client ID metadata document client type. The
	// provider fetches <PublicURL>/oauth/client-metadata.json itself, so
	// that path must be reachable by it.
	OAuthCIMD bool
}

// Load reads the configuration from the environment.
func Load() (*Config, error) {
	return load(os.Getenv)
}

func load(getenv func(string) string) (*Config, error) {
	cfg := &Config{
		Addr:          valueOr(getenv("CENTRALMCP_ADDR"), ":8080"),
		DataDir:       valueOr(getenv("CENTRALMCP_DATA_DIR"), "/data"),
		AdminPassword: getenv("CENTRALMCP_ADMIN_PASSWORD"),
	}

	var errs []error

	if v := strings.TrimSpace(getenv("CENTRALMCP_OAUTH_CIMD")); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			errs = append(errs, fmt.Errorf("CENTRALMCP_OAUTH_CIMD must be true or false, got %q", v))
		}
		cfg.OAuthCIMD = b
	}

	rawURL := valueOr(getenv("CENTRALMCP_PUBLIC_URL"), "http://localhost:8080")
	publicURL, err := url.Parse(strings.TrimRight(rawURL, "/"))
	if err != nil || (publicURL.Scheme != "http" && publicURL.Scheme != "https") || publicURL.Host == "" {
		errs = append(errs, fmt.Errorf("CENTRALMCP_PUBLIC_URL must be an absolute http(s) URL, got %q", rawURL))
	} else {
		cfg.PublicURL = publicURL
	}

	key, err := base64.StdEncoding.DecodeString(getenv("CENTRALMCP_SECRET_KEY"))
	switch {
	case getenv("CENTRALMCP_SECRET_KEY") == "":
		errs = append(errs, errors.New("CENTRALMCP_SECRET_KEY is required (32 random bytes, base64)"))
	case err != nil || len(key) != 32:
		errs = append(errs, errors.New("CENTRALMCP_SECRET_KEY must be 32 bytes encoded as base64"))
	default:
		cfg.SecretKey = key
	}

	if cfg.AdminPassword == "" {
		errs = append(errs, errors.New("CENTRALMCP_ADMIN_PASSWORD is required"))
	}

	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	return cfg, nil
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

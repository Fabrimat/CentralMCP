package gateway

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"
)

var errForbidden = errors.New("tailnet identity refused")

// WhoIs resolves the peer of a connection on the tailnet listener to its
// Tailscale login name and ACL tags. A node owned by a user has a login and
// no tags; a tagged node has tags and no login.
type WhoIs func(ctx context.Context, remoteAddr string) (login string, tags []string, err error)

// tailnetKey is unexported, so only TailnetOnly can put the listener's
// identity settings in a request context. A client cannot forge it.
type tailnetKey struct{}

type tailnetInfo struct {
	who   WhoIs
	hosts func() []string
}

// TailnetOnly marks every request that passes through next as coming from
// the tailnet listener, and lets the gateway identify the caller with who
// when the request carries no Authorization header. Wrap only the handler of
// that listener: on any other listener the gateway never looks at identity.
//
// Identity is ambient authority (a browser on the tailnet sends it without
// being asked), so an identified request must also be a plain API call: not
// cross-site, and addressed to one of hosts (the node's own names and
// addresses, which defeats DNS rebinding). Requests with a Bearer key are not
// subject to these checks.
func TailnetOnly(next http.Handler, who WhoIs, hosts func() []string) http.Handler {
	info := tailnetInfo{who: who, hosts: hosts}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), tailnetKey{}, info)))
	})
}

var crossOrigin = http.NewCrossOriginProtection()

// identityAllowed reports whether r may be authenticated by tailnet identity.
func identityAllowed(r *http.Request, hosts func() []string) bool {
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "none" && site != "same-origin" {
		return false
	}
	if origin := r.Header.Get("Origin"); origin != "" {
		u, err := url.Parse(origin)
		if err != nil || u.Host == "" || !strings.EqualFold(u.Host, r.Host) {
			return false
		}
	}
	if crossOrigin.Check(r) != nil {
		return false
	}
	if hosts == nil {
		return false
	}
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(strings.ToLower(host), "[]")
	for _, allowed := range hosts() {
		if a := strings.TrimSuffix(strings.ToLower(allowed), "."); a != "" && a == host {
			return true
		}
	}
	return false
}

// identityNamespace returns the namespace the tailnet caller of r maps to.
// It is false unless exactly one namespace maps the caller's login or one of
// its tags: no match and several matches are both a denial. Mappings are read
// from the store on every request, so removing one denies at once.
// who is the caller's login, or its tags when it has none, for the call log.
func (g *Gateway) identityNamespace(r *http.Request) (id int64, who string, ok bool, err error) {
	info, _ := r.Context().Value(tailnetKey{}).(tailnetInfo)
	if info.who == nil {
		return 0, "", false, nil
	}
	if !identityAllowed(r, info.hosts) {
		g.log.Info("tailnet identity refused: cross-site request or unexpected host", "host", r.Host)
		return 0, "", false, errForbidden
	}
	login, tags, werr := info.who(r.Context(), r.RemoteAddr)
	if werr != nil {
		g.log.Info("tailnet identity lookup failed", "err", werr)
		return 0, "", false, nil
	}
	var identities []string
	if login = strings.TrimSpace(login); login != "" {
		identities = append(identities, login)
	}
	identities = append(identities, tags...)
	ids, err := g.store.NamespaceIDsByIdentity(r.Context(), identities)
	if err != nil {
		return 0, "", false, err
	}
	if len(ids) != 1 {
		return 0, "", false, nil
	}
	who = login
	if who == "" {
		who = strings.Join(tags, ",")
	}
	if r := []rune(who); len(r) > 128 {
		who = string(r[:128])
	}
	return ids[0], who, true, nil
}

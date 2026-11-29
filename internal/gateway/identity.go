package gateway

import (
	"context"
	"net/http"
	"strings"
)

// WhoIs resolves the peer of a connection on the tailnet listener to its
// Tailscale login name and ACL tags. A node owned by a user has a login and
// no tags; a tagged node has tags and no login.
type WhoIs func(ctx context.Context, remoteAddr string) (login string, tags []string, err error)

// whoIsKey is unexported, so only TailnetOnly can put a resolver in a
// request context. A client cannot forge it.
type whoIsKey struct{}

// TailnetOnly marks every request that passes through next as coming from
// the tailnet listener, and lets the gateway identify the caller with who
// when the request carries no Authorization header. Wrap only the handler of
// that listener: on any other listener the gateway never looks at identity.
func TailnetOnly(next http.Handler, who WhoIs) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), whoIsKey{}, who)))
	})
}

// identityNamespace returns the namespace the tailnet caller of r maps to.
// It is false unless exactly one namespace maps the caller's login or one of
// its tags: no match and several matches are both a denial. Mappings are read
// from the store on every request, so removing one denies at once.
func (g *Gateway) identityNamespace(r *http.Request) (id int64, ok bool, err error) {
	who, _ := r.Context().Value(whoIsKey{}).(WhoIs)
	if who == nil {
		return 0, false, nil
	}
	login, tags, werr := who(r.Context(), r.RemoteAddr)
	if werr != nil {
		g.log.Info("tailnet identity lookup failed", "err", werr)
		return 0, false, nil
	}
	var identities []string
	if login = strings.TrimSpace(login); login != "" {
		identities = append(identities, login)
	}
	identities = append(identities, tags...)
	ids, err := g.store.NamespaceIDsByIdentity(r.Context(), identities)
	if err != nil {
		return 0, false, err
	}
	if len(ids) != 1 {
		return 0, false, nil
	}
	return ids[0], true, nil
}

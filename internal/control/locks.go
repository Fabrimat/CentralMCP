package control

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"github.com/Fabrimat/CentralMCP/internal/store"
)

// Who may change permissions.
//
// A Service is either human (Service.Human, set only by the admin UI for a
// request of a signed-in person) or not: the admin MCP endpoint, config
// apply and every other caller. The zero value is not human, so a new caller
// is refused rather than trusted.
//
// Locked rules, the lock state itself and, when the "permissions are
// human-only" setting is on, every permission change, are refused to a
// Service that is not human. Every refusal is logged at warning level with
// the action and the caller.

// humanOnly reports whether the "permissions are human-only" setting is on.
// A setting that cannot be read counts as on.
func (s *Service) humanOnly(ctx context.Context) bool {
	on, err := s.Store.HumanOnly(ctx)
	return on || err != nil
}

// HumanOnly reports the "permissions are human-only" setting.
func (s *Service) HumanOnly(ctx context.Context) bool { return s.humanOnly(ctx) }

func (s *Service) actor() string {
	switch {
	case s.Human:
		return "admin UI"
	case s.Actor != "":
		return s.Actor
	}
	return "automation"
}

// refuse logs and returns the refusal of a permission change.
func (s *Service) refuse(action, why string) error {
	s.log().Warn("permission change refused", "action", action, "caller", s.actor(), "reason", why)
	return &Error{Kind: KindForbidden, Msg: fmt.Sprintf("Refused: %s. %s Only a person signed in to the admin UI can do this.", action, why)}
}

// needHuman refuses a change a person must make.
func (s *Service) needHuman(action, why string) error {
	if s.Human {
		return nil
	}
	return s.refuse(action, why)
}

// guardPermission refuses a permission change while the human-only
// setting is on.
func (s *Service) guardPermission(ctx context.Context, action string) error {
	if s.Human || !s.humanOnly(ctx) {
		return nil
	}
	return s.refuse(action, "Permissions are set to human-only.")
}

// hasLocks reports whether a server has a locked rule or a locked kind
// switch.
func hasLocks(sv *store.Server) bool { return HasLocks(sv) }

// HasLocks reports whether a server has a locked rule or a locked kind
// switch.
func HasLocks(sv *store.Server) bool {
	if sv.KindLocked {
		return true
	}
	for _, r := range sv.Rules {
		if r.Locked {
			return true
		}
	}
	return false
}

// sameUpstream reduces a URL to the host it reaches, for the locks: lower
// case, without a trailing dot or a default port. Two servers on one host
// are treated as one upstream, since paths, queries and escapes have too
// many spellings to tell upstreams apart safely.
func sameUpstream(raw string) string { return SameUpstream(raw) }

// SameUpstream is sameUpstream, for other packages that guard writes. The
// port is compared as a number and an IP address in its canonical form. Two
// different names for one host (a DNS alias, a proxy) are not detected: the
// human-only setting covers those.
func SameUpstream(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return "unparsed:" + strings.ToLower(strings.TrimSpace(raw))
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if ip, err := netip.ParseAddr(host); err == nil {
		host = ip.Unmap().String()
	}
	scheme := strings.ToLower(u.Scheme)
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil {
			return "unparsed:" + strings.ToLower(strings.TrimSpace(raw))
		}
		if !(scheme == "https" && n == 443) && !(scheme == "http" && n == 80) {
			host += ":" + strconv.Itoa(n)
		}
	}
	return host
}

// lockedTwin returns a server with locks that reaches the same upstream as
// rawURL, other than the server with id except, or nil.
func (s *Service) lockedTwin(ctx context.Context, rawURL string, except int64) (*store.Server, error) {
	all, err := s.Store.ListServers(ctx)
	if err != nil {
		return nil, fromStore(err)
	}
	key := sameUpstream(rawURL)
	for _, sv := range all {
		if sv.ID != except && hasLocks(sv) && sameUpstream(sv.URL) == key {
			return sv, nil
		}
	}
	return nil, nil
}

// anyScopedLock reports whether some locked rule applies to one namespace
// only. Keys, identities and members of any namespace then decide who
// escapes it, so changing them is human-only.
func (s *Service) anyScopedLock(ctx context.Context) (bool, error) {
	all, err := s.Store.ListServers(ctx)
	if err != nil {
		return true, fromStore(err)
	}
	for _, sv := range all {
		for _, r := range sv.Rules {
			if r.Locked && r.NamespaceID != 0 {
				return true, nil
			}
		}
	}
	return false, nil
}

// guardProfiles refuses changes to who can use a namespace (members, keys,
// identities) while permissions are human-only or a locked rule applies to
// one namespace only.
func (s *Service) guardProfiles(ctx context.Context, action string) error {
	if s.Human {
		return nil
	}
	if err := s.guardPermission(ctx, action); err != nil {
		return err
	}
	scoped, err := s.anyScopedLock(ctx)
	if err != nil {
		return err
	}
	if scoped {
		return s.refuse(action, "A locked rule applies to one namespace only, so who uses which namespace is locked too.")
	}
	return nil
}

// guardServerCreate refuses a new server while permissions are human-only,
// or when it reaches the same upstream as a server with locks (it would
// offer the locked tools without the rules).
func (s *Service) guardServerCreate(ctx context.Context, sv *store.Server) error {
	if s.Human {
		return nil
	}
	if err := s.guardPermission(ctx, "adding server "+sv.Name); err != nil {
		return err
	}
	twin, err := s.lockedTwin(ctx, sv.URL, 0)
	if err != nil {
		return err
	}
	if twin != nil {
		return s.refuse("adding server "+sv.Name, fmt.Sprintf("Server %s is on the same host and has locked rules.", twin.Name))
	}
	return nil
}

// connectionChanged reports whether an edit changes what upstream a server
// reaches or how: the tool names its rules match could then mean other
// tools.
func connectionChanged(a, b *store.Server) bool {
	return a.URL != b.URL || a.Transport != b.Transport || a.AuthMode != b.AuthMode ||
		!reflect.DeepEqual(nonEmpty(a.StaticHeaders), nonEmpty(b.StaticHeaders)) ||
		a.OAuthClientID != b.OAuthClientID || a.OAuthScopes != b.OAuthScopes || a.OAuthRedirectURI != b.OAuthRedirectURI ||
		a.OAuthAllowPrivate != b.OAuthAllowPrivate ||
		!reflect.DeepEqual(nonEmpty(a.OAuthAuthorizeParams), nonEmpty(b.OAuthAuthorizeParams))
}

func nonEmpty(m map[string]string) map[string]string {
	if len(m) == 0 {
		return nil
	}
	return m
}

// guardServerUpdate checks an edit of a server against the locks.
func (s *Service) guardServerUpdate(ctx context.Context, existing, updated *store.Server) error {
	if s.Human {
		return nil
	}
	name := existing.Name
	filterChanged := !slices.Equal(existing.ToolsAllow, updated.ToolsAllow) || !slices.Equal(existing.ToolsDeny, updated.ToolsDeny)
	kindChanged := existing.BlockKind != updated.BlockKind || !slices.Equal(existing.KindExcept, updated.KindExcept)
	if filterChanged || kindChanged {
		if err := s.guardPermission(ctx, "changing the tool filter of "+name); err != nil {
			return err
		}
	}
	if kindChanged && existing.KindLocked {
		return s.refuse("changing the kind switch of "+name, "It is locked.")
	}
	if connectionChanged(existing, updated) {
		if hasLocks(existing) {
			return s.refuse("changing the URL, transport, authentication, headers or OAuth client settings of "+name, "The server has locked rules.")
		}
		if err := s.guardPermission(ctx, "changing the URL, transport, authentication mode or headers of "+name); err != nil {
			return err
		}
		if existing.URL != updated.URL {
			twin, err := s.lockedTwin(ctx, updated.URL, existing.ID)
			if err != nil {
				return err
			}
			if twin != nil {
				return s.refuse("pointing "+name+" at another URL", fmt.Sprintf("Server %s is on that host and has locked rules.", twin.Name))
			}
		}
	}
	return nil
}

// SetRuleLocked locks or unlocks a rule. Only a person in the admin UI can.
func (s *Service) SetRuleLocked(ctx context.Context, serverID, ruleID int64, locked bool) error {
	verb := "unlocking"
	if locked {
		verb = "locking"
	}
	if err := s.needHuman(fmt.Sprintf("%s rule %d", verb, ruleID), "Locks are set by hand."); err != nil {
		return err
	}
	r, err := s.Store.GetRule(ctx, ruleID)
	if err != nil {
		return fromStore(err)
	}
	if r.ServerID != serverID {
		return fromStore(store.ErrNotFound)
	}
	if err := s.Store.SetRuleLocked(ctx, ruleID, locked); err != nil {
		return fromStore(err)
	}
	s.log().Info("access rule lock changed", "server_id", serverID, "rule", r.Describe(), "locked", locked)
	return nil
}

// SetKindLocked locks or unlocks a server's kind switch. Only a person in
// the admin UI can.
func (s *Service) SetKindLocked(ctx context.Context, serverID int64, locked bool) error {
	if err := s.needHuman("changing the lock of a kind switch", "Locks are set by hand."); err != nil {
		return err
	}
	if err := s.Store.SetKindLocked(ctx, serverID, locked); err != nil {
		return fromStore(err)
	}
	s.log().Info("kind switch lock changed", "server_id", serverID, "locked", locked)
	return nil
}

// SetHumanOnly switches the "permissions are human-only" setting. Only a
// person in the admin UI can, either way.
func (s *Service) SetHumanOnly(ctx context.Context, on bool) error {
	if err := s.needHuman("changing who may change permissions", "This switch is set by hand."); err != nil {
		return err
	}
	if err := s.Store.SetHumanOnly(ctx, on); err != nil {
		return fromStore(err)
	}
	s.log().Info("permissions human-only setting changed", "on", on)
	return nil
}

// lockedErr maps the store's refusal of a locked row.
func lockedErr(err error) error {
	if errors.Is(err, store.ErrLocked) {
		return &Error{Kind: KindForbidden, Msg: "The rule is locked: unlock it in the admin UI first.", Err: err}
	}
	return fromStore(err)
}

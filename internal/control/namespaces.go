package control

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/Fabrimat/CentralMCP/internal/store"
)

// NamespaceInput describes a change to a namespace. Nil fields keep the
// stored value.
type NamespaceInput struct {
	Slug *string
	Name *string
	// Keep is the "keep listing tools of unavailable servers" flag.
	Keep *bool
	// Lazy is the lazy tools mode flag.
	Lazy *bool
	// Description is served as the MCP instructions of the namespace.
	// Clients that show only the start of it see the first
	// store.DescriptionHeadChars characters.
	Description *string
	// Servers replaces the member list when non-nil (an empty list removes
	// every member).
	Servers *[]int64
}

// CreateNamespace stores a namespace and reloads the gateway. Its members
// are set separately.
func (s *Service) CreateNamespace(ctx context.Context, in NamespaceInput) (*store.Namespace, error) {
	ns := &store.Namespace{KeepUnavailableTools: true}
	applyNamespace(ns, in)
	if in.Servers != nil && len(*in.Servers) > 0 {
		if err := s.guardProfiles(ctx, "creating namespace "+ns.Slug+" with servers"); err != nil {
			return ns, err
		}
	} else if err := s.guardPermission(ctx, "creating namespace "+ns.Slug); err != nil {
		return ns, err
	}
	if err := s.Store.CreateNamespace(ctx, ns); err != nil {
		return ns, fromStore(err)
	}
	if in.Servers != nil {
		if err := s.Store.SetNamespaceServers(ctx, ns.ID, *in.Servers); err != nil {
			// The namespace is stored either way: apply it.
			_ = s.reload(ctx)
			return ns, fromStore(err)
		}
	}
	return ns, s.reload(ctx)
}

func applyNamespace(ns *store.Namespace, in NamespaceInput) {
	if in.Slug != nil {
		ns.Slug = strings.TrimSpace(*in.Slug)
	}
	if in.Name != nil {
		ns.Name = strings.TrimSpace(*in.Name)
	}
	if in.Keep != nil {
		ns.KeepUnavailableTools = *in.Keep
	}
	if in.Lazy != nil {
		ns.LazyTools = *in.Lazy
	}
	if in.Description != nil {
		ns.Description = strings.TrimSpace(strings.ReplaceAll(*in.Description, "\r\n", "\n"))
	}
}

// UpdateNamespace merges in into the stored namespace and reloads the
// gateway once, also when the members could not be set after the rest was
// stored. The returned namespace is the stored one after the change (or as
// it was, when nothing was stored).
func (s *Service) UpdateNamespace(ctx context.Context, id int64, in NamespaceInput) (*store.Namespace, error) {
	ns, err := s.Store.GetNamespace(ctx, id)
	if err != nil {
		return nil, fromStore(err)
	}
	updated := *ns
	applyNamespace(&updated, in)
	if in.Servers != nil {
		if err := s.guardMembers(ctx, ns, *in.Servers); err != nil {
			return ns, err
		}
	}
	if err := s.Store.UpdateNamespace(ctx, &updated); err != nil {
		return ns, fromStore(err)
	}
	var setErr error
	if in.Servers != nil {
		setErr = s.Store.SetNamespaceServers(ctx, ns.ID, *in.Servers)
	}
	reloadErr := s.reload(ctx)
	if setErr != nil {
		return &updated, fromStore(setErr)
	}
	return &updated, reloadErr
}

// DeleteNamespace removes a namespace with its keys.
func (s *Service) DeleteNamespace(ctx context.Context, id int64) error {
	ns, err := s.Store.GetNamespace(ctx, id)
	if err != nil {
		return fromStore(err)
	}
	if err := s.guardPermission(ctx, "deleting namespace "+ns.Slug); err != nil {
		return err
	}
	if !s.Human {
		all, err := s.Store.ListServers(ctx)
		if err != nil {
			return fromStore(err)
		}
		for _, sv := range all {
			for _, r := range sv.Rules {
				if r.Locked && r.NamespaceID == id {
					return s.refuse("deleting namespace "+ns.Slug, "Locked rules apply to it.")
				}
			}
		}
	}
	if err := s.Store.DeleteNamespace(ctx, id); err != nil {
		return fromStore(err)
	}
	return s.reload(ctx)
}

// guardMembers checks a new member list: adding servers to a namespace is
// a profile change (see guardProfiles); removing them only takes access
// away and is always allowed.
func (s *Service) guardMembers(ctx context.Context, ns *store.Namespace, ids []int64) error {
	if s.Human {
		return nil
	}
	current, err := s.Store.ListNamespaceServers(ctx, ns.ID)
	if err != nil {
		return fromStore(err)
	}
	have := map[int64]bool{}
	for _, sv := range current {
		have[sv.ID] = true
	}
	for _, id := range ids {
		if !have[id] {
			return s.guardProfiles(ctx, "adding servers to namespace "+ns.Slug)
		}
	}
	return nil
}

// NamespaceBySlug returns a stored namespace.
func (s *Service) NamespaceBySlug(ctx context.Context, slug string) (*store.Namespace, error) {
	ns, err := s.Store.GetNamespaceBySlug(ctx, slug)
	if err != nil {
		if Is(fromStore(err), KindNotFound) {
			return nil, &Error{Kind: KindNotFound, Msg: fmt.Sprintf("No namespace %q.", slug), Err: err}
		}
		return nil, fromStore(err)
	}
	return ns, nil
}

// CreateAPIKey creates a key for a namespace. The plaintext is returned once
// and cannot be retrieved again. Keys need no gateway reload: they are
// checked against the store per request.
func (s *Service) CreateAPIKey(ctx context.Context, namespaceID int64, name string) (*store.APIKey, string, error) {
	if err := s.guardProfiles(ctx, "creating an API key"); err != nil {
		return nil, "", err
	}
	k, plain, err := s.Store.CreateAPIKey(ctx, namespaceID, strings.TrimSpace(name))
	if err != nil {
		return nil, "", fromStore(err)
	}
	return k, plain, nil
}

// RevokeAPIKey deletes a key, which must belong to the namespace.
func (s *Service) RevokeAPIKey(ctx context.Context, namespaceID, keyID int64) error {
	k, err := s.Store.GetAPIKey(ctx, keyID)
	if err != nil || k.NamespaceID != namespaceID {
		return &Error{Kind: KindNotFound, Msg: "No such key in this namespace.", Err: err}
	}
	if err := s.Store.DeleteAPIKey(ctx, keyID); err != nil && !Is(fromStore(err), KindNotFound) {
		return fromStore(err)
	}
	return nil
}

// AddNamespaceIdentity lets a tailnet identity (a login name or a tag) use
// the namespace without a key, on the tailnet listener. The gateway reads
// the mappings per request, so no reload is needed.
func (s *Service) AddNamespaceIdentity(ctx context.Context, namespaceID int64, identity string) error {
	if err := s.guardProfiles(ctx, "mapping a tailnet identity"); err != nil {
		return err
	}
	return fromStore(s.Store.AddNamespaceIdentity(ctx, namespaceID, identity))
}

// RemoveNamespaceIdentity removes a mapping. Callers identified by it are
// refused from their next request.
func (s *Service) RemoveNamespaceIdentity(ctx context.Context, namespaceID int64, identity string) error {
	if err := s.Store.RemoveNamespaceIdentity(ctx, namespaceID, identity); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return &Error{Kind: KindNotFound, Msg: "That identity is not mapped to this namespace.", Err: err}
		}
		return fromStore(err)
	}
	return nil
}

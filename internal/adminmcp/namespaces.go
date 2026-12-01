package adminmcp

import (
	"context"
	"fmt"
	"strings"

	"github.com/Fabrimat/CentralMCP/internal/control"
	"github.com/Fabrimat/CentralMCP/internal/store"
)

type namespaceInfo struct {
	Slug                 string   `json:"slug"`
	Name                 string   `json:"name"`
	Endpoint             string   `json:"endpoint" jsonschema:"the MCP endpoint (<public URL>/mcp); the namespace API key selects the namespace, /n/<slug>/mcp is an alias"`
	Servers              []string `json:"servers" jsonschema:"names of the member servers"`
	KeepUnavailableTools bool     `json:"keep_unavailable_tools" jsonschema:"keep listing the last known tools of unavailable servers"`
	LazyTools            bool     `json:"lazy_tools" jsonschema:"expose search_tools and call_tool instead of every tool"`
	Description          string   `json:"description" jsonschema:"served to clients as the MCP instructions of the namespace"`
	Keys                 int      `json:"keys" jsonschema:"number of API keys"`
	Identities           []string `json:"identities" jsonschema:"tailnet logins and tags that use the namespace without a key, on the tailnet listener"`
}

type namespacesOut struct {
	Namespaces []namespaceInfo `json:"namespaces"`
}

type namespaceOut struct {
	Namespace namespaceInfo `json:"namespace"`
}

type createNamespaceIn struct {
	Slug                 string  `json:"slug" jsonschema:"URL slug: lowercase letters, digits and single '-'"`
	Name                 string  `json:"name" jsonschema:"display name"`
	KeepUnavailableTools *bool   `json:"keep_unavailable_tools,omitempty" jsonschema:"default true"`
	LazyTools            *bool   `json:"lazy_tools,omitempty" jsonschema:"default false"`
	Description          *string `json:"description,omitempty" jsonschema:"served to clients as the MCP instructions: at most 4096 characters, and the first 512 should be self-contained because some clients show only that much. Sessions that are already open keep the text they got"`
}

type updateNamespaceIn struct {
	Slug                 string  `json:"slug" jsonschema:"the namespace to change"`
	NewSlug              *string `json:"new_slug,omitempty" jsonschema:"change the slug (this changes the endpoint URL)"`
	Name                 *string `json:"name,omitempty"`
	KeepUnavailableTools *bool   `json:"keep_unavailable_tools,omitempty"`
	LazyTools            *bool   `json:"lazy_tools,omitempty"`
	Description          *string `json:"description,omitempty" jsonschema:"the MCP instructions (at most 4096 characters; the first 512 should be self-contained). An empty string removes them. Open sessions keep the old text"`
}

type setNamespaceServersIn struct {
	Slug    string   `json:"slug" jsonschema:"the namespace"`
	Servers []string `json:"servers" jsonschema:"names of the servers that make up the namespace; replaces the current members"`
	Confirm bool     `json:"confirm,omitempty" jsonschema:"must be true to set an empty list, which removes every member"`
}

type deleteNamespaceIn struct {
	Slug    string `json:"slug" jsonschema:"the namespace"`
	Confirm bool   `json:"confirm" jsonschema:"must be true: the endpoint and all its API keys stop working"`
}

type identityIn struct {
	Slug     string `json:"slug" jsonschema:"the namespace"`
	Identity string `json:"identity" jsonschema:"a Tailscale login name (user@example.com) or a tag (tag:example)"`
}

type removeIdentityIn struct {
	Slug     string `json:"slug" jsonschema:"the namespace"`
	Identity string `json:"identity" jsonschema:"the login name or tag to remove"`
	Confirm  bool   `json:"confirm" jsonschema:"must be true: callers identified by it are refused"`
}

type slugIn struct {
	Slug string `json:"slug" jsonschema:"the namespace"`
}

type keyInfo struct {
	ID         int64  `json:"id"`
	Name       string `json:"name"`
	Prefix     string `json:"prefix" jsonschema:"the start of the key, for recognising it"`
	CreatedAt  string `json:"created_at"`
	LastUsedAt string `json:"last_used_at,omitempty"`
}

type keysOut struct {
	Keys []keyInfo `json:"keys"`
}

type createKeyIn struct {
	Slug string `json:"slug" jsonschema:"the namespace the key opens"`
	Name string `json:"name" jsonschema:"a label for the key, for example the client that uses it"`
}

type createKeyOut struct {
	ID     int64  `json:"id"`
	Name   string `json:"name"`
	Prefix string `json:"prefix"`
	Key    string `json:"key" jsonschema:"the full key. It is returned only now and cannot be retrieved again"`
}

type revokeKeyIn struct {
	Slug    string `json:"slug" jsonschema:"the namespace the key belongs to"`
	KeyID   int64  `json:"key_id" jsonschema:"the key ID from list_api_keys"`
	Confirm bool   `json:"confirm" jsonschema:"must be true: clients using the key are refused"`
}

func (h *Handler) namespaceInfo(ctx context.Context, ns *store.Namespace) (namespaceInfo, error) {
	members, err := h.svc.Store.ListNamespaceServers(ctx, ns.ID)
	if err != nil {
		return namespaceInfo{}, err
	}
	keys, err := h.svc.Store.ListAPIKeys(ctx, ns.ID)
	if err != nil {
		return namespaceInfo{}, err
	}
	identities, err := h.svc.Store.ListNamespaceIdentities(ctx, ns.ID)
	if err != nil {
		return namespaceInfo{}, err
	}
	if identities == nil {
		identities = []string{}
	}
	info := namespaceInfo{
		Identities: identities,
		Slug:       ns.Slug, Name: ns.Name, KeepUnavailableTools: ns.KeepUnavailableTools, LazyTools: ns.LazyTools, Description: ns.Description, Keys: len(keys),
		Endpoint: strings.TrimRight(h.opts.PublicURL, "/") + "/mcp",
		Servers:  []string{},
	}
	for _, sv := range members {
		info.Servers = append(info.Servers, sv.Name)
	}
	return info, nil
}

func keyOf(k *store.APIKey) keyInfo {
	return keyInfo{ID: k.ID, Name: k.Name, Prefix: k.Prefix, CreatedAt: stamp(k.CreatedAt), LastUsedAt: stamp(k.LastUsedAt)}
}

func (h *Handler) registerNamespaceTools() {
	tool(h, "list_namespaces",
		"List the namespaces: slug, name, endpoint, member servers and the keep-unavailable-tools flag.",
		true, func(ctx context.Context, _ struct{}) (namespacesOut, string, error) {
			nss, err := h.svc.Store.ListNamespaces(ctx)
			if err != nil {
				return namespacesOut{}, "", err
			}
			out := namespacesOut{Namespaces: []namespaceInfo{}}
			for _, ns := range nss {
				info, err := h.namespaceInfo(ctx, ns)
				if err != nil {
					return namespacesOut{}, "", err
				}
				out.Namespaces = append(out.Namespaces, info)
			}
			return out, fmt.Sprintf("%d namespaces.", len(out.Namespaces)), nil
		})

	tool(h, "create_namespace",
		"Create a namespace, an MCP endpoint that offers the tools of its member servers. Add members with set_namespace_servers and keys with create_api_key.",
		false, func(ctx context.Context, in createNamespaceIn) (namespaceOut, string, error) {
			ns, err := h.svc.CreateNamespace(ctx, control.NamespaceInput{Slug: &in.Slug, Name: &in.Name, Keep: in.KeepUnavailableTools, Lazy: in.LazyTools, Description: in.Description})
			if err != nil {
				return namespaceOut{}, "", err
			}
			info, err := h.namespaceInfo(ctx, ns)
			return namespaceOut{Namespace: info}, "Created namespace " + ns.Slug + ".", err
		})

	tool(h, "update_namespace",
		"Change a namespace. Only the fields you send change. Members are set with set_namespace_servers.",
		false, func(ctx context.Context, in updateNamespaceIn) (namespaceOut, string, error) {
			ns, err := h.svc.NamespaceBySlug(ctx, in.Slug)
			if err != nil {
				return namespaceOut{}, "", err
			}
			updated, err := h.svc.UpdateNamespace(ctx, ns.ID, control.NamespaceInput{Slug: in.NewSlug, Name: in.Name, Keep: in.KeepUnavailableTools, Lazy: in.LazyTools, Description: in.Description})
			if err != nil {
				return namespaceOut{}, "", err
			}
			info, err := h.namespaceInfo(ctx, updated)
			return namespaceOut{Namespace: info}, "Updated namespace " + updated.Slug + ".", err
		})

	tool(h, "set_namespace_servers",
		"Replace the member servers of a namespace. An empty list needs confirm=true.",
		false, func(ctx context.Context, in setNamespaceServersIn) (namespaceOut, string, error) {
			ns, err := h.svc.NamespaceBySlug(ctx, in.Slug)
			if err != nil {
				return namespaceOut{}, "", err
			}
			if len(in.Servers) == 0 && !in.Confirm {
				return namespaceOut{}, "", invalid("Nothing was changed: an empty list removes every member, confirm must be true.")
			}
			ids, err := h.svc.ServerIDs(ctx, in.Servers)
			if err != nil {
				return namespaceOut{}, "", err
			}
			updated, err := h.svc.UpdateNamespace(ctx, ns.ID, control.NamespaceInput{Servers: &ids})
			if err != nil {
				return namespaceOut{}, "", err
			}
			info, err := h.namespaceInfo(ctx, updated)
			return namespaceOut{Namespace: info}, fmt.Sprintf("%s now has %d servers.", updated.Slug, len(info.Servers)), err
		})

	tool(h, "delete_namespace",
		"Delete a namespace and all its API keys. Irreversible: confirm must be true.",
		false, func(ctx context.Context, in deleteNamespaceIn) (ack, string, error) {
			ns, err := h.svc.NamespaceBySlug(ctx, in.Slug)
			if err != nil {
				return ack{}, "", err
			}
			if !in.Confirm {
				return ack{}, "", invalid("Nothing was deleted: confirm must be true.")
			}
			if err := h.svc.DeleteNamespace(ctx, ns.ID); err != nil {
				return ack{}, "", err
			}
			return ack{OK: true, Message: "Deleted."}, "Deleted namespace " + ns.Slug + ".", nil
		})

	tool(h, "list_api_keys",
		"List the API keys of a namespace: ID, name, prefix, creation and last use. The keys themselves cannot be retrieved.",
		true, func(ctx context.Context, in slugIn) (keysOut, string, error) {
			ns, err := h.svc.NamespaceBySlug(ctx, in.Slug)
			if err != nil {
				return keysOut{}, "", err
			}
			keys, err := h.svc.Store.ListAPIKeys(ctx, ns.ID)
			if err != nil {
				return keysOut{}, "", err
			}
			out := keysOut{Keys: []keyInfo{}}
			for _, k := range keys {
				out.Keys = append(out.Keys, keyOf(k))
			}
			return out, fmt.Sprintf("%d keys.", len(out.Keys)), nil
		})

	tool(h, "create_api_key",
		"Create an API key for a namespace. The full key is in the answer once and cannot be retrieved again: hand it to whoever configures the client and do not store it elsewhere.",
		false, func(ctx context.Context, in createKeyIn) (createKeyOut, string, error) {
			ns, err := h.svc.NamespaceBySlug(ctx, in.Slug)
			if err != nil {
				return createKeyOut{}, "", err
			}
			k, plain, err := h.svc.CreateAPIKey(ctx, ns.ID, in.Name)
			if err != nil {
				return createKeyOut{}, "", err
			}
			return createKeyOut{ID: k.ID, Name: k.Name, Prefix: k.Prefix, Key: plain},
				fmt.Sprintf("Created key %s for %s. It is shown only now: %s", k.Prefix, ns.Slug, plain), nil
		})

	tool(h, "revoke_api_key",
		"Revoke an API key of a namespace. Clients using it are refused from their next request. Irreversible: confirm must be true.",
		false, func(ctx context.Context, in revokeKeyIn) (ack, string, error) {
			ns, err := h.svc.NamespaceBySlug(ctx, in.Slug)
			if err != nil {
				return ack{}, "", err
			}
			if !in.Confirm {
				return ack{}, "", invalid("Nothing was revoked: confirm must be true.")
			}
			if err := h.svc.RevokeAPIKey(ctx, ns.ID, in.KeyID); err != nil {
				return ack{}, "", err
			}
			return ack{OK: true, Message: "Revoked."}, fmt.Sprintf("Revoked key %d.", in.KeyID), nil
		})

	tool(h, "add_namespace_identity",
		"Let a tailnet identity (a Tailscale login name such as user@example.com, or a tag such as tag:example) use a namespace without an API key. Only honoured on the tailnet listener, and only when exactly one namespace maps the caller. A key sent with the request always wins.",
		false, func(ctx context.Context, in identityIn) (namespaceOut, string, error) {
			ns, err := h.svc.NamespaceBySlug(ctx, in.Slug)
			if err != nil {
				return namespaceOut{}, "", err
			}
			if err := h.svc.AddNamespaceIdentity(ctx, ns.ID, in.Identity); err != nil {
				return namespaceOut{}, "", err
			}
			info, err := h.namespaceInfo(ctx, ns)
			return namespaceOut{Namespace: info}, "Mapped the identity to " + ns.Slug + ".", err
		})

	tool(h, "remove_namespace_identity",
		"Remove a tailnet identity from a namespace. Callers identified by it are refused from their next request. Irreversible: confirm must be true.",
		false, func(ctx context.Context, in removeIdentityIn) (namespaceOut, string, error) {
			ns, err := h.svc.NamespaceBySlug(ctx, in.Slug)
			if err != nil {
				return namespaceOut{}, "", err
			}
			if !in.Confirm {
				return namespaceOut{}, "", invalid("Nothing was removed: confirm must be true.")
			}
			if err := h.svc.RemoveNamespaceIdentity(ctx, ns.ID, in.Identity); err != nil {
				return namespaceOut{}, "", err
			}
			info, err := h.namespaceInfo(ctx, ns)
			return namespaceOut{Namespace: info}, "Removed the identity from " + ns.Slug + ".", err
		})
}

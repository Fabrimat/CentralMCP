package upstream

import (
	"context"
	"encoding/json"
	"fmt"
	"iter"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Catalog is what a server offers besides its tools.
type Catalog struct {
	Prompts   []*mcp.Prompt
	Resources []*mcp.Resource
	Templates []*mcp.ResourceTemplate
}

// listCatalog loads prompts, resources and resource templates, each only
// when the server advertises the capability. A server answering a list
// with an error keeps what prev had for that list (nothing on a first
// connect), so a transient error during a refresh does not make prompts or
// resources disappear; only a transport failure is an error.
func (u *upstream) listCatalog(cs *mcp.ClientSession, prev Catalog) (Catalog, error) {
	var c Catalog
	caps := &mcp.ServerCapabilities{}
	if res := cs.InitializeResult(); res != nil && res.Capabilities != nil {
		caps = res.Capabilities
	}
	ctx, cancel := context.WithTimeout(u.ctx, u.pool.opts.ConnectTimeout)
	defer cancel()

	// failed reports whether a list failed. It returns an error only for a
	// transport failure; any other error is logged and the list kept.
	failed := func(what string, err error) (bool, error) {
		if err == nil {
			return false, nil
		}
		if isTransportError(ctx, err) {
			return true, u.classify(fmt.Errorf("%s: %w", what, err))
		}
		u.pool.log.Debug("upstream list failed", "server", u.cfg.Name, "list", what, "err", redactURLs(err.Error()))
		return true, nil
	}
	if caps.Prompts != nil {
		out, err := collect(cs.Prompts(ctx, nil))
		if bad, err := failed("prompts/list", err); err != nil {
			return c, err
		} else if bad {
			out = prev.Prompts
		}
		c.Prompts = out
	}
	if caps.Resources != nil {
		out, err := collect(cs.Resources(ctx, nil))
		if bad, err := failed("resources/list", err); err != nil {
			return c, err
		} else if bad {
			out = prev.Resources
		}
		c.Resources = out

		tout, err := collect(cs.ResourceTemplates(ctx, nil))
		if bad, err := failed("resources/templates/list", err); err != nil {
			return c, err
		} else if bad {
			tout = prev.Templates
		}
		c.Templates = tout
	}
	return c, nil
}

// collect gathers a paginated list, stopping at the first error.
func collect[T any](seq iter.Seq2[T, error]) ([]T, error) {
	var out []T
	for v, err := range seq {
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}

func sameJSON(a, b any) bool {
	ja, errA := json.Marshal(a)
	jb, errB := json.Marshal(b)
	return errA == nil && errB == nil && string(ja) == string(jb)
}

package upstream

import (
	"context"
	"encoding/json"
	"fmt"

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
// with an error simply has none; only a transport failure is an error.
func (u *upstream) listCatalog(cs *mcp.ClientSession) (Catalog, error) {
	var c Catalog
	caps := &mcp.ServerCapabilities{}
	if res := cs.InitializeResult(); res != nil && res.Capabilities != nil {
		caps = res.Capabilities
	}
	ctx, cancel := context.WithTimeout(u.ctx, u.pool.opts.ConnectTimeout)
	defer cancel()

	keep := func(what string, err error) error {
		if err == nil || !isTransportError(ctx, err) {
			if err != nil {
				u.pool.log.Debug("upstream list failed", "server", u.cfg.Name, "list", what, "err", redactURLs(err.Error()))
			}
			return nil
		}
		return u.classify(fmt.Errorf("%s: %w", what, err))
	}
	if caps.Prompts != nil {
		var out []*mcp.Prompt
		var err error
		for p, e := range cs.Prompts(ctx, nil) {
			if e != nil {
				err, out = e, nil
				break
			}
			out = append(out, p)
		}
		if err := keep("prompts/list", err); err != nil {
			return c, err
		}
		c.Prompts = out
	}
	if caps.Resources != nil {
		var out []*mcp.Resource
		var err error
		for r, e := range cs.Resources(ctx, nil) {
			if e != nil {
				err, out = e, nil
				break
			}
			out = append(out, r)
		}
		if err := keep("resources/list", err); err != nil {
			return c, err
		}
		c.Resources = out

		var tout []*mcp.ResourceTemplate
		err = nil
		for t, e := range cs.ResourceTemplates(ctx, nil) {
			if e != nil {
				err, tout = e, nil
				break
			}
			tout = append(tout, t)
		}
		if err := keep("resources/templates/list", err); err != nil {
			return c, err
		}
		c.Templates = tout
	}
	return c, nil
}

func sameJSON(a, b any) bool {
	ja, errA := json.Marshal(a)
	jb, errB := json.Marshal(b)
	return errA == nil && errB == nil && string(ja) == string(jb)
}

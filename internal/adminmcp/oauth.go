package adminmcp

import (
	"context"
	"strings"
)

type startOAuthOut struct {
	AuthURL          string `json:"auth_url" jsonschema:"the provider link a person must open and approve within 10 minutes"`
	ManualCompletion bool   `json:"manual_completion" jsonschema:"true: the provider redirects to a loopback address, so the person must paste the final address back with complete_oauth_manual"`
}

type disconnectOAuthIn struct {
	Name    string `json:"name" jsonschema:"the server name"`
	Confirm bool   `json:"confirm" jsonschema:"must be true: the stored tokens are removed and the server needs a new authorization"`
}

type completeOAuthIn struct {
	Name        string `json:"name" jsonschema:"the server name"`
	RedirectURL string `json:"redirect_url" jsonschema:"the full address the browser ended up on after approving (it carries the authorization code)"`
}

func (h *Handler) registerOAuthTools() {
	tool(h, "start_oauth",
		"Begin an OAuth authorization for an oauth server and return the provider link. Hand the link to a person to open; the link comes from the provider's metadata, so check its host is the provider you expect. Tokens are only stored once the person approves."+untrustedNote,
		false, func(ctx context.Context, in nameIn) (startOAuthOut, string, error) {
			sv, err := h.svc.ServerByName(ctx, in.Name)
			if err != nil {
				return startOAuthOut{}, "", err
			}
			res, err := h.svc.OAuthStart(ctx, sv.ID)
			if err != nil {
				return startOAuthOut{}, "", err
			}
			text := sv.Name + ": authorization started."
			if res.ManualCompletion {
				text += " After approving, paste the final address into complete_oauth_manual."
			}
			return startOAuthOut{AuthURL: res.AuthURL, ManualCompletion: res.ManualCompletion}, text, nil
		})

	tool(h, "complete_oauth_manual",
		"Finish an authorization that redirects to a loopback address, from the address the browser ended up on. The address is used once and never repeated in any answer."+untrustedNote,
		false, func(ctx context.Context, in completeOAuthIn) (ack, string, error) {
			sv, err := h.svc.ServerByName(ctx, in.Name)
			if err != nil {
				return ack{}, "", err
			}
			if strings.TrimSpace(in.RedirectURL) == "" {
				return ack{}, "", invalid("redirect_url is required.")
			}
			if err := h.svc.OAuthCompleteManual(ctx, sv.ID, in.RedirectURL); err != nil {
				return ack{}, "", err
			}
			return ack{OK: true, Message: "Authorization completed."}, sv.Name + ": authorization completed.", nil
		})

	tool(h, "disconnect_oauth",
		"Remove the stored OAuth tokens and pending authorizations of a server. The server then needs a new authorization. confirm must be true.",
		false, func(ctx context.Context, in disconnectOAuthIn) (ack, string, error) {
			sv, err := h.svc.ServerByName(ctx, in.Name)
			if err != nil {
				return ack{}, "", err
			}
			if !in.Confirm {
				return ack{}, "", invalid("Nothing was changed: confirm must be true.")
			}
			if err := h.svc.OAuthDisconnect(ctx, sv.ID); err != nil {
				return ack{}, "", err
			}
			return ack{OK: true, Message: "Disconnected."}, sv.Name + ": disconnected.", nil
		})
}

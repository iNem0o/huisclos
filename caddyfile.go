package accessguard

import (
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/iNem0o/huisclos/internal/state"
)

// UnmarshalCaddyfile parses this intentionally small stage-0 configuration:
//
//	access_guard {
//	    public_paths /healthz /public
//	    permission demo read /documents
//	}
//
// Public paths are optional; omitting them denies every request. Unknown or
// repeated options fail validation. Use an explicit route block to place the
// WAF before the guard and the reverse proxy after it.
func (m *Middleware) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	for d.Next() {
		if d.NextArg() {
			return d.ArgErr()
		}
		seenPublicPaths, seenPermission := false, false
		for d.NextBlock(0) {
			switch d.Val() {
			case "accept_tokens":
				if m.AcceptTokens || d.NextArg() {
					return d.Err("accept_tokens takes no argument and may only be declared once")
				}
				m.AcceptTokens = true
				if d.NextBlock(1) {
					return d.Err("accept_tokens does not accept a block")
				}
			case "accept_client_certs":
				if m.AcceptClientCerts || d.NextArg() {
					return d.Err("accept_client_certs takes no argument and may only be declared once")
				}
				m.AcceptClientCerts = true
				if d.NextBlock(1) {
					return d.Err("accept_client_certs does not accept a block")
				}
			case "accept_webhooks":
				if m.AcceptWebhooks || d.NextArg() {
					return d.Err("accept_webhooks takes no argument and may only be declared once")
				}
				m.AcceptWebhooks = true
				if d.NextBlock(1) {
					return d.Err("accept_webhooks does not accept a block")
				}
			case "permission":
				if seenPermission {
					return d.Err("permission may only be declared once")
				}
				seenPermission = true
				args := d.RemainingArgs()
				if len(args) != 3 {
					return d.Err("permission requires exactly: <service> <action> <resource>")
				}
				m.Permission = &state.Permission{Service: args[0], Action: args[1], Resource: args[2]}
				if d.NextBlock(1) {
					return d.Err("permission does not accept a block")
				}
			case "public_paths":
				if seenPublicPaths {
					return d.Err("public_paths may only be declared once")
				}
				seenPublicPaths = true
				m.PublicPaths = d.RemainingArgs()
				if len(m.PublicPaths) == 0 {
					return d.ArgErr()
				}
				if d.NextBlock(1) {
					return d.Err("public_paths does not accept a block")
				}
			default:
				return d.Errf("unknown access_guard option %q", d.Val())
			}
		}
	}
	return m.Validate()
}

func parseCaddyfile(h httpcaddyfile.Helper) (caddyhttp.MiddlewareHandler, error) {
	m := new(Middleware)
	if err := m.UnmarshalCaddyfile(h.Dispenser); err != nil {
		return nil, err
	}
	return m, nil
}

var _ caddyfile.Unmarshaler = (*Middleware)(nil)

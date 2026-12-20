package accessguard

import (
	"encoding/json"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
)

// UnmarshalCaddyfile parses the access_control global option:
//
//	access_control {
//	    database /var/lib/caddy-access/state/access.db
//	    admin_socket /var/lib/caddy-access/run/admin.sock
//	    rp_id example.com
//	    rp_display_name "Example"
//	    rp_origins https://auth.example.com
//	    invitation_ttl 24h
//	    webhook_key_file /var/lib/caddy-access/keys/webhook.key
//	    client_ca huisclos_clients
//	    brand_dir /etc/huisclos/brand
//	}
//
// No secret, TCP listener, automatic initialization or migration is configured
// through this option. Both parent directories must already be private.
func (a *App) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	seen := make(map[string]bool)
	for d.Next() {
		if d.NextArg() {
			return d.ArgErr()
		}
		for d.NextBlock(0) {
			option := d.Val()
			if seen[option] {
				return d.Errf("access_control option %q may only be declared once", option)
			}
			seen[option] = true
			values := d.RemainingArgs()
			if option != "rp_origins" && len(values) != 1 {
				return d.ArgErr()
			}
			switch option {
			case "database":
				a.Database = values[0]
			case "admin_socket":
				a.AdminSocket = values[0]
			case "rp_id":
				a.RPID = values[0]
			case "rp_display_name":
				a.RPDisplayName = values[0]
			case "rp_origins":
				if len(values) == 0 {
					return d.ArgErr()
				}
				a.RPOrigins = values
			case "webhook_key_file":
				a.WebhookKeyFile = values[0]
			case "client_ca":
				a.ClientCA = values[0]
			case "brand_dir":
				a.BrandDir = values[0]
			case "invitation_ttl":
				ttl, err := caddy.ParseDuration(values[0])
				if err != nil {
					return d.Errf("invalid invitation_ttl: %v", err)
				}
				a.InvitationTTL = caddy.Duration(ttl)
			default:
				return d.Errf("unknown access_control option %q", option)
			}
			if d.NextBlock(1) {
				return d.Err("access_control options do not accept blocks")
			}
		}
	}
	return a.Validate()
}

func parseAccessControl(d *caddyfile.Dispenser, previous any) (any, error) {
	if previous != nil {
		return nil, d.Err("access_control may only be declared once")
	}
	app := new(App)
	if err := app.UnmarshalCaddyfile(d); err != nil {
		return nil, err
	}
	value, err := json.Marshal(app)
	if err != nil {
		return nil, err
	}
	return httpcaddyfile.App{Name: "access_control", Value: value}, nil
}

var _ caddyfile.Unmarshaler = (*App)(nil)

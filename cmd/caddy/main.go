// Command caddy assembles the standard Caddy modules, the official Coraza
// connector and this repository's access gate into one reproducible binary.
package main

import (
	_ "time/tzdata"

	caddycmd "github.com/caddyserver/caddy/v2/cmd"
	_ "github.com/caddyserver/caddy/v2/modules/standard"
	_ "github.com/corazawaf/coraza-caddy/v2"
	_ "github.com/iNem0o/huisclos"
)

func main() {
	caddycmd.Main()
}

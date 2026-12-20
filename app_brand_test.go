package accessguard

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
)

const brandRP = "\n rp_id example.test\n rp_display_name Example\n rp_origins https://auth.example.test\n"

func TestAccessControlBrandDirCaddyfile(t *testing.T) {
	var a App
	input := "access_control {\n database /private/state.db\n admin_socket /private/admin.sock" + brandRP + " brand_dir /etc/huisclos/brand\n}"
	if err := a.UnmarshalCaddyfile(caddyfile.NewTestDispenser(input)); err != nil || a.BrandDir != "/etc/huisclos/brand" {
		t.Fatalf("brand_dir not parsed: %q %v", a.BrandDir, err)
	}
	for _, invalid := range []string{
		"access_control {\n database /private/state.db\n admin_socket /private/admin.sock\n brand_dir /etc/huisclos/brand\n}",
		"access_control {\n database /private/state.db\n admin_socket /private/admin.sock" + brandRP + " brand_dir brand\n}",
		"access_control {\n database /private/state.db\n admin_socket /private/admin.sock" + brandRP + " brand_dir /etc/../brand\n}",
		"access_control {\n database /private/state.db\n admin_socket /private/admin.sock" + brandRP + " brand_dir /\n}",
		"access_control {\n database /private/state.db\n admin_socket /private/admin.sock" + brandRP + " brand_dir /a /b\n}",
	} {
		var candidate App
		if err := candidate.UnmarshalCaddyfile(caddyfile.NewTestDispenser(invalid)); err == nil {
			t.Errorf("accepted invalid brand_dir: %s", invalid)
		}
	}
}

func exampleBrandDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.Abs(filepath.Join("examples", "brand"))
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestAccessControlInvalidBrandFailsProvisioning(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "brand.json"), []byte(`{"schema":1,"name":"X","tokens":{"light":{"accent":"red;}*{x:url(//e)"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	for brandDir, want := range map[string]string{dir: "tokens.light.accent", filepath.Join(dir, "absent"): "open brand_dir"} {
		a := &App{Database: "/private/state.db", AdminSocket: "/private/admin.sock", RPID: "example.test",
			RPDisplayName: "Example", RPOrigins: []string{"https://auth.example.test"}, BrandDir: brandDir}
		if err := a.Provision(caddy.Context{}); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: provisioning error %v, want %q", brandDir, err, want)
		}
	}
	unprovisioned := &App{Database: "/private/state.db", AdminSocket: "/private/admin.sock", RPID: "example.test",
		RPDisplayName: "Example", RPOrigins: []string{"https://auth.example.test"}, BrandDir: dir}
	if err := unprovisioned.Start(); err == nil || !strings.Contains(err.Error(), "not provisioned") {
		t.Fatalf("an unprovisioned brand started: %v", err)
	}
}

func TestAccessControlBrandFollowsReloads(t *testing.T) {
	first := initializedApp(t)
	first.RPID, first.RPDisplayName, first.RPOrigins = "example.test", "Example", []string{"https://auth.example.test"}
	if err := first.Provision(caddy.Context{}); err != nil {
		t.Fatal(err)
	}
	if err := first.Start(); err != nil {
		t.Fatal(err)
	}
	if name := first.portalService().Brand().Name(); name != "huisclos" {
		t.Fatalf("default brand expected, got %q", name)
	}
	branded := &App{Database: first.Database, AdminSocket: first.AdminSocket, RPID: first.RPID,
		RPDisplayName: first.RPDisplayName, RPOrigins: first.RPOrigins, BrandDir: exampleBrandDir(t)}
	if err := branded.Provision(caddy.Context{}); err != nil {
		t.Fatal(err)
	}
	if err := branded.Start(); err != nil {
		t.Fatalf("a brand change was refused on reload: %v", err)
	}
	if name := first.portalService().Brand().Name(); name != "Atelier Nord — accès" {
		t.Fatalf("the reload did not switch the brand: %q", name)
	}
	if err := branded.Stop(); err != nil {
		t.Fatal(err)
	}
}

func TestAccessControlBrandNameDefaultsToRelyingParty(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "brand.json"), []byte(`{"schema":1,"tokens":{"light":{"accent":"#0B5563"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	a := &App{Database: "/private/state.db", AdminSocket: "/private/admin.sock", RPID: "example.test",
		RPDisplayName: "Portail Exemple", RPOrigins: []string{"https://auth.example.test"}, BrandDir: dir}
	if err := a.Provision(caddy.Context{}); err != nil {
		t.Fatal(err)
	}
	if a.brand.Name() != "Portail Exemple" {
		t.Fatalf("brand name %q, want the relying party display name", a.brand.Name())
	}
}

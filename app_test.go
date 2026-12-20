package accessguard

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/iNem0o/huisclos/internal/state"
)

func initializedApp(t *testing.T) *App {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	a := &App{Database: filepath.Join(dir, "state.db"), AdminSocket: filepath.Join(dir, "admin.sock")}
	if err := state.Initialize(context.Background(), a.Database); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := a.Stop(); err != nil {
			t.Error(err)
		}
	})
	return a
}

func TestAccessControlValidationHasNoSideEffects(t *testing.T) {
	dir := t.TempDir()
	a := &App{Database: filepath.Join(dir, "absent", "state.db"), AdminSocket: filepath.Join(dir, "absent", "admin.sock")}
	if err := a.Provision(caddy.Context{}); err != nil {
		t.Fatal(err)
	}
	if err := a.Validate(); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 0 {
		t.Fatalf("provision/validate changed filesystem: %v, %v", entries, err)
	}
	if err := a.Start(); err == nil {
		t.Fatal("Start silently initialized a missing database")
	}
	if err := a.Stop(); err != nil {
		t.Fatal(err)
	}
}

func TestAccessControlSharesResourcesDuringReload(t *testing.T) {
	first := initializedApp(t)
	if err := first.Start(); err != nil {
		t.Fatal(err)
	}
	user, err := first.runtime.store.Bootstrap(context.Background(), state.Actor{UID: uint32(os.Geteuid())},
		state.UserInput{Username: "operator", DisplayName: "Local operator"})
	if err != nil {
		t.Fatal(err)
	}
	next := &App{Database: first.Database, AdminSocket: first.AdminSocket}
	defer next.Stop()
	if err := next.Start(); err != nil {
		t.Fatal(err)
	}
	if first.runtime != next.runtime {
		t.Fatal("reload acquired two owners")
	}
	if err := first.Stop(); err != nil {
		t.Fatal(err)
	}
	if err := first.Cleanup(); err != nil {
		t.Fatal(err)
	}
	got, err := next.runtime.store.GetUser(context.Background(), user.ID)
	if err != nil || got.ID != user.ID || got.State != state.PreAuth {
		t.Fatalf("previous generation stopped live resources: %v, %v", got, err)
	}
	if _, err := state.Open(first.Database); !errors.Is(err, state.ErrLocked) {
		t.Fatalf("live instance lost its OS lock: %v", err)
	}
	if err := next.Stop(); err != nil {
		t.Fatal(err)
	}
	store, err := state.Open(first.Database)
	if err != nil {
		t.Fatalf("final owner did not release the database: %v", err)
	}
	defer store.Close()
	if _, err := os.Lstat(first.AdminSocket); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("final owner left its socket: %v", err)
	}
}

func TestAccessControlRejectsStateSwitchDuringReload(t *testing.T) {
	first := initializedApp(t)
	if err := first.Start(); err != nil {
		t.Fatal(err)
	}
	for _, candidate := range []*App{
		{Database: first.Database, AdminSocket: first.AdminSocket + ".new"},
		{Database: first.Database + ".new", AdminSocket: first.AdminSocket},
	} {
		if err := candidate.Start(); err == nil {
			candidate.Stop()
			t.Fatal("changed state configuration accepted while old generation is live")
		}
		if err := candidate.Cleanup(); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := first.runtime.store.Info(context.Background()); err != nil {
		t.Fatalf("failed reload damaged previous generation: %v", err)
	}
}

func TestAccessControlRejectsRelyingPartyChangeDuringReload(t *testing.T) {
	first := initializedApp(t)
	first.RPID, first.RPDisplayName, first.RPOrigins = "example.test", "Example", []string{"https://auth.example.test"}
	if err := first.Start(); err != nil {
		t.Fatal(err)
	}
	changed := &App{Database: first.Database, AdminSocket: first.AdminSocket,
		RPID: "example.test", RPDisplayName: "Example", RPOrigins: []string{"https://other.example.test"}}
	if err := changed.Start(); err == nil {
		changed.Stop()
		t.Fatal("relying party changed during reload")
	}
	same := &App{Database: first.Database, AdminSocket: first.AdminSocket,
		RPID: "example.test", RPDisplayName: "Example", RPOrigins: []string{"https://auth.example.test"}}
	if err := same.Start(); err != nil {
		t.Fatalf("identical relying party refused on reload: %v", err)
	}
	if err := same.Stop(); err != nil {
		t.Fatal(err)
	}
}

func TestAccessControlRefusesAnotherDomainForBoundState(t *testing.T) {
	first := initializedApp(t)
	first.RPID, first.RPDisplayName, first.RPOrigins = "example.test", "Example", []string{"https://auth.example.test"}
	if err := first.Start(); err != nil {
		t.Fatal(err)
	}
	if err := first.Stop(); err != nil {
		t.Fatal(err)
	}
	moved := &App{Database: first.Database, AdminSocket: first.AdminSocket,
		RPID: "elsewhere.test", RPDisplayName: "Example", RPOrigins: []string{"https://auth.elsewhere.test"}}
	err := moved.Start()
	if err == nil {
		moved.Stop()
		t.Fatal("state bound to example.test started for elsewhere.test")
	}
	if !errors.Is(err, state.ErrRelyingPartyMismatch) {
		t.Fatalf("unexpected refusal: %v", err)
	}
	// The refused start released the database: the original domain starts again.
	if err := first.Start(); err != nil {
		t.Fatalf("original domain refused after a rejected start: %v", err)
	}
}

func TestAccessControlFailedListenerReleasesDatabase(t *testing.T) {
	a := initializedApp(t)
	if err := os.WriteFile(a.AdminSocket, []byte("foreign file"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := a.Start(); err == nil {
		t.Fatal("replaced existing listener path")
	}
	value, err := os.ReadFile(a.AdminSocket)
	if err != nil || string(value) != "foreign file" {
		t.Fatalf("failed start removed someone else's file: %v", err)
	}
	store, err := state.Open(a.Database)
	if err != nil {
		t.Fatalf("failed start leaked database owner: %v", err)
	}
	defer store.Close()
}

func TestAccessControlConcurrentGenerations(t *testing.T) {
	anchor := initializedApp(t)
	if err := anchor.Start(); err != nil {
		t.Fatal(err)
	}
	var group sync.WaitGroup
	for range 12 {
		group.Add(1)
		go func() {
			defer group.Done()
			app := &App{Database: anchor.Database, AdminSocket: anchor.AdminSocket}
			if err := app.Start(); err != nil {
				t.Error(err)
				return
			}
			if _, err := app.runtime.store.Info(context.Background()); err != nil {
				t.Error(err)
			}
			if err := app.Stop(); err != nil {
				t.Error(err)
			}
		}()
	}
	group.Wait()
	if anchor.runtime.refs != 1 {
		t.Fatalf("generation references leaked: %d", anchor.runtime.refs)
	}
}

func TestAccessControlCaddyfile(t *testing.T) {
	valid := "access_control {\n database /private/state.db\n admin_socket /private/run/admin.sock\n}"
	var a App
	if err := a.UnmarshalCaddyfile(caddyfile.NewTestDispenser(valid)); err != nil {
		t.Fatal(err)
	}
	if a.Database != "/private/state.db" || a.AdminSocket != "/private/run/admin.sock" {
		t.Fatalf("unexpected parsed options: %s, %s", a.Database, a.AdminSocket)
	}
	withRP := "access_control {\n database /private/state.db\n admin_socket /private/run/admin.sock\n rp_id example.test\n rp_display_name \"Example Portal\"\n rp_origins https://auth.example.test https://example.test\n invitation_ttl 2h\n}"
	var rp App
	if err := rp.UnmarshalCaddyfile(caddyfile.NewTestDispenser(withRP)); err != nil {
		t.Fatal(err)
	}
	if rp.RPID != "example.test" || rp.RPDisplayName != "Example Portal" || len(rp.RPOrigins) != 2 || time.Duration(rp.InvitationTTL) != 2*time.Hour {
		t.Fatalf("unexpected relying party options: %q %q %v %v", rp.RPID, rp.RPDisplayName, rp.RPOrigins, rp.InvitationTTL)
	}
	var withCA App
	if err := withCA.UnmarshalCaddyfile(caddyfile.NewTestDispenser("access_control {\n database /private/state.db\n admin_socket /private/admin.sock\n client_ca huisclos_clients\n}")); err != nil || withCA.ClientCA != "huisclos_clients" {
		t.Fatalf("client_ca not parsed: %q %v", withCA.ClientCA, err)
	}
	for _, invalid := range []string{
		"access_control {\n database /private/state.db\n admin_socket /private/admin.sock\n rp_id example.test\n}",
		"access_control {\n database /private/state.db\n admin_socket /private/admin.sock\n rp_id example.test\n rp_display_name X\n rp_origins http://example.test\n}",
		"access_control {\n database /private/state.db\n admin_socket /private/admin.sock\n rp_id example.test\n rp_display_name X\n rp_origins\n}",
		"access_control {\n database /private/state.db\n admin_socket /private/admin.sock\n rp_id example.test\n rp_display_name X\n rp_origins https://example.test\n invitation_ttl forever\n}",
		"access_control {\n database /private/state.db\n admin_socket /private/admin.sock\n rp_id a b\n}",
	} {
		var candidate App
		if err := candidate.UnmarshalCaddyfile(caddyfile.NewTestDispenser(invalid)); err == nil {
			t.Errorf("accepted invalid relying party configuration: %s", invalid)
		}
	}
	for _, invalid := range []string{
		"access_control",
		"access_control extra {\n database /private/state.db\n admin_socket /private/admin.sock\n}",
		"access_control {\n database relative.db\n admin_socket /private/admin.sock\n}",
		"access_control {\n database /private/../state.db\n admin_socket /private/admin.sock\n}",
		"access_control {\n database /private/state.db\n admin_socket /private/state.db\n}",
		"access_control {\n database /private/state.db\n admin_socket /private/state.db-wal\n}",
		"access_control {\n database /private/state.db\n database /private/other.db\n admin_socket /private/admin.sock\n}",
		"access_control {\n database /private/state.db\n admin_socket /private/admin.sock\n auto_migrate true\n}",
		"access_control {\n database /private/state.db\n admin_socket /private/admin.sock\n client_ca Clients\n}",
		"access_control {\n database /private/state.db\n admin_socket /private/admin.sock\n client_ca a b\n}",
		"access_control {\n database /private/state.db\n admin_socket /private/admin.sock\n client_ca ../local\n}",
	} {
		var candidate App
		if err := candidate.UnmarshalCaddyfile(caddyfile.NewTestDispenser(invalid)); err == nil {
			t.Errorf("accepted invalid configuration: %s", invalid)
		}
	}
	adapter := caddyconfig.GetAdapter("caddyfile")
	_, _, err := adapter.Adapt([]byte("{\n"+valid+"\n"+valid+"\n}\n:8080 {\n respond 200\n}"), nil)
	if err == nil {
		t.Fatal("duplicate global app was silently accepted")
	}
}

//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iNem0o/huisclos/internal/admin"
	"github.com/iNem0o/huisclos/internal/state"
)

func cliDirectory(t *testing.T) string {
	t.Helper()
	path, err := os.MkdirTemp("", "ca-cli-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(path) })
	return path
}

func execute(t *testing.T, input string, arguments ...string) (int, []byte, []byte) {
	t.Helper()
	var output, errors bytes.Buffer
	code := run(context.Background(), arguments, strings.NewReader(input), &output, &errors)
	return code, output.Bytes(), errors.Bytes()
}

func decode[T any](t *testing.T, value []byte) T {
	t.Helper()
	var result T
	if err := json.Unmarshal(value, &result); err != nil {
		t.Fatalf("invalid CLI JSON: %v", err)
	}
	return result
}

func TestCLIOfflineInitializeInspectMigrateAndLock(t *testing.T) {
	dir := cliDirectory(t)
	database := filepath.Join(dir, "data", "security.sqlite")
	code, output, stderr := execute(t, "", "db", "init", "--db", database)
	if code != 0 || len(stderr) != 0 {
		t.Fatalf("db init failed: %d %s", code, stderr)
	}
	initial := decode[state.Info](t, output)
	if initial.SchemaVersion != state.SchemaVersion || initial.UserCount != 0 || initial.Generation == "" {
		t.Fatalf("bad initial database metadata: %+v", initial)
	}
	code, output, stderr = execute(t, "", "db", "migrate", "--db", database)
	if migrated := decode[state.MigrationResult](t, output); code != 0 || migrated.FromVersion != state.SchemaVersion ||
		migrated.ToVersion != state.SchemaVersion || migrated.Backup != nil {
		t.Fatalf("migrating a current database must be a validated no-op: %d %+v %s", code, migrated, stderr)
	}
	code, output, stderr = execute(t, "", "db", "inspect", "--db", database)
	if code != 0 || decode[state.Info](t, output).Generation != initial.Generation {
		t.Fatalf("offline inspect failed or state was replaced: %d %s", code, stderr)
	}
	store, err := state.Open(database)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	for _, operation := range []string{"inspect", "migrate"} {
		code, output, stderr = execute(t, "", "db", operation, "--db", database)
		if code == 0 || len(output) != 0 || decode[admin.ErrorResponse](t, stderr).Error.Code != "state_locked" {
			t.Fatalf("offline %s ignored the live owner lock: %d %s", operation, code, stderr)
		}
		if strings.Contains(string(stderr), database) {
			t.Fatal("CLI exposed a storage path in a failure response")
		}
	}
}

func TestCLIOfflineRestoreRequiresFreshDestinationAndRevokesUsers(t *testing.T) {
	dir := cliDirectory(t)
	database := filepath.Join(dir, "state.sqlite")
	if code, _, stderr := execute(t, "", "db", "init", "--db", database); code != 0 {
		t.Fatalf("init failed: %s", stderr)
	}
	store, err := state.Open(database)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	user, err := store.CreateUser(context.Background(), state.Actor{UID: uint32(os.Geteuid())},
		state.UserInput{Username: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	before, err := store.Info(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	backup, err := store.Backup(context.Background(), state.Actor{UID: uint32(os.Geteuid())})
	if err != nil {
		t.Fatal(err)
	}
	backupPath := filepath.Join(dir, "backups", backup.ID+".sqlite")
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	destination := filepath.Join(dir, "restored", "security.sqlite")
	code, output, stderr := execute(t, "", "db", "restore", "--backup", backupPath, "--db", destination)
	if code != 0 || len(stderr) != 0 {
		t.Fatalf("restore failed: %d %s", code, stderr)
	}
	after := decode[state.Info](t, output)
	if after.Generation == before.Generation || after.UserCount != 1 {
		t.Fatal("restore did not produce a separate state generation")
	}
	restored, err := state.Open(destination)
	if err != nil {
		t.Fatal(err)
	}
	disabled, err := restored.GetUser(context.Background(), user.ID)
	_ = restored.Close()
	if err != nil || disabled.State != state.Disabled || disabled.AuthEpoch <= user.AuthEpoch {
		t.Fatalf("restore revived historical access: %+v %v", disabled, err)
	}
	code, output, stderr = execute(t, "", "db", "restore", "--backup", backupPath, "--db", destination)
	if code == 0 || len(output) != 0 || decode[admin.ErrorResponse](t, stderr).Error.Code != "destination_exists" {
		t.Fatal("restore overwrote or accepted an existing destination")
	}
}

func TestCLIInvalidCommandsAndUnavailableAPIStayNonzero(t *testing.T) {
	dir := cliDirectory(t)
	socket := filepath.Join(dir, "missing.sock")
	cases := [][]string{
		{},
		{"users", "list"},
		{"--socket", socket, "users", "activate"},
		{"--socket", socket, "users", "revoke-credential", "--id", "alice"},
		{"--socket", socket, "roles", "activation", "--id", "readers", "--automatic", "--independent"},
		{"--socket", socket, "users", "roles", "--id", "alice"},
		{"--socket", socket, "users", "roles", "--id", "alice", "--clear", "--role", "readers"},
		{"--socket", socket, "roles", "permissions", "--id", "role"},
		{"--socket", socket, "roles", "list", "--limit", "201"},
		{"--socket", socket, "check", "--file", "-"},
		{"--socket", socket, "db", "inspect", "--db", filepath.Join(dir, "state.sqlite")},
		{"db", "init", "--db", "relative.sqlite"},
		{"--timeout", "0s", "db", "inspect", "--db", filepath.Join(dir, "state.sqlite")},
	}
	for _, arguments := range cases {
		code, output, stderr := execute(t, "not JSON", arguments...)
		if code == 0 || len(output) != 0 || decode[admin.ErrorResponse](t, stderr).Error.Code != "invalid_request" {
			t.Fatalf("invalid command did not fail cleanly: %v => %d %s", arguments, code, stderr)
		}
	}
	code, output, stderr := execute(t, "", "--socket", socket, "status")
	if code == 0 || len(output) != 0 || decode[admin.ErrorResponse](t, stderr).Error.Code != "api_unavailable" ||
		strings.Contains(string(stderr), socket) {
		t.Fatalf("unavailable API error was not sanitized: %d %s", code, stderr)
	}
	code, output, stderr = execute(t, "", "--help")
	if code != 0 || len(stderr) != 0 || !strings.Contains(string(output), "PRE_AUTH") ||
		!strings.Contains(string(output), "db restore") {
		t.Fatal("help does not describe the supported lifecycle")
	}
}

func TestCLIOnlineUnixAPI(t *testing.T) {
	dir := cliDirectory(t)
	database, socket := filepath.Join(dir, "state.sqlite"), filepath.Join(dir, "admin.sock")
	if err := state.Initialize(context.Background(), database); err != nil {
		t.Fatal(err)
	}
	store, err := state.Open(database)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	server, err := admin.New(admin.Config{SocketPath: socket}, store)
	if err != nil {
		t.Fatal(err)
	}
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = server.Close(ctx)
	}()
	call := func(input string, tail ...string) []byte {
		t.Helper()
		code, output, stderr := execute(t, input, append([]string{"--socket", socket}, tail...)...)
		if code != 0 || len(stderr) != 0 {
			t.Fatalf("CLI API command failed: %v => %d %s", tail, code, stderr)
		}
		return output
	}
	adminUser := decode[state.User](t, call("", "bootstrap", "--username", "operator"))
	if adminUser.State != state.PreAuth {
		t.Fatal("bootstrap CLI produced a web-active user")
	}
	user := decode[state.User](t, call("", "users", "create", "--username", "alice"))
	role := decode[state.Role](t, call(
		`[{"service":"reports","action":"GET","resource":"/summary"}]`,
		"roles", "create", "--name", "readers", "--permissions", "-"))
	assigned := decode[state.User](t, call("", "users", "roles", "--id", user.ID, "--role", role.ID))
	if assigned.State != state.PreAuth || len(assigned.RoleIDs) != 1 {
		t.Fatal("CLI assigned an unexpected user state or role")
	}
	call("", "users", "list", "--limit", "1")
	call("", "roles", "list", "--limit", "1")
	call("", "users", "get", "--id", user.ID)
	call("", "roles", "permissions", "--id", role.ID, "--clear")
	call("", "users", "roles", "--id", user.ID, "--clear")
	disabled := decode[state.User](t, call("", "users", "disable", "--id", user.ID))
	if disabled.State != state.Disabled {
		t.Fatal("CLI disable did not disable its target")
	}
	call("", "audit", "list")
	backup := decode[state.BackupInfo](t, call("", "backups", "create"))
	if backup.ID == "" {
		t.Fatal("CLI backup did not return its generated identifier")
	}
}

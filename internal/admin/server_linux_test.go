//go:build linux

package admin

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iNem0o/huisclos/internal/identity"
	"github.com/iNem0o/huisclos/internal/state"
)

type fixture struct {
	dir    string
	socket string
	store  *state.Store
	server *Server
	client *http.Client
	portal *identity.RelyingParty
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (function roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return function(request)
}

// recorderFixture tests HTTP and storage semantics with an explicit synthetic
// trusted-peer context. It does NOT qualify Unix transport or SO_PEERCRED.
func recorderFixture(t *testing.T) *fixture {
	t.Helper()
	f := stateFixture(t)
	server, err := New(Config{SocketPath: f.socket}, f.store)
	if err != nil {
		t.Fatal(err)
	}
	f.server = server
	f.client = &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		incoming := request.Clone(context.WithValue(request.Context(), peerKey{},
			peerIdentity{uid: uint32(os.Geteuid()), valid: true}))
		localURL := *incoming.URL
		localURL.Scheme, localURL.Host = "", ""
		incoming.URL = &localURL
		incoming.RequestURI = localURL.RequestURI()
		response := httptest.NewRecorder()
		server.serveHTTP(response, incoming)
		return response.Result(), nil
	})}
	return f
}

func stateFixture(t *testing.T) *fixture {
	t.Helper()
	dir, err := os.MkdirTemp("", "ca-admin-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	database := filepath.Join(dir, "state.sqlite")
	if err := state.Initialize(context.Background(), database); err != nil {
		t.Fatal(err)
	}
	store, err := state.Open(database)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return &fixture{dir: dir, socket: filepath.Join(dir, "admin.sock"), store: store}
}

func startFixture(t *testing.T) *fixture {
	t.Helper()
	f := stateFixture(t)
	startServer(t, f)
	return f
}

func startServer(t *testing.T, f *fixture) {
	t.Helper()
	server, err := New(Config{SocketPath: f.socket, Portal: f.portal}, f.store)
	if err != nil {
		t.Fatal(err)
	}
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	startClient(t, f, server)
}

// startClient attaches a Unix-socket client to an already started server.
func startClient(t *testing.T, f *fixture, server *Server) {
	t.Helper()
	f.server = server
	f.client = &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			DisableKeepAlives: true,
			// Only used by requests that send "Expect: 100-continue": the
			// client then waits for an early rejection before writing a body.
			ExpectContinueTimeout: 2 * time.Second,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", f.socket)
			},
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	t.Cleanup(func() {
		f.client.CloseIdleConnections()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = server.Close(ctx)
	})
}

func request(t *testing.T, f *fixture, method, path, body string, headers map[string]string) (int, []byte) {
	t.Helper()
	r, err := http.NewRequest(method, "http://"+Host+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	for key, value := range headers {
		if key == "Host" {
			r.Host = value
		} else {
			r.Header.Set(key, value)
		}
	}
	response, err := f.client.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	data, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	if response.Header.Get("Cache-Control") != "no-store" {
		t.Fatal("administration response was not marked no-store")
	}
	return response.StatusCode, data
}

func object[T any](t *testing.T, body []byte) T {
	t.Helper()
	var value T
	if err := json.Unmarshal(body, &value); err != nil {
		t.Fatalf("invalid response JSON: %v", err)
	}
	return value
}

func requireStatus(t *testing.T, actual, expected int, body []byte) {
	t.Helper()
	if actual != expected {
		t.Fatalf("status %d, want %d; response %s", actual, expected, body)
	}
}

func TestUnixAPIProvisioningNeverActivatesAUser(t *testing.T) {
	provisioningScenario(t, startFixture(t))
}

func TestHTTPHandlerProvisioningWithoutTransport(t *testing.T) {
	provisioningScenario(t, recorderFixture(t))
}

func provisioningScenario(t *testing.T, f *fixture) {
	t.Helper()
	status, body := request(t, f, http.MethodGet, "/v1/admin/status", "", nil)
	requireStatus(t, status, 200, body)
	if info := object[state.Info](t, body); info.Bootstrapped || info.UserCount != 0 {
		t.Fatalf("unexpected initial state: %+v", info)
	}
	status, body = request(t, f, http.MethodPost, "/v1/admin/bootstrap",
		`{"username":"operator","display_name":"Local administrator"}`,
		map[string]string{"X-Actor": "local:uid:424242", "X-Access-User": "forged-admin"})
	requireStatus(t, status, 201, body)
	operator := object[state.User](t, body)
	if operator.State != state.PreAuth || len(operator.RoleIDs) != 1 || operator.RoleIDs[0] != state.AdminRoleID {
		t.Fatalf("bootstrap did not provision a PRE_AUTH administrator: %+v", operator)
	}
	status, body = request(t, f, http.MethodPost, "/v1/admin/bootstrap", `{"username":"another"}`, nil)
	requireStatus(t, status, 409, body)
	if object[ErrorResponse](t, body).Error.Code != "already_bootstrapped" {
		t.Fatal("bootstrap returned the wrong stable error")
	}
	status, body = request(t, f, http.MethodPost, "/v1/admin/users", `{"username":"alice"}`, nil)
	requireStatus(t, status, 201, body)
	alice := object[state.User](t, body)
	if alice.State != state.PreAuth || alice.ID == "" || alice.ID == operator.ID {
		t.Fatal("user creation did not provision a separate PRE_AUTH identity")
	}
	status, body = request(t, f, http.MethodPost, "/v1/admin/roles",
		`{"name":"readers","permissions":[{"service":"reports","action":"GET","resource":"/summary"}]}`, nil)
	requireStatus(t, status, 201, body)
	role := object[state.Role](t, body)
	status, body = request(t, f, http.MethodPut, "/v1/admin/users/"+alice.ID+"/roles",
		`{"role_ids":["`+role.ID+`"]}`, nil)
	requireStatus(t, status, 200, body)
	alice = object[state.User](t, body)
	if alice.State != state.PreAuth || len(alice.RoleIDs) != 1 || alice.RoleIDs[0] != role.ID {
		t.Fatal("role assignment changed the authentication state or assigned wrong roles")
	}
	check, err := json.Marshal(state.AccessCheck{
		UserID: alice.ID, AuthEpoch: alice.AuthEpoch,
		Permission:      state.Permission{Service: "reports", Action: "GET", Resource: "/summary"},
		CredentialScope: []state.Permission{{Service: "reports", Action: "GET", Resource: "/summary"}},
		PolicyScope:     []state.Permission{{Service: "reports", Action: "GET", Resource: "/summary"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	status, body = request(t, f, http.MethodPost, "/v1/admin/check", string(check), nil)
	requireStatus(t, status, 200, body)
	if object[state.Decision](t, body).Allowed {
		t.Fatal("a PRE_AUTH account acquired application access")
	}
	// Activation is available but only for an enrolled PENDING_ACTIVATION
	// account: a PRE_AUTH account can never be activated.
	status, body = request(t, f, http.MethodPost, "/v1/admin/users/"+alice.ID+"/activate", "{}", nil)
	requireStatus(t, status, http.StatusConflict, body)
	status, body = request(t, f, http.MethodGet, "/v1/admin/users/"+alice.ID, "", nil)
	requireStatus(t, status, 200, body)
	if object[state.User](t, body).State != state.PreAuth {
		t.Fatal("activation endpoint changed a PRE_AUTH account")
	}
	status, body = request(t, f, http.MethodPut, "/v1/admin/roles/"+role.ID+"/permissions",
		`{"permissions":[]}`, nil)
	requireStatus(t, status, 200, body)
	if len(object[state.Role](t, body).Permissions) != 0 {
		t.Fatal("explicit empty permission array was not applied")
	}
	status, body = request(t, f, http.MethodPost, "/v1/admin/users/"+alice.ID+"/disable", "{}", nil)
	requireStatus(t, status, 200, body)
	disabled := object[state.User](t, body)
	if disabled.State != state.Disabled || disabled.AuthEpoch <= alice.AuthEpoch {
		t.Fatal("disabling did not invalidate the previous authentication epoch")
	}
	status, body = request(t, f, http.MethodPost, "/v1/admin/users/"+operator.ID+"/disable", "{}", nil)
	requireStatus(t, status, 409, body)
	status, body = request(t, f, http.MethodGet, "/v1/admin/audit", "", nil)
	requireStatus(t, status, 200, body)
	events := object[struct {
		Items []auditView `json:"items"`
	}](t, body)
	if len(events.Items) < 4 {
		t.Fatal("security mutations did not produce audit events")
	}
	for _, event := range events.Items {
		if event.ActorUID != uint32(os.Geteuid()) ||
			event.Actor != "local:uid:"+strconv.Itoa(os.Geteuid()) {
			t.Fatalf("audit trusted an HTTP actor or lost the Unix peer identity: %+v", event)
		}
	}
	status, body = request(t, f, http.MethodPost, "/v1/admin/backups", "{}", nil)
	requireStatus(t, status, 201, body)
	backup := object[state.BackupInfo](t, body)
	if backup.ID == "" || backup.Size == 0 || len(backup.SHA256) != 64 || strings.Contains(string(body), f.dir) {
		t.Fatalf("invalid or path-leaking backup response: %s", body)
	}
}

func TestUnixAPIRejectsAmbiguousOrBrowserRequests(t *testing.T) {
	rejectionScenario(t, startFixture(t))
}

func TestHTTPHandlerRejectsAmbiguousOrBrowserRequests(t *testing.T) {
	rejectionScenario(t, recorderFixture(t))
}

func rejectionScenario(t *testing.T, f *fixture) {
	t.Helper()
	cases := []struct {
		name    string
		method  string
		path    string
		body    string
		headers map[string]string
		status  int
	}{
		{"host", "GET", "/v1/admin/status", "", map[string]string{"Host": "attacker.test"}, 400},
		{"host-port", "GET", "/v1/admin/status", "", map[string]string{"Host": "access.local:80"}, 400},
		{"origin", "GET", "/v1/admin/status", "", map[string]string{"Origin": "https://attacker.test"}, 403},
		{"empty-origin", "GET", "/v1/admin/status", "", map[string]string{"Origin": ""}, 403},
		{"wrong-type", "POST", "/v1/admin/users", `{"username":"alice"}`, map[string]string{"Content-Type": "text/plain"}, 415},
		{"encoding", "POST", "/v1/admin/users", `{"username":"alice"}`, map[string]string{"Content-Encoding": "gzip"}, 415},
		{"unknown-field", "POST", "/v1/admin/users", `{"username":"alice","state":"ACTIVE"}`, nil, 400},
		{"actor-field", "POST", "/v1/admin/users", `{"username":"alice","actor":{"uid":0}}`, nil, 400},
		{"trailing", "POST", "/v1/admin/users", `{"username":"alice"} {}`, nil, 400},
		{"duplicate", "POST", "/v1/admin/users", `{"username":"alice","username":"bob"}`, nil, 400},
		{"case-collision", "POST", "/v1/admin/users", `{"username":"alice","Username":"bob"}`, nil, 400},
		{"case-alias", "POST", "/v1/admin/users", `{"Username":"alice"}`, nil, 400},
		{"invalid-utf8", "POST", "/v1/admin/users", "{\"username\":\"alice\",\"display_name\":\"\xff\"}", nil, 400},
		{"array-root", "POST", "/v1/admin/users", "[]", nil, 400},
		{"null-root", "POST", "/v1/admin/users", "null", nil, 400},
		{"oversized", "POST", "/v1/admin/users", `{"username":"` + strings.Repeat("x", MaxBodyBytes) + `"}`, map[string]string{"Expect": "100-continue"}, 413},
		{"get-body", "GET", "/v1/admin/status", "{}", nil, 400},
		{"wrong-method", "DELETE", "/v1/admin/users", "", nil, 405},
		{"encoded-route", "GET", "/v1/admin/%75sers", "", nil, 404},
		{"unknown-query", "GET", "/v1/admin/users?actor=admin", "", nil, 400},
		{"duplicate-query", "GET", "/v1/admin/users?limit=1&limit=2", "", nil, 400},
		{"large-page", "GET", "/v1/admin/users?limit=201", "", nil, 400},
		{"role-large-page", "GET", "/v1/admin/roles?limit=201", "", nil, 400},
		{"missing-roles", "PUT", "/v1/admin/users/unknown/roles", "{}", nil, 400},
		{"null-roles", "PUT", "/v1/admin/users/unknown/roles", `{"role_ids":null}`, nil, 400},
		{"missing-permissions", "PUT", "/v1/admin/roles/unknown/permissions", "{}", nil, 400},
		{"null-permissions", "PUT", "/v1/admin/roles/unknown/permissions", `{"permissions":null}`, nil, 400},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			status, body := request(t, f, test.method, test.path, test.body, test.headers)
			requireStatus(t, status, test.status, body)
			error := object[ErrorResponse](t, body).Error
			if error.Code == "" || error.RequestID == "" || strings.Contains(string(body), f.dir) {
				t.Fatalf("unstable or path-leaking error: %s", body)
			}
		})
	}
	info, err := f.store.Info(context.Background())
	if err != nil || info.UserCount != 0 {
		t.Fatalf("invalid requests changed state: %+v %v", info, err)
	}
}

func TestUnixAPIPaginationAndExplicitCollections(t *testing.T) {
	paginationScenario(t, startFixture(t))
}

func TestHTTPHandlerPaginationWithoutTransport(t *testing.T) {
	paginationScenario(t, recorderFixture(t))
}

func paginationScenario(t *testing.T, f *fixture) {
	t.Helper()
	for _, username := range []string{"alice", "bob", "carol"} {
		status, body := request(t, f, "POST", "/v1/admin/users", `{"username":"`+username+`"}`, nil)
		requireStatus(t, status, 201, body)
	}
	var seen []string
	after := ""
	for len(seen) < 3 {
		status, body := request(t, f, "GET", "/v1/admin/users?limit=1"+after, "", nil)
		requireStatus(t, status, 200, body)
		page := object[struct {
			Items     []state.User `json:"items"`
			NextAfter string       `json:"next_after"`
		}](t, body)
		if len(page.Items) != 1 || page.NextAfter != page.Items[0].ID {
			t.Fatalf("bad user page: %s", body)
		}
		for _, id := range seen {
			if id == page.Items[0].ID {
				t.Fatal("pagination repeated a user")
			}
		}
		seen = append(seen, page.Items[0].ID)
		after = "&after=" + page.NextAfter
	}
	status, body := request(t, f, "PUT", "/v1/admin/users/"+seen[0]+"/roles", `{"role_ids":[]}`, nil)
	requireStatus(t, status, 200, body)
	status, body = request(t, f, "GET", "/v1/admin/roles?limit=1", "", nil)
	requireStatus(t, status, 200, body)
	page := object[struct {
		Items     []state.Role `json:"items"`
		NextAfter string       `json:"next_after"`
	}](t, body)
	if len(page.Items) != 1 || page.NextAfter != page.Items[0].ID {
		t.Fatalf("bad role page: %s", body)
	}
}

func TestHTTPHandlerLargeRolePagesKeepEveryItemWithinBudget(t *testing.T) {
	f := recorderFixture(t)
	permissions := make([]state.Permission, 256)
	for index := range permissions {
		permissions[index] = state.Permission{
			Service: "reports", Action: "GET",
			Resource: "/" + strings.Repeat("x", 500) + fmt.Sprintf("%03d", index),
		}
	}
	expected := map[string]bool{state.AdminRoleID: true}
	for index := range 18 {
		role, err := f.store.CreateRole(context.Background(), state.Actor{UID: uint32(os.Geteuid())},
			state.RoleInput{Name: fmt.Sprintf("role-%02d", index), Permissions: permissions})
		if err != nil {
			t.Fatal(err)
		}
		expected[role.ID] = true
	}
	seen := make(map[string]bool)
	after, pages := "", 0
	for {
		status, body := request(t, f, "GET", "/v1/admin/roles?limit=200"+after, "", nil)
		requireStatus(t, status, 200, body)
		if len(body) > MaxResponseBytes {
			t.Fatalf("response, including wrapper and newline, exceeds %d bytes", MaxResponseBytes)
		}
		page := object[struct {
			Items     []state.Role `json:"items"`
			NextAfter string       `json:"next_after"`
		}](t, body)
		if len(page.Items) == 0 {
			t.Fatal("size-limited pagination returned an empty page")
		}
		for _, role := range page.Items {
			if !expected[role.ID] || seen[role.ID] {
				t.Fatalf("pagination lost or repeated role %q", role.ID)
			}
			seen[role.ID] = true
		}
		pages++
		if page.NextAfter == "" {
			break
		}
		if page.NextAfter != page.Items[len(page.Items)-1].ID || pages > 20 {
			t.Fatal("cursor does not identify the last emitted item")
		}
		after = "&after=" + page.NextAfter
	}
	if len(seen) != len(expected) || pages < 2 {
		t.Fatalf("large page was not correctly split: %d items in %d pages", len(seen), pages)
	}
}

func TestNoKernelPeerCannotBecomeAnActorByHeader(t *testing.T) {
	server := &Server{euid: uint32(os.Geteuid())}
	req := httptest.NewRequest(http.MethodGet, "http://"+Host+"/v1/admin/status", nil)
	req.Header.Set("X-Actor", "local:uid:0")
	req.Header.Set("X-Forwarded-User", "root")
	response := httptest.NewRecorder()
	server.serveHTTP(response, req)
	if response.Code != http.StatusForbidden {
		t.Fatalf("missing kernel peer was accepted: %d", response.Code)
	}
}

func TestClosedStoreReturnsStableFailure(t *testing.T) {
	f := startFixture(t)
	if err := f.store.Close(); err != nil {
		t.Fatal(err)
	}
	status, body := request(t, f, "GET", "/v1/admin/status", "", nil)
	requireStatus(t, status, 503, body)
	if object[ErrorResponse](t, body).Error.Code != "state_unavailable" ||
		strings.Contains(string(body), f.dir) || strings.Contains(string(body), "SELECT") {
		t.Fatalf("storage failure leaked implementation details: %s", body)
	}
}

func TestSocketPermissionsOwnershipAndLifecycle(t *testing.T) {
	f := startFixture(t)
	info, err := os.Lstat(f.socket)
	uid, ok := fileOwner(info)
	if err != nil || !ok || uid != uint32(os.Geteuid()) ||
		info.Mode().Perm() != 0o600 || info.Mode()&os.ModeSocket == 0 {
		t.Fatalf("socket is not private: %v %v", info, err)
	}
	if !errors.Is(f.server.Start(), ErrStarted) {
		t.Fatal("starting the same server twice was allowed")
	}
	other, err := New(Config{SocketPath: f.socket}, f.store)
	if err != nil {
		t.Fatal(err)
	}
	if !errors.Is(other.Start(), ErrSocketExists) {
		t.Fatal("an active socket was replaced")
	}
	if err := other.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	status, body := request(t, f, "GET", "/v1/admin/status", "", nil)
	requireStatus(t, status, 200, body)
	var group sync.WaitGroup
	for range 4 {
		group.Go(func() {
			if err := f.server.Close(context.Background()); err != nil {
				t.Errorf("concurrent Close failed: %v", err)
			}
		})
	}
	group.Wait()
	if _, err := os.Lstat(f.socket); !os.IsNotExist(err) {
		t.Fatal("owned socket was not removed after Close")
	}
	if _, err := f.store.Info(context.Background()); err != nil {
		t.Fatal("admin Close closed its borrowed Store")
	}
	if !errors.Is(f.server.Start(), ErrStarted) {
		t.Fatal("a closed server was restarted")
	}
}

func TestUnsafePathsAndExistingFilesAreNeverReplaced(t *testing.T) {
	f := stateFixture(t)
	if err := os.WriteFile(f.socket, []byte("do not delete"), 0o600); err != nil {
		t.Fatal(err)
	}
	server, err := New(Config{SocketPath: f.socket}, f.store)
	if err != nil {
		t.Fatal(err)
	}
	if !errors.Is(server.Start(), ErrSocketExists) {
		t.Fatal("an existing file was accepted as a socket")
	}
	if data, err := os.ReadFile(f.socket); err != nil || string(data) != "do not delete" {
		t.Fatal("existing file was touched")
	}
	if err := os.Remove(f.socket); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(f.dir, "target")
	if err := os.WriteFile(target, []byte("preserve target"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, f.socket); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(server.Start(), ErrSocketExists) {
		t.Fatal("a socket symlink was followed or replaced")
	}
	if err := os.Remove(f.socket); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(f.dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(server.Start(), ErrUnsafeDirectory) {
		t.Fatal("a non-private socket directory was accepted")
	}
	if err := os.Chmod(f.dir, 0o700); err != nil {
		t.Fatal(err)
	}
	shared := filepath.Join(f.dir, "unsafe")
	if err := os.Mkdir(shared, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(shared, 0o777); err != nil {
		t.Fatal(err)
	}
	private := filepath.Join(shared, "private")
	if err := os.Mkdir(private, 0o700); err != nil {
		t.Fatal(err)
	}
	unsafe, err := New(Config{SocketPath: filepath.Join(private, "admin.sock")}, f.store)
	if err != nil {
		t.Fatal(err)
	}
	if !errors.Is(unsafe.Start(), ErrUnsafeDirectory) {
		t.Fatal("an unsafe writable ancestor was accepted")
	}
}

func TestClosePreservesAReplacementSocket(t *testing.T) {
	f := startFixture(t)
	if err := os.Remove(f.socket); err != nil {
		t.Fatal(err)
	}
	replacement, err := net.ListenUnix("unix", &net.UnixAddr{Name: f.socket, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer replacement.Close()
	before, err := os.Lstat(f.socket)
	if err != nil {
		t.Fatal(err)
	}
	expected, _ := fileIdentity(before)
	if err := f.server.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	after, err := os.Lstat(f.socket)
	actual, ok := fileIdentity(after)
	if err != nil || !ok || expected != actual {
		t.Fatal("Close deleted or replaced a socket it did not create")
	}
}

func TestSocketCrashHelperProcess(t *testing.T) {
	path := os.Getenv("CADDY_ADMIN_TEST_CHILD_SOCKET")
	if path == "" {
		return
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	fmt.Println("READY")
	for {
		connection, err := listener.Accept()
		if err != nil {
			t.Fatal(err)
		}
		_ = connection.Close()
	}
}

func TestRecoverOrphanAfterARealProcessIsKilled(t *testing.T) {
	f := stateFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestSocketCrashHelperProcess$")
	command.Env = append(os.Environ(), "CADDY_ADMIN_TEST_CHILD_SOCKET="+f.socket)
	var stderr bytes.Buffer
	command.Stderr = &stderr
	stdout, err := command.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = command.Process.Kill() })
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil || line != "READY\n" {
		_ = command.Process.Kill()
		_ = command.Wait()
		t.Fatalf("helper did not create socket: %v %s", err, stderr.String())
	}
	if err := command.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	if err := command.Wait(); err == nil {
		t.Fatal("helper was not killed")
	}
	if info, err := os.Lstat(f.socket); err != nil || info.Mode()&os.ModeSocket == 0 {
		t.Fatal("crash fixture did not leave an orphan socket")
	}
	startServer(t, f)
	status, body := request(t, f, "GET", "/v1/admin/status", "", nil)
	requireStatus(t, status, 200, body)
}

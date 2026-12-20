package accessguard

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/iNem0o/huisclos/internal/admin"
	"github.com/iNem0o/huisclos/internal/state"
)

// revocationTarget is the specification's bound between a committed
// revocation and the closure of the flows it affects.
const revocationTarget = 5 * time.Second

// TestOpenStreamsCloseAfterRevocation runs the assembled Caddy modules
// in-process with a WebSocket and an SSE upstream behind reverse_proxy. It
// measures the delay between a committed security change (token revocation,
// role removal) and the closure of already-open flows, and checks that a
// reload keeps the revocation mechanism working.
func TestOpenStreamsCloseAfterRevocation(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	database, socket := filepath.Join(dir, "state.db"), filepath.Join(dir, "admin.sock")
	ctx := context.Background()
	if err := state.Initialize(ctx, database); err != nil {
		t.Fatal(err)
	}
	read := state.Permission{Service: "demo", Action: "read", Resource: "/stream"}
	owner := activeOwner(t, database, read)
	session := openSession(t, database, owner.ID)

	upstreamClosed := make(chan string, 16)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/stream/ws":
			if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
				http.Error(w, "upgrade required", http.StatusUpgradeRequired)
				return
			}
			conn, buffered, err := http.NewResponseController(w).Hijack()
			if err != nil {
				return
			}
			defer conn.Close()
			_, _ = buffered.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
			_ = buffered.Flush()
			_, _ = io.Copy(conn, buffered) // echo until either side closes
			upstreamClosed <- "ws"
		case "/stream/sse":
			w.Header().Set("Content-Type", "text/event-stream")
			flusher := http.NewResponseController(w)
			for i := 0; ; i++ {
				if _, err := fmt.Fprintf(w, "data: %d\n\n", i); err != nil {
					upstreamClosed <- "sse"
					return
				}
				_ = flusher.Flush()
				select {
				case <-r.Context().Done():
					upstreamClosed <- "sse"
					return
				case <-time.After(50 * time.Millisecond):
				}
			}
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(upstream.Close)

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	listener.Close()
	config, err := json.Marshal(map[string]any{
		"admin":   map[string]any{"disabled": true, "config": map[string]any{"persist": false}},
		"storage": map[string]any{"module": "file_system", "root": filepath.Join(dir, "caddy")},
		"logging": map[string]any{"logs": map[string]any{"default": map[string]any{"writer": map[string]any{"output": "discard"}}}},
		"apps": map[string]any{
			"access_control": map[string]any{"database": database, "admin_socket": socket,
				"rp_id": "localhost", "rp_display_name": "huisclos", "rp_origins": []string{"https://localhost"}},
			"http": map[string]any{"servers": map[string]any{"streams": map[string]any{
				"listen":          []string{address},
				"automatic_https": map[string]any{"disable": true},
				"routes": []any{map[string]any{"handle": []any{
					map[string]any{"handler": "access_guard", "permission": read, "accept_tokens": true},
					map[string]any{"handler": "reverse_proxy", "flush_interval": -1,
						"upstreams": []any{map[string]any{"dial": upstream.Listener.Addr().String()}}},
				}}},
			}}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := caddy.Load(config, true); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := caddy.Stop(); err != nil {
			t.Error(err)
		}
	})

	control, err := admin.NewClient(socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(control.Close)
	newToken := func(name string) (string, string) {
		t.Helper()
		var result struct {
			Token  state.TokenInfo `json:"token"`
			Secret string          `json:"secret"`
		}
		if err := control.Call(ctx, http.MethodPost, "/v1/admin/users/"+owner.ID+"/tokens",
			map[string]any{"name": name, "audience": "demo", "scope": []state.Permission{read}, "ttl_seconds": 3600}, &result); err != nil {
			t.Fatal(err)
		}
		return result.Token.ID, result.Secret
	}
	openWebSocket := func(token string) (net.Conn, *bufio.Reader) {
		t.Helper()
		conn, err := net.DialTimeout("tcp", address, 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		request, _ := http.NewRequest(http.MethodGet, "http://localhost/stream/ws", nil)
		request.Header.Set("Connection", "Upgrade")
		request.Header.Set("Upgrade", "websocket")
		request.Header.Set("Sec-WebSocket-Version", "13")
		request.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
		request.Header.Set(TokenHeader, token)
		if err := request.Write(conn); err != nil {
			t.Fatal(err)
		}
		reader := bufio.NewReader(conn)
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		response, err := http.ReadResponse(reader, request)
		if err != nil || response.StatusCode != http.StatusSwitchingProtocols {
			t.Fatalf("upgrade refused: %v %v", response, err)
		}
		if _, err := conn.Write([]byte("ping")); err != nil {
			t.Fatal(err)
		}
		echo := make([]byte, 4)
		if _, err := io.ReadFull(reader, echo); err != nil || string(echo) != "ping" {
			t.Fatalf("tunnel does not echo: %q %v", echo, err)
		}
		return conn, reader
	}
	// waitClosed reads until the connection ends and returns how long it took.
	waitClosed := func(conn net.Conn, reader io.Reader, since time.Time) time.Duration {
		t.Helper()
		_ = conn.SetReadDeadline(since.Add(revocationTarget + 2*time.Second))
		buffer := make([]byte, 512)
		for {
			if _, err := reader.Read(buffer); err != nil {
				if timeout, ok := err.(net.Error); ok && timeout.Timeout() {
					t.Fatalf("flow still open %s after the change", time.Since(since))
				}
				return time.Since(since)
			}
		}
	}
	waitUpstream := func(kind string) {
		t.Helper()
		select {
		case got := <-upstreamClosed:
			if got != kind {
				t.Fatalf("upstream closed %s, expected %s", got, kind)
			}
		case <-time.After(revocationTarget):
			t.Fatalf("upstream %s connection still open", kind)
		}
	}

	// 1. Token revocation closes an open WebSocket tunnel, on both sides.
	tokenID, secret := newToken("ws-client")
	conn, reader := openWebSocket(secret)
	other, otherReader := openWebSocket(func() string { _, s := newToken("bystander"); return s }())
	start := time.Now()
	if err := control.Call(ctx, http.MethodPost, "/v1/admin/users/"+owner.ID+"/tokens/"+tokenID+"/revoke", struct{}{}, nil); err != nil {
		t.Fatal(err)
	}
	if elapsed := waitClosed(conn, reader, start); elapsed > revocationTarget {
		t.Fatalf("WebSocket closed %s after revocation (target %s)", elapsed, revocationTarget)
	} else {
		t.Logf("WebSocket closed %s after token revocation", elapsed.Round(time.Millisecond))
	}
	waitUpstream("ws")
	// The other credential's tunnel is untouched.
	_ = other.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := other.Write([]byte("pong")); err != nil {
		t.Fatalf("unrelated tunnel closed: %v", err)
	}
	echo := make([]byte, 4)
	if _, err := io.ReadFull(otherReader, echo); err != nil || string(echo) != "pong" {
		t.Fatalf("unrelated tunnel closed: %q %v", echo, err)
	}

	// 2. Reload: Caddy closes upgraded connections of the unloaded handler by
	// default (stream_close_delay 0); the shared registry keeps working for
	// flows opened under the new configuration.
	if err := caddy.Load(config, true); err != nil {
		t.Fatal(err)
	}
	if elapsed := waitClosed(other, otherReader, time.Now()); elapsed > revocationTarget {
		t.Fatalf("reload left the upgraded connection open for %s", elapsed)
	}
	waitUpstream("ws")

	// 3. Removing the owner's role closes SSE responses opened after reload,
	// whether authenticated by a machine token or by a browser session.
	_, sseToken := newToken("sse-client")
	client := &http.Client{Timeout: revocationTarget + 3*time.Second}
	openSSE := func(header, value string) *bufio.Reader {
		t.Helper()
		request, _ := http.NewRequest(http.MethodGet, "http://"+address+"/stream/sse", nil)
		request.Header.Set(header, value)
		response, err := client.Do(request)
		if err != nil || response.StatusCode != http.StatusOK {
			t.Fatalf("SSE refused: %v %v", response, err)
		}
		t.Cleanup(func() { response.Body.Close() })
		events := bufio.NewReader(response.Body)
		if line, err := events.ReadString('\n'); err != nil || !strings.HasPrefix(line, "data: ") {
			t.Fatalf("no event received: %q %v", line, err)
		}
		return events
	}
	streams := map[string]*bufio.Reader{
		"token":   openSSE(TokenHeader, sseToken),
		"session": openSSE("Cookie", "__Host-huisclos-session="+session),
	}
	start = time.Now()
	if err := control.Call(ctx, http.MethodPut, "/v1/admin/users/"+owner.ID+"/roles", map[string]any{"role_ids": []string{}}, nil); err != nil {
		t.Fatal(err)
	}
	type closed struct {
		kind    string
		elapsed time.Duration
	}
	results := make(chan closed, len(streams))
	for kind, events := range streams {
		go func() {
			for time.Since(start) < revocationTarget+2*time.Second {
				if _, err := events.ReadString('\n'); err != nil {
					break
				}
			}
			results <- closed{kind, time.Since(start)}
		}()
	}
	for range streams {
		result := <-results
		if result.elapsed > revocationTarget {
			t.Fatalf("%s SSE closed %s after role removal (target %s)", result.kind, result.elapsed, revocationTarget)
		}
		t.Logf("%s SSE closed %s after role removal", result.kind, result.elapsed.Round(time.Millisecond))
		waitUpstream("sse")
	}
	// New requests with the same token are refused from now on.
	retry, _ := http.NewRequest(http.MethodGet, "http://"+address+"/stream/sse", nil)
	retry.Header.Set(TokenHeader, sseToken)
	if refused, err := client.Do(retry); err != nil || refused.StatusCode != http.StatusForbidden {
		t.Fatalf("token without rights accepted again: %v %v", refused, err)
	} else {
		refused.Body.Close()
	}
}

// openSession opens a browser session for an enrolled owner the way a
// verified passkey login does (WebAuthn itself is covered by the portal tests).
func openSession(t *testing.T, database, userID string) string {
	t.Helper()
	ctx := context.Background()
	store, err := state.Open(database)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ceremony, err := store.CreateCeremony(ctx, state.CeremonyInput{Kind: state.CeremonyLogin, Data: []byte("{}"), TTL: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	token, _, err := store.CompleteLogin(ctx, ceremony, state.LoginProof{UserID: userID, CredentialID: []byte("k"), SignCount: 1}, state.DefaultSessionPolicy)
	if err != nil {
		t.Fatal(err)
	}
	return token
}

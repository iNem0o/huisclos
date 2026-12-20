//go:build linux

package admin

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iNem0o/huisclos/internal/state"
)

func TestClientRejectsOversizedResponseWithoutTransport(t *testing.T) {
	// This is a framing test. No Unix transport or peer credential is simulated
	// as successfully verified here.
	client := &Client{http: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(strings.NewReader(strings.Repeat(" ", MaxResponseBytes+1))),
		}, nil
	})}}
	var output state.Info
	if err := client.Call(context.Background(), "GET", "/v1/admin/status", nil, &output); !errors.Is(err, ErrResponse) {
		t.Fatalf("oversized response did not fail: %v", err)
	}
}

func TestClientRejectsFilesSymlinksAndInvalidPaths(t *testing.T) {
	f := stateFixture(t)
	if err := os.WriteFile(f.socket, []byte("not a socket"), 0o600); err != nil {
		t.Fatal(err)
	}
	client, err := NewClient(f.socket)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	var output state.Info
	if err := client.Call(context.Background(), "GET", "/v1/admin/status", nil, &output); !errors.Is(err, ErrTransport) || strings.Contains(err.Error(), f.socket) {
		t.Fatalf("non-socket endpoint was accepted or leaked its path: %v", err)
	}
	link := filepath.Join(f.dir, "link.sock")
	if err := os.Symlink(f.socket, link); err != nil {
		t.Fatal(err)
	}
	linked, err := NewClient(link)
	if err != nil {
		t.Fatal(err)
	}
	defer linked.Close()
	if err := linked.Call(context.Background(), "GET", "/v1/admin/status", nil, &output); !errors.Is(err, ErrTransport) {
		t.Fatal("socket symlink was followed")
	}
	for _, path := range []string{"relative.sock", "/tmp/../tmp/admin.sock", "/tmp/zero\x00.sock"} {
		if _, err := NewClient(path); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("invalid socket path accepted: %q", path)
		}
	}
}

func TestUnixClientVerifiesThePrivateServerPeer(t *testing.T) {
	f := startFixture(t)
	client, err := NewClient(f.socket)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	var info state.Info
	if err := client.Call(context.Background(), "GET", "/v1/admin/status", nil, &info); err != nil {
		t.Fatal(err)
	}
	if info.SchemaVersion != state.SchemaVersion {
		t.Fatal("wrong state returned by verified local peer")
	}
}

func TestUnixClientRejectsAWorldReadableSocket(t *testing.T) {
	f := stateFixture(t)
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: f.socket, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if err := os.Chmod(f.socket, 0o666); err != nil {
		t.Fatal(err)
	}
	client, err := NewClient(f.socket)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	var info state.Info
	if err := client.Call(context.Background(), "GET", "/v1/admin/status", nil, &info); !errors.Is(err, ErrTransport) {
		t.Fatal("a world-readable socket was trusted")
	}
}

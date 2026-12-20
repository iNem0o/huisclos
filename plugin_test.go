package accessguard

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/iNem0o/huisclos/internal/state"
)

func provision(t *testing.T, paths ...string) *Middleware {
	t.Helper()
	m := &Middleware{PublicPaths: paths}
	if err := m.Provision(caddy.Context{}); err != nil {
		t.Fatal(err)
	}
	if err := m.Validate(); err != nil {
		t.Fatal(err)
	}
	return m
}

func tokenRoute(t *testing.T, accept bool) *Middleware {
	t.Helper()
	m := &Middleware{Permission: &state.Permission{Service: "demo", Action: "read", Resource: "/documents"}, AcceptTokens: accept}
	if err := m.Provision(caddy.Context{}); err != nil {
		t.Fatal(err)
	}
	if err := m.Validate(); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestModuleRegistered(t *testing.T) {
	info, err := caddy.GetModule("http.handlers.access_guard")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := info.New().(*Middleware); !ok {
		t.Fatal("registry constructor returned the wrong module type")
	}
}

func TestDeniedRequestsNeverReachDownstream(t *testing.T) {
	tests := []struct {
		name   string
		module *Middleware
		method string
		target string
		status int
	}{
		{"default denial", provision(t), "GET", "/admin", 401},
		{"public is not prefix", provision(t, "/public"), "GET", "/public/admin", 401},
		{"unsafe method", provision(t, "/public"), "POST", "/public", 401},
		{"encoded bypass", provision(t, "/public"), "GET", "/%70ublic", 400},
		{"traversal bypass", provision(t, "/public"), "GET", "/a/../public", 400},
		{"unprovisioned", &Middleware{PublicPaths: []string{"/public"}}, "GET", "/public", 503},
		{"portal without app", provision(t), "GET", "/_huisclos/enroll", 503},
		{"token without accept_tokens", tokenRoute(t, false), "GET", "/documents?token", 401},
		{"token without app", tokenRoute(t, true), "GET", "/documents?token", 503},
		{"duplicate tokens", tokenRoute(t, true), "GET", "/documents?tokens", 400},
		{"portal api without app", provision(t), "POST", "/_huisclos/api/enroll/begin", 503},
		{"portal prefix declared public", provision(t, "/_huisclos/enroll"), "GET", "/_huisclos/enroll", 503},
		{"portal encoded bypass", provision(t), "GET", "/_huisclos/%2e%2e/admin", 400},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequest(tt.method, tt.target, nil)
			switch r.URL.RawQuery {
			case "token":
				r.Header.Set(TokenHeader, "hct_x")
			case "tokens":
				r.Header.Add(TokenHeader, "hct_x")
				r.Header.Add(strings.ToLower(TokenHeader), "hct_y")
			}
			r.URL.RawQuery = ""
			r.Header.Set("X-Access-User", "admin")
			r.Header.Set("Authorization", "Bearer sentinel-secret")
			w := httptest.NewRecorder()
			calls := 0
			next := caddyhttp.HandlerFunc(func(http.ResponseWriter, *http.Request) error {
				calls++
				return nil
			})
			if err := tt.module.ServeHTTP(w, r, next); err != nil {
				t.Fatal(err)
			}
			if calls != 0 {
				t.Fatalf("security denial called downstream %d times", calls)
			}
			if w.Code != tt.status {
				t.Errorf("got HTTP %d, want %d", w.Code, tt.status)
			}
			if w.Header().Get("Cache-Control") != "no-store" {
				t.Error("denial may be cached")
			}
			if strings.Contains(w.Body.String(), "sentinel-secret") || strings.Contains(w.Body.String(), "admin") {
				t.Error("denial reflected request data")
			}
			if r.Header.Get("X-Access-User") != "" {
				t.Error("identity header was trusted or retained")
			}
		})
	}
}

func TestPublicRequestKeepsWriterRequestAndApplicationAuthorization(t *testing.T) {
	m := provision(t, "/public")
	r := httptest.NewRequest(http.MethodGet, "/public?value=unchanged", nil)
	r.Header.Set("X-Access-User", "spoofed")
	r.Header.Set("X-Auth-Request-User", "spoofed")
	r.Header.Set("Authorization", "Bearer upstream-owned")
	w := httptest.NewRecorder()
	wantErr := errors.New("downstream failure")
	calls := 0
	next := caddyhttp.HandlerFunc(func(gotWriter http.ResponseWriter, gotRequest *http.Request) error {
		calls++
		if gotWriter != w || gotRequest != r {
			t.Error("handler wrapped writer or copied request")
		}
		if _, ok := gotWriter.(http.Flusher); !ok {
			t.Error("writer lost streaming interface")
		}
		if gotRequest.Header.Get("X-Access-User") != "" || gotRequest.Header.Get("X-Auth-Request-User") != "" {
			t.Error("client identity claims reached downstream")
		}
		if gotRequest.Header.Get("Authorization") != "Bearer upstream-owned" {
			t.Error("guard consumed upstream authorization")
		}
		if gotRequest.URL.RawQuery != "value=unchanged" {
			t.Error("guard rewrote query")
		}
		gotWriter.WriteHeader(http.StatusAccepted)
		return wantErr
	})
	if err := m.ServeHTTP(w, r, next); !errors.Is(err, wantErr) {
		t.Fatalf("downstream error was lost: %v", err)
	}
	if calls != 1 || w.Code != http.StatusAccepted {
		t.Fatalf("downstream behavior changed: calls=%d status=%d", calls, w.Code)
	}
}

func TestPublicBodiesAndLateTrailersAreRejected(t *testing.T) {
	m := provision(t, "/public")
	for _, scenario := range []string{"length", "chunked", "identity trailer", "ordinary trailer", "declared trailer"} {
		t.Run(scenario, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/public", nil)
			switch scenario {
			case "length":
				r.ContentLength = 4
			case "chunked":
				r.ContentLength = -1
				r.TransferEncoding = []string{"chunked"}
			case "identity trailer":
				r.Trailer = http.Header{"X-Access-User": nil}
			case "ordinary trailer":
				r.Trailer = http.Header{"X-Checksum": nil}
			case "declared trailer":
				r.Header.Set("Trailer", "X-Access-User")
			}
			body := new(countingBody)
			r.Body = body
			w := httptest.NewRecorder()
			next := caddyhttp.HandlerFunc(func(http.ResponseWriter, *http.Request) error {
				t.Fatal("request with body or trailers reached downstream")
				return nil
			})
			if err := m.ServeHTTP(w, r, next); err != nil {
				t.Fatal(err)
			}
			if w.Code != http.StatusBadRequest || body.reads != 0 {
				t.Errorf("got status=%d reads=%d; want 400 without consuming body", w.Code, body.reads)
			}
		})
	}
}

type countingBody struct{ reads int }

func (b *countingBody) Read([]byte) (int, error) {
	b.reads++
	return 0, io.EOF
}

func (*countingBody) Close() error { return nil }

func TestReloadInstancesDoNotShareMutablePermissions(t *testing.T) {
	old := provision(t, "/old")
	current := provision(t, "/new")
	for _, tt := range []struct {
		module *Middleware
		path   string
		status int
	}{
		{old, "/old", 204}, {old, "/new", 401},
		{current, "/new", 204}, {current, "/old", 401},
	} {
		w := httptest.NewRecorder()
		next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error {
			w.WriteHeader(http.StatusNoContent)
			return nil
		})
		if err := tt.module.ServeHTTP(w, httptest.NewRequest("GET", tt.path, nil), next); err != nil {
			t.Fatal(err)
		}
		if w.Code != tt.status {
			t.Errorf("%s got %d, want %d", tt.path, w.Code, tt.status)
		}
	}
}

func TestFailedReprovisionCannotKeepOldPermissions(t *testing.T) {
	m := provision(t, "/public")
	m.PublicPaths = []string{"/*"}
	if err := m.Provision(caddy.Context{}); err == nil {
		t.Fatal("invalid configuration unexpectedly provisioned")
	}
	w := httptest.NewRecorder()
	next := caddyhttp.HandlerFunc(func(http.ResponseWriter, *http.Request) error {
		t.Fatal("failed provision retained old public policy")
		return nil
	})
	if err := m.ServeHTTP(w, httptest.NewRequest("GET", "/public", nil), next); err != nil {
		t.Fatal(err)
	}
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("got %d, want 503", w.Code)
	}
}

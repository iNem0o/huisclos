package access

import (
	"net/http"
	"net/url"
	"sync"
	"testing"
)

func mustPolicy(t *testing.T, paths ...string) *Policy {
	t.Helper()
	p, err := NewPolicy(paths)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestPolicyIsClosedByDefault(t *testing.T) {
	p := mustPolicy(t)
	for _, path := range []string{"/", "/public", "/healthz", "/admin"} {
		if got := p.Evaluate(http.MethodGet, &url.URL{Path: path}); got != AuthenticationRequired {
			t.Errorf("unconfigured %q: got %v, want denial", path, got)
		}
	}
	if got := (Decision(0)).StatusCode(); got != http.StatusUnauthorized {
		t.Fatalf("zero decision permits access: %d", got)
	}
	if got := (Decision(255)).StatusCode(); got != http.StatusServiceUnavailable {
		t.Fatalf("unknown decision must be unavailable, got %d", got)
	}
	var absent *Policy
	if got := absent.Evaluate(http.MethodGet, &url.URL{Path: "/"}); got != Unavailable {
		t.Fatal("unprovisioned policy must fail closed")
	}
}

func TestPublicRoutesAreExactReadOnlyPaths(t *testing.T) {
	p := mustPolicy(t, "/public", "/healthz", "/folder/")
	tests := []struct {
		method string
		target string
		want   Decision
	}{
		{"GET", "/public", PublicAllowed},
		{"HEAD", "/public", PublicAllowed},
		{"GET", "/healthz?next=/admin", PublicAllowed},
		{"GET", "/publicity", AuthenticationRequired},
		{"GET", "/public/admin", AuthenticationRequired},
		{"GET", "/public/", AuthenticationRequired},
		{"GET", "/Public", AuthenticationRequired},
		{"GET", "/folder/", PublicAllowed},
		{"GET", "/folder", AuthenticationRequired},
		{"POST", "/public", AuthenticationRequired},
		{"PUT", "/public", AuthenticationRequired},
		{"PATCH", "/public", AuthenticationRequired},
		{"DELETE", "/public", AuthenticationRequired},
		{"OPTIONS", "/public", AuthenticationRequired},
		{"TRACE", "/public", AuthenticationRequired},
		{"CONNECT", "/public", AuthenticationRequired},
		{"get", "/public", AuthenticationRequired},
		{"", "/public", AuthenticationRequired},
	}
	for _, tt := range tests {
		t.Run(tt.method+tt.target, func(t *testing.T) {
			u, err := url.ParseRequestURI(tt.target)
			if err != nil {
				t.Fatal(err)
			}
			if got := p.Evaluate(tt.method, u); got != tt.want {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
}

func TestAmbiguousPathsCannotBecomePublic(t *testing.T) {
	p := mustPolicy(t, "/public")
	for _, target := range []string{
		"/%70ublic", "/%2fpublic", "/public%2f", "/%2570ublic",
		"/a/../public", "/./public", "//public", "/public//",
		"/public;ignored", "/public%00", "/public%20", "/public%5c",
		"http://other.example/public",
	} {
		t.Run(target, func(t *testing.T) {
			u, err := url.ParseRequestURI(target)
			if err != nil {
				t.Fatal(err)
			}
			if got := p.Evaluate(http.MethodGet, u); got != MalformedRequest {
				t.Errorf("got %v, want malformed denial; parsed=%#v", got, u)
			}
		})
	}
	for _, u := range []*url.URL{
		nil, {}, {Path: "public"}, {Path: "/public", Fragment: "x"},
		{Path: "/public", RawFragment: "x"}, {Path: "/public", Opaque: "//x"},
		{Path: "/public", RawPath: "/wrong"}, {Path: "/café"},
	} {
		if got := p.Evaluate(http.MethodGet, u); got != MalformedRequest {
			t.Errorf("URL %#v: got %v, want malformed denial", u, got)
		}
	}
}

func TestInvalidPublicConfigurationRejected(t *testing.T) {
	for _, paths := range [][]string{
		{""}, {"public"}, {"/public*"}, {"/public?x=1"}, {"/public#x"},
		{"//public"}, {"/a/../public"}, {"/./public"}, {"/%70ublic"},
		{"/public", "/public"}, {"/{env.PATH}"}, {"/café"},
		{"/public\\admin"}, {"/public;admin"}, {"/public\n"},
	} {
		if _, err := NewPolicy(paths); err == nil {
			t.Errorf("accepted unsafe public paths %q", paths)
		}
	}
}

func TestPolicyOwnsSnapshotAndSupportsConcurrentReads(t *testing.T) {
	paths := []string{"/public"}
	p, err := NewPolicy(paths)
	if err != nil {
		t.Fatal(err)
	}
	paths[0] = "/admin"
	if got := p.Evaluate(http.MethodGet, &url.URL{Path: "/admin"}); got != AuthenticationRequired {
		t.Fatal("mutating caller configuration changed live permissions")
	}
	var wg sync.WaitGroup
	for range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 100 {
				if got := p.Evaluate(http.MethodGet, &url.URL{Path: "/public"}); got != PublicAllowed {
					t.Errorf("concurrent read returned %v", got)
				}
			}
		}()
	}
	wg.Wait()
}

func FuzzPolicyNeverAllowsAnUndeclaredPath(f *testing.F) {
	for _, path := range []string{"/public", "/public/", "/%70ublic", "/../public", "/admin", ""} {
		f.Add(path, "GET")
	}
	p, err := NewPolicy([]string{"/public"})
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, path, method string) {
		decision := p.Evaluate(method, &url.URL{Path: path})
		if decision == PublicAllowed && (path != "/public" || (method != "GET" && method != "HEAD")) {
			t.Fatalf("undeclared request allowed: %q %q", method, path)
		}
	})
}

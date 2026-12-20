package portal

import (
	"bytes"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/iNem0o/huisclos/internal/brand"
	"github.com/iNem0o/huisclos/internal/identity"
)

// The base policy plus font-src 'self' only.
const previousPolicy = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; " +
	"img-src 'self'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'"

func TestPagePolicyOnlyAddsSameOriginFonts(t *testing.T) {
	want := strings.Replace(previousPolicy, "style-src 'self'; ", "style-src 'self'; font-src 'self'; ", 1)
	if contentSecurityPolicy != want {
		t.Fatalf("CSP changed beyond font-src 'self':\n%s", contentSecurityPolicy)
	}
}

func TestEveryPageRendersTheDefaultBrand(t *testing.T) {
	e := newEnv(t)
	b := brand.Default()
	base := brandPrefix + b.Version() + "/"
	for path := range pages {
		page := e.do(http.MethodGet, path, nil, nil)
		if page.status != http.StatusOK || page.header.Get("Content-Security-Policy") != contentSecurityPolicy ||
			page.header.Get("Cache-Control") != "no-store" {
			t.Fatalf("%s: %d %q", path, page.status, page.header.Get("Content-Security-Policy"))
		}
		body := string(page.body)
		for _, want := range []string{
			" — huisclos</title>", `<link rel="stylesheet" href="/_huisclos/assets/portal.css">`,
			`<link rel="stylesheet" href="` + base + `brand.css">`, `<link rel="icon" type="image/svg+xml" href="` + base + `favicon.svg">`,
			`<source srcset="` + base + `logo-dark-theme.svg" media="(prefers-color-scheme: dark)">`,
			`<img class="brand-logo" src="` + base + `logo-light-theme.svg" alt="huisclos">`,
			`<meta name="theme-color" media="(prefers-color-scheme: dark)" content="#0B1015">`,
		} {
			if !strings.Contains(body, want) {
				t.Errorf("%s lacks %s", path, want)
			}
		}
		for _, forbidden := range []string{"<script>", "<style", "style=", "{{", "http://", "https://"} {
			if strings.Contains(body, forbidden) {
				t.Errorf("%s contains %q", path, forbidden)
			}
		}
	}
}

func TestCustomBrandOverridesNameAndTokens(t *testing.T) {
	e := newEnv(t)
	custom, err := brand.LoadDir(filepath.Join("..", "..", "examples", "brand"), "Example")
	if err != nil {
		t.Fatal(err)
	}
	e.svc.SetBrand(custom)
	page := e.do(http.MethodGet, identity.LoginPath, nil, nil)
	body := string(page.body)
	if !strings.Contains(body, "<title>Connexion — Atelier Nord — accès</title>") ||
		!strings.Contains(body, `<span class="brand-name">Atelier Nord — accès</span>`) || strings.Contains(body, "huisclos</title>") {
		t.Fatalf("custom name not rendered:\n%s", body)
	}
	if page.header.Get("Content-Security-Policy") != contentSecurityPolicy {
		t.Fatal("a custom brand changed the page CSP")
	}
	css := e.do(http.MethodGet, brandPrefix+custom.Version()+"/brand.css", nil, nil)
	if css.status != http.StatusOK || !bytes.Contains(css.body, []byte("--hc-accent: #0B5563;")) {
		t.Fatalf("custom brand.css: %d", css.status)
	}
	if r := e.do(http.MethodGet, brandPrefix+brand.Default().Version()+"/brand.css", nil, nil); r.status != http.StatusNotFound {
		t.Errorf("the previous brand version is still served: %d", r.status)
	}
	e.svc.SetBrand(nil)
	if !strings.Contains(string(e.do(http.MethodGet, identity.LoginPath, nil, nil).body), "Connexion — huisclos") {
		t.Error("SetBrand(nil) did not restore the default brand")
	}
}

func TestBrandNameIsEscaped(t *testing.T) {
	e := newEnv(t)
	hostile, err := brand.Load(fstest.MapFS{"brand.json": {Data: []byte(`{"schema":1,"name":"Acme <script>alert(1)</script> \" '"}`)}}, "")
	if err != nil {
		t.Fatal(err)
	}
	e.svc.SetBrand(hostile)
	body := string(e.do(http.MethodGet, identity.EnrollPath, nil, nil).body)
	if strings.Contains(body, "<script>alert") || !strings.Contains(body, "Acme &lt;script&gt;alert(1)&lt;/script&gt; &#34; &#39;") {
		t.Fatalf("name not escaped:\n%s", body)
	}
	if strings.Contains(body, "<img") || !strings.Contains(body, `/default/favicon.svg`) {
		t.Error("a renamed brand without logo must show its name and keep the default favicon")
	}
}

func TestBrandAssetsAreTypedCachedAndBounded(t *testing.T) {
	e := newEnv(t)
	b := brand.Default()
	base := brandPrefix + b.Version() + "/"
	for name, contentType := range map[string]string{
		"brand.css": "text/css; charset=utf-8", "logo-light-theme.svg": "image/svg+xml", "favicon-32.png": "image/png",
		"apple-touch-icon.png": "image/png", "fonts/SpaceGrotesk-Variable.woff2": "font/woff2",
	} {
		r := e.do(http.MethodGet, base+name, nil, nil)
		file, _ := b.File(name)
		if r.status != http.StatusOK || r.header.Get("Content-Type") != contentType || !bytes.Equal(r.body, file.Data) ||
			r.header.Get("Cache-Control") != "public, max-age=31536000, immutable" || r.header.Get("ETag") != file.ETag ||
			r.header.Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("%s: %d %q %q", name, r.status, r.header.Get("Content-Type"), r.header.Get("Cache-Control"))
		}
		wantPolicy := contentSecurityPolicy
		if contentType == "image/svg+xml" {
			wantPolicy = svgPolicy
		}
		if r.header.Get("Content-Security-Policy") != wantPolicy {
			t.Errorf("%s policy: %q", name, r.header.Get("Content-Security-Policy"))
		}
		cached := e.do(http.MethodGet, base+name, nil, func(r *http.Request) { r.Header.Set("If-None-Match", file.ETag) })
		if cached.status != http.StatusNotModified || len(cached.body) != 0 {
			t.Errorf("%s revalidation: %d", name, cached.status)
		}
	}
	for _, path := range []string{
		brandPrefix + "0000000000000000/brand.css", base + "brand.json", base + "fonts/LICENSE-IBMPlexSans.txt",
		base + "../portal.css", base, brandPrefix, base + "missing.svg",
	} {
		if r := e.do(http.MethodGet, path, nil, nil); r.status != http.StatusNotFound {
			t.Errorf("%s: %d", path, r.status)
		}
	}
	if r := e.do(http.MethodGet, base+"brand.css?v=1", nil, nil); r.status != http.StatusBadRequest {
		t.Errorf("query accepted: %d", r.status)
	}
	if r := e.do(http.MethodPost, base+"brand.css", []byte("{}"), nil); r.status != http.StatusMethodNotAllowed {
		t.Errorf("POST accepted: %d", r.status)
	}
	if r := e.do(http.MethodHead, base+"brand.css", nil, nil); r.status != http.StatusOK || len(r.body) != 0 {
		t.Errorf("HEAD: %d", r.status)
	}
}

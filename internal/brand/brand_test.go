package brand

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"testing/fstest"
)

func TestDefaultBrandCompiles(t *testing.T) {
	b := Default()
	if b.Name() != "huisclos" || !regexp.MustCompile(`^[0-9a-f]{16}$`).MatchString(b.Version()) {
		t.Fatalf("default brand: %q %q", b.Name(), b.Version())
	}
	css, ok := b.File(StylesheetName)
	if !ok || css.ContentType != "text/css; charset=utf-8" {
		t.Fatal("brand.css missing")
	}
	for _, want := range []string{
		`@font-face { font-family: "Space Grotesk"; src: url("fonts/SpaceGrotesk-Variable.woff2") format("woff2"); font-weight: 300 700;`,
		"--hc-accent: #715122;", "--hc-accent: #C39A60;", "@media (prefers-color-scheme: dark)", "color-scheme: light dark;",
	} {
		if !bytes.Contains(css.Data, []byte(want)) {
			t.Errorf("brand.css lacks %q", want)
		}
	}
	for name, contentType := range map[string]string{
		"logo-light-theme.svg": "image/svg+xml", "logo-dark-theme.svg": "image/svg+xml", "favicon.svg": "image/svg+xml",
		"favicon-32.png": "image/png", "apple-touch-icon.png": "image/png", "fonts/IBMPlexSans-Regular-Latin1.woff2": "font/woff2", "fonts/IBMPlexSans-SemiBold-Latin1.woff2": "font/woff2",
	} {
		if f, ok := b.File(name); !ok || f.ContentType != contentType || len(f.Data) == 0 || f.ETag == "" {
			t.Errorf("%s: %+v", name, f.ContentType)
		}
	}
	for _, hidden := range []string{"brand.json", "fonts/LICENSE-IBMPlexSans.txt", "fonts/SOURCES.json", "../brand.go"} {
		if _, ok := b.File(hidden); ok {
			t.Errorf("%s must not be served", hidden)
		}
	}
	page := b.Page("/p/")
	if page.Stylesheet != "/p/"+b.Version()+"/brand.css" || page.LogoLight == "" || !page.LogoContainsName ||
		page.ThemeLight != "#F5F3ED" || page.ThemeDark != "#0B1015" {
		t.Fatalf("page data: %+v", page)
	}
}

// The draft kit documents these ratios; the light
// disabled text was darkened (#687781 -> #5B6A74) to pass AA on surface-raised.
func TestDefaultPaletteMatchesTheKitReport(t *testing.T) {
	light, dark := Default().tokens.light, Default().tokens.dark
	for _, c := range []struct {
		fg, bg string
		want   float64
	}{
		{dark["text"], dark["bg"], 16.02}, {light["text"], light["bg"], 14.87},
		{dark["text-muted"], dark["surface-raised"], 6.68}, {light["text-muted"], light["surface-raised"], 5.37},
		{dark["on-accent"], dark["accent"], 7.38}, {light["on-accent"], light["accent"], 7.24},
		{light["text-disabled"], light["surface-raised"], 4.68},
	} {
		if got := Contrast(c.fg, c.bg); math.Abs(got-c.want) > 0.01 {
			t.Errorf("%s on %s = %.3f, want %.2f", c.fg, c.bg, got, c.want)
		}
	}
	if Contrast("#687781", light["surface-raised"]) >= 4.5 {
		t.Error("the draft disabled colour was expected to fail AA")
	}
}

func TestExampleBrandOverridesTokensAndName(t *testing.T) {
	b, err := LoadDir(filepath.Join("..", "..", "examples", "brand"), "")
	if err != nil {
		t.Fatal(err)
	}
	if b.Name() != "Atelier Nord — accès" || b.Version() == Default().Version() {
		t.Fatalf("custom brand: %q %q", b.Name(), b.Version())
	}
	css, _ := b.File(StylesheetName)
	for _, want := range []string{"--hc-accent: #0B5563;", "--hc-accent: #6CC4D1;", "--hc-radius-md: 2px;",
		"--hc-text: #172027;", `url("default/fonts/IBMPlexMono-Regular-Latin1.woff2")`, "/* Operator stylesheet extra.css */",
		"text-transform: uppercase;"} {
		if !bytes.Contains(css.Data, []byte(want)) {
			t.Errorf("brand.css lacks %q", want)
		}
	}
	if bytes.Contains(css.Data, []byte("--hc-accent: #715122;")) {
		t.Error("the default light accent survived the override")
	}
	if _, ok := b.File("default/fonts/IBMPlexSans-Medium-Latin1.woff2"); !ok {
		t.Error("the default fonts are not inherited")
	}
	if _, ok := b.File("extra.css"); ok {
		t.Error("the operator stylesheet is served outside brand.css")
	}
	page := b.Page("/p/")
	if page.LogoContainsName || page.FaviconPNG != "" || !strings.HasSuffix(page.LogoDark, "/logo-dark.svg") {
		t.Fatalf("page data: %+v", page)
	}
}

const svgLogo = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10"><path d="M0 0h10v10z" fill="#000"/></svg>`

func baseManifest() map[string]any {
	return map[string]any{
		"schema": 1, "name": "Acme",
		"logo":   map[string]any{"light_theme": "logo.svg"},
		"tokens": map[string]any{"light": map[string]any{"accent": "#1D4ED8"}},
	}
}

func brandFS(t *testing.T, manifest map[string]any, files map[string]string) fstest.MapFS {
	t.Helper()
	data, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	fsys := fstest.MapFS{"brand.json": {Data: data}, "logo.svg": {Data: []byte(svgLogo)}}
	for name, content := range files {
		fsys[name] = &fstest.MapFile{Data: []byte(content)}
	}
	return fsys
}

func TestMinimalCustomBrand(t *testing.T) {
	b, err := Load(brandFS(t, baseManifest(), nil), "")
	if err != nil {
		t.Fatal(err)
	}
	css, _ := b.File(StylesheetName)
	if !bytes.Contains(css.Data, []byte("--hc-accent: #1D4ED8;")) || b.Name() != "Acme" {
		t.Fatal("override not applied")
	}
}

func TestOmittedFieldsComeFromDefaults(t *testing.T) {
	empty := fstest.MapFS{"brand.json": {Data: []byte(`{"schema":1}`)}}
	b, err := Load(empty, "Portail Exemple")
	if err != nil {
		t.Fatal(err)
	}
	page := b.Page("/p/")
	if b.Name() != "Portail Exemple" || page.LogoLight != "" || !strings.HasSuffix(page.FaviconSVG, "/default/favicon.svg") ||
		!strings.HasSuffix(page.AppleTouchIcon, "/default/apple-touch-icon.png") || page.ThemeDark != "#0B1015" {
		t.Fatalf("name from the relying party, default favicons, no huisclos logo under another name: %q %+v", b.Name(), page)
	}
	css, _ := b.File(StylesheetName)
	if !bytes.Contains(css.Data, []byte("--hc-accent: #715122;")) {
		t.Fatal("default tokens not inherited")
	}
	same, err := Load(empty, "")
	if err != nil {
		t.Fatal(err)
	}
	if same.Name() != "huisclos" || !strings.HasSuffix(same.Page("/p/").LogoLight, "/default/logo-light-theme.svg") ||
		!same.Page("/p/").LogoContainsName {
		t.Fatalf("without any name, the huisclos name and logo apply: %q %+v", same.Name(), same.Page("/p/"))
	}
	if _, err := Load(empty, "Bad\nName"); err == nil {
		t.Fatal("an invalid fallback name was accepted")
	}
}

func TestInvalidAndMaliciousBrandsAreRejected(t *testing.T) {
	big := strings.Repeat(" ", maxSVGBytes)
	cases := []struct {
		name   string
		mutate func(m map[string]any)
		files  map[string]string
		want   string
	}{
		{"css injection in a colour token", func(m map[string]any) {
			m["tokens"] = map[string]any{"light": map[string]any{"accent": "#fff;}body{background:url(https://evil.example/x)}"}}
		}, nil, "must be a #rgb"},
		{"css injection in a font token", func(m map[string]any) {
			m["tokens"] = map[string]any{"common": map[string]any{"font-body": `"A"; } * { background: url(//evil.example) } x {`}}
		}, nil, "font-family list"},
		{"css injection in a length token", func(m map[string]any) {
			m["tokens"] = map[string]any{"common": map[string]any{"radius-md": "1px;--x:url(//e)"}}
		}, nil, "must be a length"},
		{"unknown token", func(m map[string]any) {
			m["tokens"] = map[string]any{"light": map[string]any{"background-image": "#fff"}}
		}, nil, "unknown token"},
		{"insufficient contrast", func(m map[string]any) {
			m["tokens"] = map[string]any{"light": map[string]any{"accent": "#DDDDDD"}}
		}, nil, "insufficient contrast"},
		{"oversized svg", nil, map[string]string{"logo.svg": strings.Replace(svgLogo, "<path", big+"<path", 1)}, "exceeds"},
		{"disallowed extension", func(m map[string]any) { m["logo"] = map[string]any{"light_theme": "logo.gif"} },
			map[string]string{"logo.gif": "GIF89a"}, "must be one of"},
		{"script as a logo", func(m map[string]any) { m["logo"] = map[string]any{"light_theme": "logo.js"} },
			map[string]string{"logo.js": "alert(1)"}, "must be one of"},
		{"svg with script", nil, map[string]string{"logo.svg": `<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>`}, "<script> is not allowed"},
		{"svg with event handler", nil, map[string]string{"logo.svg": `<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"/>`}, "event handler"},
		{"svg with foreignObject", nil, map[string]string{"logo.svg": `<svg xmlns="http://www.w3.org/2000/svg"><foreignObject/></svg>`}, "not allowed"},
		{"svg with prefixed html", nil, map[string]string{"logo.svg": `<svg xmlns="http://www.w3.org/2000/svg" xmlns:h="http://www.w3.org/1999/xhtml"><h:script/></svg>`}, "not allowed"},
		{"svg with external link", nil, map[string]string{"logo.svg": `<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink"><use xlink:href="https://evil.example/a.svg#x"/></svg>`}, "same document"},
		{"svg with javascript url", nil, map[string]string{"logo.svg": `<svg xmlns="http://www.w3.org/2000/svg"><use href="javascript:alert(1)"/></svg>`}, "same document"},
		{"svg with external paint", nil, map[string]string{"logo.svg": `<svg xmlns="http://www.w3.org/2000/svg"><path fill="url(https://evil.example/p)"/></svg>`}, "external resource"},
		{"svg with style element", nil, map[string]string{"logo.svg": `<svg xmlns="http://www.w3.org/2000/svg"><style>path{fill:red}</style></svg>`}, "<style> is not allowed"},
		{"svg with style attribute", nil, map[string]string{"logo.svg": `<svg xmlns="http://www.w3.org/2000/svg" style="fill:red"/>`}, "style attributes"},
		{"svg with entities", nil, map[string]string{"logo.svg": `<?xml version="1.0"?><!DOCTYPE svg [<!ENTITY a "aaaa">]><svg xmlns="http://www.w3.org/2000/svg">&a;</svg>`}, "DOCTYPE"},
		{"svg without namespace", nil, map[string]string{"logo.svg": `<svg><path/></svg>`}, "must declare xmlns"},
		{"html disguised as svg", nil, map[string]string{"logo.svg": `<html><script>alert(1)</script></html>`}, "single <svg> root"},
		{"fake png", func(m map[string]any) { m["logo"] = map[string]any{"light_theme": "logo.png"} },
			map[string]string{"logo.png": svgLogo}, "not a valid PNG"},
		{"fake woff2", func(m map[string]any) {
			m["fonts"] = []any{map[string]any{"family": "Acme Sans", "file": "acme.woff2"}}
		}, map[string]string{"acme.woff2": strings.Repeat("x", 64)}, "not a WOFF2"},
		{"font family collision", func(m map[string]any) {
			m["fonts"] = []any{map[string]any{"family": "IBM Plex Sans", "file": "acme.woff2"}}
		}, map[string]string{"acme.woff2": "wOF2" + strings.Repeat("x", 60)}, "already provided"},
		{"font family injection", func(m map[string]any) {
			m["fonts"] = []any{map[string]any{"family": `A"; } body { x: "`, "file": "acme.woff2"}}
		}, nil, "family must match"},
		{"path traversal", func(m map[string]any) { m["logo"] = map[string]any{"light_theme": "../secret.svg"} }, nil, "not an allowed file name"},
		{"absolute path", func(m map[string]any) { m["logo"] = map[string]any{"light_theme": "/etc/logo.svg"} }, nil, "not an allowed file name"},
		{"deep path", func(m map[string]any) { m["logo"] = map[string]any{"light_theme": "a/b/logo.svg"} }, nil, "not an allowed file name"},
		{"reserved name", func(m map[string]any) { m["css"] = "brand.css" }, nil, "not an allowed file name"},
		{"inherited namespace", func(m map[string]any) { m["logo"] = map[string]any{"light_theme": "default/logo.svg"} }, nil, "not an allowed file name"},
		{"missing file", func(m map[string]any) { m["logo"] = map[string]any{"light_theme": "absent.svg"} }, nil, "absent.svg"},
		{"css import", func(m map[string]any) { m["css"] = "extra.css" }, map[string]string{"extra.css": `@import "https://evil.example/x.css";`}, "@import"},
		{"css external url", func(m map[string]any) { m["css"] = "extra.css" }, map[string]string{"extra.css": `body { background: url(https://evil.example/t.png) }`}, "does not name a file"},
		{"css protocol-relative url", func(m map[string]any) { m["css"] = "extra.css" }, map[string]string{"extra.css": `body { background: URL( '//evil.example/t' ) }`}, "does not name a file"},
		{"css escape obfuscation", func(m map[string]any) { m["css"] = "extra.css" }, map[string]string{"extra.css": `body { background: u\72l(//evil.example) }`}, "backslash"},
		{"css image-set", func(m map[string]any) { m["css"] = "extra.css" }, map[string]string{"extra.css": `body { background: image-set("//evil.example/x" 1x) }`}, "image-set("},
		{"css undeclared file", func(m map[string]any) { m["css"] = "extra.css" }, map[string]string{"extra.css": `body { background: url("other.png") }`}, "does not name a file"},
		{"css html breakout", func(m map[string]any) { m["css"] = "extra.css" }, map[string]string{"extra.css": `</style><script>alert(1)</script>`}, "not allowed"},
		{"unknown manifest field", func(m map[string]any) { m["script"] = "x.js" }, nil, "unknown field"},
		{"wrong schema", func(m map[string]any) { m["schema"] = 2 }, nil, "schema must be 1"},
		{"blank name", func(m map[string]any) { m["name"] = " " }, nil, "name must be"},
		{"name with newline", func(m map[string]any) { m["name"] = "Acme\nInjected" }, nil, "name must be"},
		{"name with line separator", func(m map[string]any) { m["name"] = "Acme\u2028Injected" }, nil, "name must be"},
		{"name too long", func(m map[string]any) { m["name"] = strings.Repeat("é", 65) }, nil, "name must be"},
		{"logo without light theme", func(m map[string]any) { m["logo"] = map[string]any{"dark_theme": "logo.svg"} }, nil, "light_theme is required"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m := baseManifest()
			if c.mutate != nil {
				c.mutate(m)
			}
			_, err := Load(brandFS(t, m, c.files), "")
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("error %v, want %q", err, c.want)
			}
		})
	}
}

func TestManifestLimitsAndShape(t *testing.T) {
	huge := fstest.MapFS{"brand.json": {Data: bytes.Repeat([]byte(" "), maxManifestBytes+1)}}
	if _, err := Load(huge, ""); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("oversized manifest: %v", err)
	}
	trailing := fstest.MapFS{"brand.json": {Data: []byte(`{"schema":1,"name":"A"} {}`)}}
	if _, err := Load(trailing, ""); err == nil || !strings.Contains(err.Error(), "trailing") {
		t.Fatalf("trailing data: %v", err)
	}
	directory := fstest.MapFS{"brand.json": {Mode: fs.ModeDir}}
	if _, err := Load(directory, ""); err == nil {
		t.Fatal("a directory was accepted as brand.json")
	}
	if _, err := Load(fstest.MapFS{}, ""); err == nil {
		t.Fatal("a missing brand.json was accepted")
	}
}

func TestBrandDirCannotEscapeThroughSymlinks(t *testing.T) {
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "logo.svg"), []byte(svgLogo), 0o600); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "brand.json"), []byte(`{"schema":1,"name":"A","logo":{"light_theme":"logo.svg"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "logo.svg"), filepath.Join(dir, "logo.svg")); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadDir(dir, ""); err == nil {
		t.Fatal("a symbolic link escaped brand_dir")
	}
	if _, err := LoadDir(filepath.Join(dir, "absent"), ""); err == nil {
		t.Fatal("a missing brand_dir was accepted")
	}
}

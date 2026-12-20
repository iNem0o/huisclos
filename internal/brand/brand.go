// Package brand compiles the visual identity of the portal: the
// embedded huisclos brand, or an operator brand directory validated when the
// configuration is provisioned. Everything served comes out of compile:
// token values match strict grammars, SVG and PNG files are parsed, font files
// are checked, and the stylesheet is generated here. An invalid brand is an
// error, never a silent fallback to the default.
package brand

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"regexp"
	"sort"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"
)

//go:embed default
var embedded embed.FS

// SchemaVersion is the only accepted brand.json "schema" value.
const SchemaVersion = 1

// Limits of an operator brand. The embedded brand obeys them too.
const (
	ManifestName     = "brand.json"
	StylesheetName   = "brand.css"
	maxManifestBytes = 64 << 10
	maxSVGBytes      = 256 << 10
	maxPNGBytes      = 512 << 10
	maxFontBytes     = 512 << 10
	maxCSSBytes      = 64 << 10
	maxTotalBytes    = 4 << 20
	maxFonts         = 8
	maxImages        = 8
	maxPNGSide       = 2048
	maxNameRunes     = 64
	inheritedPrefix  = "default/"
)

// File is one servable brand file.
type File struct {
	ContentType string
	Data        []byte
	ETag        string // strong validator, quoted
}

// Brand is an immutable, validated identity. It is safe for concurrent use.
type Brand struct {
	name    string
	version string
	files   map[string]File
	logo    logoSpec
	favicon faviconSpec
	theme   [2]string // light and dark background, for <meta name="theme-color">
	faces   []fontSpec
	tokens  tokenSnapshot
}

type tokenSnapshot struct{ common, light, dark map[string]string }

// Page is what the portal templates need. html/template escapes every field
// on output; URLs are built from validated file names only.
type Page struct {
	Name             string
	Stylesheet       string
	LogoLight        string
	LogoDark         string
	LogoContainsName bool
	FaviconSVG       string
	FaviconPNG       string
	AppleTouchIcon   string
	ThemeLight       string
	ThemeDark        string
}

type manifest struct {
	Schema  int          `json:"schema"`
	Name    string       `json:"name"`
	Logo    *logoSpec    `json:"logo"`
	Favicon *faviconSpec `json:"favicon"`
	Fonts   []fontSpec   `json:"fonts"`
	Images  []string     `json:"images"`
	Tokens  tokenSets    `json:"tokens"`
	CSS     string       `json:"css"`
}

type logoSpec struct {
	LightTheme   string `json:"light_theme"`
	DarkTheme    string `json:"dark_theme"`
	ContainsName bool   `json:"contains_name"`
}

type faviconSpec struct {
	SVG            string `json:"svg"`
	PNG            string `json:"png"`
	AppleTouchIcon string `json:"apple_touch_icon"`
}

type fontSpec struct {
	Family string `json:"family"`
	File   string `json:"file"`
	Weight string `json:"weight"`
	Style  string `json:"style"`
}

type tokenSets struct {
	Common map[string]string `json:"common"`
	Light  map[string]string `json:"light"`
	Dark   map[string]string `json:"dark"`
}

var defaultBrand = sync.OnceValue(func() *Brand {
	sub, err := fs.Sub(embedded, "default")
	if err != nil {
		panic(err)
	}
	b, err := compile(sub, nil, "")
	if err != nil {
		panic(fmt.Sprintf("embedded brand is invalid: %v", err))
	}
	return b
})

// Default returns the embedded huisclos brand.
func Default() *Brand { return defaultBrand() }

// LoadDir compiles the operator brand stored in dir (brand_dir). Reads are
// confined to dir: a symbolic link cannot point outside of it. fallbackName
// (the relying party display name) is used when brand.json has no name.
func LoadDir(dir, fallbackName string) (*Brand, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("brand: open brand_dir: %w", err)
	}
	defer root.Close()
	return Load(root.FS(), fallbackName)
}

// Load compiles an operator brand over the embedded one. Whatever brand.json
// leaves out comes from the default: tokens, fonts and favicons; the name
// falls back to fallbackName, then to the default name. The huisclos logo is
// kept only while the name stays the default one: it contains that name.
func Load(fsys fs.FS, fallbackName string) (*Brand, error) {
	return compile(fsys, Default(), fallbackName)
}

// Name is the product name shown in titles and headers.
func (b *Brand) Name() string { return b.name }

// Version identifies the content of every served file; it is part of the
// asset URLs, which can therefore be cached as immutable.
func (b *Brand) Version() string { return b.version }

// File returns a servable file by its name relative to the brand directory.
func (b *Brand) File(name string) (File, bool) {
	f, ok := b.files[name]
	return f, ok
}

// Page returns the template data; prefix is the URL under which Version()
// directories are served, ending with a slash.
func (b *Brand) Page(prefix string) Page {
	base := prefix + b.version + "/"
	url := func(name string) string {
		if name == "" {
			return ""
		}
		return base + name
	}
	return Page{
		Name: b.name, Stylesheet: base + StylesheetName,
		LogoLight: url(b.logo.LightTheme), LogoDark: url(b.logo.DarkTheme), LogoContainsName: b.logo.ContainsName,
		FaviconSVG: url(b.favicon.SVG), FaviconPNG: url(b.favicon.PNG), AppleTouchIcon: url(b.favicon.AppleTouchIcon),
		ThemeLight: b.theme[0], ThemeDark: b.theme[1],
	}
}

var (
	fileName   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}(?:/[A-Za-z0-9][A-Za-z0-9_.-]{0,63})?$`)
	familyName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$`)
	fontWeight = regexp.MustCompile(`^[1-9]00(?: [1-9]00)?$`)
)

type compiler struct {
	fsys  fs.FS
	files map[string]File
	total int
}

// add reads, checks and registers one referenced file.
func (c *compiler) add(field, name string, extensions ...string) error {
	if name == "" {
		return nil
	}
	if !fileName.MatchString(name) || strings.HasPrefix(name, inheritedPrefix) ||
		name == ManifestName || name == StylesheetName {
		return fmt.Errorf("brand: %s %q is not an allowed file name ([A-Za-z0-9_.-], at most one sub-directory)", field, name)
	}
	extension := strings.ToLower(path.Ext(name))
	allowed := false
	for _, e := range extensions {
		allowed = allowed || extension == e
	}
	if !allowed {
		return fmt.Errorf("brand: %s %q must be one of %s", field, name, strings.Join(extensions, ", "))
	}
	if _, done := c.files[name]; done {
		return nil
	}
	limits := map[string]int64{".svg": maxSVGBytes, ".png": maxPNGBytes, ".woff2": maxFontBytes, ".css": maxCSSBytes}
	data, err := readBounded(c.fsys, name, limits[extension])
	if err != nil {
		return fmt.Errorf("brand: %s: %w", field, err)
	}
	var contentType string
	switch extension {
	case ".svg":
		contentType, err = "image/svg+xml", checkSVG(data)
	case ".png":
		contentType, err = "image/png", checkPNG(data)
	case ".woff2":
		contentType, err = "font/woff2", checkWOFF2(data)
	case ".css":
		contentType = "text/css; charset=utf-8" // checked once every url() target is known
	}
	if err != nil {
		return fmt.Errorf("brand: %s %q: %w", field, name, err)
	}
	c.total += len(data)
	if c.total > maxTotalBytes {
		return fmt.Errorf("brand: referenced files exceed %d bytes in total", maxTotalBytes)
	}
	c.files[name] = newFile(contentType, data)
	return nil
}

// inherit serves a file of the default brand under default/ and returns its
// new name ("" stays "").
func (c *compiler) inherit(base *Brand, name string) string {
	if name == "" {
		return ""
	}
	c.files[inheritedPrefix+name] = base.files[name]
	return inheritedPrefix + name
}

func newFile(contentType string, data []byte) File {
	sum := sha256.Sum256(data)
	return File{ContentType: contentType, Data: data, ETag: `"` + hex.EncodeToString(sum[:12]) + `"`}
}

func readBounded(fsys fs.FS, name string, limit int64) ([]byte, error) {
	f, err := fsys.Open(name)
	if err != nil {
		return nil, fmt.Errorf("read %q: %w", name, err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("read %q: %w", name, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%q is not a regular file", name)
	}
	if info.Size() > limit {
		return nil, fmt.Errorf("%q exceeds the %d byte limit", name, limit)
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, fmt.Errorf("read %q: %w", name, err)
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%q exceeds the %d byte limit", name, limit)
	}
	return data, nil
}

func decodeManifest(fsys fs.FS) (manifest, error) {
	var m manifest
	data, err := readBounded(fsys, ManifestName, maxManifestBytes)
	if err != nil {
		return m, fmt.Errorf("brand: %w", err)
	}
	if !utf8.Valid(data) {
		return m, errors.New("brand: brand.json is not valid UTF-8")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&m); err != nil {
		return m, fmt.Errorf("brand: brand.json: %w", err)
	}
	if decoder.More() {
		return m, errors.New("brand: brand.json has trailing data")
	}
	if m.Schema != SchemaVersion {
		return m, fmt.Errorf("brand: brand.json schema must be %d", SchemaVersion)
	}
	return m, nil
}

func validName(name string) bool {
	if name != strings.TrimSpace(name) || name == "" || utf8.RuneCountInString(name) > maxNameRunes {
		return false
	}
	for _, r := range name {
		if unicode.IsControl(r) || r == '\u2028' || r == '\u2029' {
			return false
		}
	}
	return true
}

// compile builds a brand. base == nil compiles the embedded brand, which
// must declare every token; otherwise the manifest overrides base.
func compile(fsys fs.FS, base *Brand, fallbackName string) (*Brand, error) {
	m, err := decodeManifest(fsys)
	if err != nil {
		return nil, err
	}
	if m.Name == "" && base != nil {
		m.Name = strings.TrimSpace(fallbackName)
		if m.Name == "" {
			m.Name = base.name
		}
	}
	if !validName(m.Name) {
		return nil, fmt.Errorf("brand: name must be 1 to %d characters without control characters or surrounding spaces", maxNameRunes)
	}
	c := &compiler{fsys: fsys, files: make(map[string]File)}
	b := &Brand{name: m.Name}
	if m.Logo != nil {
		if m.Logo.LightTheme == "" {
			return nil, errors.New("brand: logo.light_theme is required when logo is declared")
		}
		if m.Logo.DarkTheme == "" {
			m.Logo.DarkTheme = m.Logo.LightTheme
		}
		if err := c.add("logo.light_theme", m.Logo.LightTheme, ".svg", ".png"); err != nil {
			return nil, err
		}
		if err := c.add("logo.dark_theme", m.Logo.DarkTheme, ".svg", ".png"); err != nil {
			return nil, err
		}
		b.logo = *m.Logo
	}
	if m.Favicon != nil {
		if err := errors.Join(c.add("favicon.svg", m.Favicon.SVG, ".svg"), c.add("favicon.png", m.Favicon.PNG, ".png"),
			c.add("favicon.apple_touch_icon", m.Favicon.AppleTouchIcon, ".png")); err != nil {
			return nil, err
		}
		b.favicon = *m.Favicon
	}
	if base != nil {
		if m.Logo == nil && m.Name == base.name {
			b.logo = base.logo
			b.logo.LightTheme, b.logo.DarkTheme = c.inherit(base, base.logo.LightTheme), c.inherit(base, base.logo.DarkTheme)
		}
		if m.Favicon == nil {
			b.favicon = faviconSpec{SVG: c.inherit(base, base.favicon.SVG), PNG: c.inherit(base, base.favicon.PNG),
				AppleTouchIcon: c.inherit(base, base.favicon.AppleTouchIcon)}
		}
	}
	faces, err := c.fonts(m.Fonts, base)
	if err != nil {
		return nil, err
	}
	common, light, dark, err := resolveTokens(m.Tokens, base)
	if err != nil {
		return nil, err
	}
	if err := checkContrast(light, dark); err != nil {
		return nil, err
	}
	b.theme = [2]string{light["bg"], dark["bg"]}
	if len(m.Images) > maxImages {
		return nil, fmt.Errorf("brand: at most %d images may be declared", maxImages)
	}
	for i, name := range m.Images {
		if err := c.add(fmt.Sprintf("images[%d]", i), name, ".svg", ".png"); err != nil {
			return nil, err
		}
	}
	var extra []byte
	if m.CSS != "" {
		if err := c.add("css", m.CSS, ".css"); err != nil {
			return nil, err
		}
		extra = c.files[m.CSS].Data
		delete(c.files, m.CSS) // served only inside brand.css
		if err := checkCSS(extra, c.files); err != nil {
			return nil, fmt.Errorf("brand: css %q: %w", m.CSS, err)
		}
	}
	c.files[StylesheetName] = newFile("text/css; charset=utf-8", stylesheet(faces, common, light, dark, m.CSS, extra))
	b.files = c.files
	b.version = version(c.files)
	b.faces = faces
	b.tokens = tokenSnapshot{common: common, light: light, dark: dark}
	return b, nil
}

// fonts registers the declared font files and returns the @font-face list;
// an operator brand inherits the embedded fonts under default/.
func (c *compiler) fonts(declared []fontSpec, base *Brand) ([]fontSpec, error) {
	if len(declared) > maxFonts {
		return nil, fmt.Errorf("brand: at most %d fonts may be declared", maxFonts)
	}
	var faces []fontSpec
	families := make(map[string]bool)
	if base != nil {
		for _, face := range base.faces {
			face.File = c.inherit(base, face.File)
			faces = append(faces, face)
			families[strings.ToLower(face.Family)] = true
		}
	}
	for i, face := range declared {
		field := fmt.Sprintf("fonts[%d]", i)
		if !familyName.MatchString(face.Family) {
			return nil, fmt.Errorf("brand: %s.family must match [A-Za-z0-9 ._-], at most 64 characters", field)
		}
		if families[strings.ToLower(face.Family)] {
			return nil, fmt.Errorf("brand: %s.family %q is already provided by the default brand", field, face.Family)
		}
		if face.Weight == "" {
			face.Weight = "400"
		}
		if !fontWeight.MatchString(face.Weight) {
			return nil, fmt.Errorf("brand: %s.weight must be a weight (\"400\") or a range (\"300 700\")", field)
		}
		if face.Style == "" {
			face.Style = "normal"
		}
		if face.Style != "normal" && face.Style != "italic" {
			return nil, fmt.Errorf("brand: %s.style must be normal or italic", field)
		}
		if face.File == "" {
			return nil, fmt.Errorf("brand: %s.file is required", field)
		}
		if err := c.add(field+".file", face.File, ".woff2"); err != nil {
			return nil, err
		}
		faces = append(faces, face)
	}
	return faces, nil
}

func version(files map[string]File) string {
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	digest := sha256.New()
	for _, name := range names {
		f := files[name]
		fmt.Fprintf(digest, "%s\x00%s\x00%s\x00", name, f.ContentType, f.ETag)
	}
	return hex.EncodeToString(digest.Sum(nil)[:8])
}

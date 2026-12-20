package brand

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Token grammars. A value is written into brand.css only after matching one
// of them in full: no quote, semicolon, brace, backslash or function can
// reach the stylesheet, so a token cannot inject CSS.
var (
	colorValue  = regexp.MustCompile(`^#(?:[0-9A-Fa-f]{3}|[0-9A-Fa-f]{6})$`)
	lengthValue = regexp.MustCompile(`^(?:0|[0-9]{1,3}(?:\.[0-9]{1,4})?(?:px|rem|em))$`)
	weightValue = regexp.MustCompile(`^[1-9]00$`)
	ratioValue  = regexp.MustCompile(`^[0-9](?:\.[0-9]{1,3})?$`)
	familyItem  = `(?:"[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}"|[A-Za-z][A-Za-z0-9-]{0,63})`
	familyValue = regexp.MustCompile(`^` + familyItem + `(?: *, *` + familyItem + `){0,7}$`)
)

type grammar struct {
	name  string
	value *regexp.Regexp
}

var (
	color  = grammar{"a #rgb or #rrggbb colour", colorValue}
	length = grammar{"a length (0, px, rem or em)", lengthValue}
	weight = grammar{"a font weight (100 to 900)", weightValue}
	ratio  = grammar{"a unitless number (0 to 9.999)", ratioValue}
	family = grammar{"a font-family list of quoted names and keywords", familyValue}
)

// commonTokens apply to both colour schemes.
var commonTokens = map[string]grammar{
	"font-display": family, "font-body": family, "font-mono": family,
	"size-sm": length, "size-md": length, "size-lg": length, "size-xl": length,
	"line-body": ratio, "line-heading": ratio, "weight-medium": weight, "weight-heading": weight,
	"radius-sm": length, "radius-md": length, "radius-lg": length,
	"space-1": length, "space-2": length, "space-3": length, "space-4": length,
	"space-5": length, "space-6": length, "space-8": length,
	"control-height": length, "control-height-compact": length, "focus-width": length, "focus-offset": length,
	"card-max": length, "logo-height": length,
}

// themeTokens are colours, declared once per colour scheme.
var themeTokens = map[string]grammar{
	"bg": color, "surface": color, "surface-raised": color, "text": color, "text-muted": color,
	"text-disabled": color, "border": color, "border-strong": color, "accent": color, "accent-hover": color,
	"on-accent": color, "success": color, "success-soft": color, "danger": color, "danger-soft": color,
	"warning": color, "warning-soft": color, "focus": color, "selection-bg": color, "selection-text": color,
}

// resolveTokens validates the declared tokens and merges them over base.
func resolveTokens(declared tokenSets, base *Brand) (common, light, dark map[string]string, err error) {
	merge := func(scope string, values map[string]string, registry map[string]grammar, inherited map[string]string) (map[string]string, error) {
		out := make(map[string]string, len(registry))
		for k, v := range inherited {
			out[k] = v
		}
		for key, value := range values {
			g, known := registry[key]
			if !known {
				return nil, fmt.Errorf("brand: unknown token tokens.%s.%s", scope, key)
			}
			if !g.value.MatchString(value) {
				return nil, fmt.Errorf("brand: token tokens.%s.%s must be %s", scope, key, g.name)
			}
			out[key] = value
		}
		for key := range registry {
			if out[key] == "" {
				return nil, fmt.Errorf("brand: token tokens.%s.%s is missing", scope, key)
			}
		}
		return out, nil
	}
	var inherited tokenSnapshot
	if base != nil {
		inherited = base.tokens
	}
	if common, err = merge("common", declared.Common, commonTokens, inherited.common); err != nil {
		return
	}
	if light, err = merge("light", declared.Light, themeTokens, inherited.light); err != nil {
		return
	}
	dark, err = merge("dark", declared.Dark, themeTokens, inherited.dark)
	return
}

// contrastPair is a foreground/background pair the portal really draws.
type contrastPair struct {
	fg, bg  string
	minimum float64 // WCAG 2.2 AA: 4.5 for text, 3 for UI components and focus
}

var contrastPairs = []contrastPair{
	{"text", "bg", 4.5}, {"text", "surface", 4.5}, {"text", "surface-raised", 4.5},
	{"text-muted", "bg", 4.5}, {"text-muted", "surface", 4.5},
	{"accent", "surface", 4.5}, {"accent", "surface-raised", 4.5},
	{"on-accent", "accent", 4.5}, {"on-accent", "accent-hover", 4.5},
	{"text-disabled", "surface-raised", 4.5},
	{"danger", "surface", 4.5}, {"danger", "danger-soft", 4.5},
	{"success", "surface", 4.5}, {"success", "success-soft", 4.5},
	{"warning", "warning-soft", 4.5}, {"text", "warning-soft", 4.5},
	{"selection-text", "selection-bg", 4.5},
	{"border-strong", "surface", 3}, {"border-strong", "bg", 3},
	{"focus", "surface", 3}, {"focus", "bg", 3},
}

// checkContrast refuses a palette below WCAG AA for a pair the portal uses.
func checkContrast(light, dark map[string]string) error {
	var problems []error
	for _, scheme := range []struct {
		name   string
		tokens map[string]string
	}{{"light", light}, {"dark", dark}} {
		for _, p := range contrastPairs {
			ratio := Contrast(scheme.tokens[p.fg], scheme.tokens[p.bg])
			if ratio < p.minimum {
				problems = append(problems, fmt.Errorf("%s: %s on %s is %.2f:1, below %.1f:1", scheme.name, p.fg, p.bg, ratio, p.minimum))
			}
		}
	}
	if len(problems) > 0 {
		return fmt.Errorf("brand: insufficient contrast (WCAG 2.2 AA): %w", errors.Join(problems...))
	}
	return nil
}

// Contrast returns the WCAG contrast ratio of two #rgb or #rrggbb colours.
func Contrast(a, b string) float64 {
	la, lb := luminance(a), luminance(b)
	if la < lb {
		la, lb = lb, la
	}
	return (la + 0.05) / (lb + 0.05)
}

func luminance(hex string) float64 {
	hex = strings.TrimPrefix(hex, "#")
	if len(hex) == 3 {
		hex = string([]byte{hex[0], hex[0], hex[1], hex[1], hex[2], hex[2]})
	}
	var channels [3]float64
	for i := range channels {
		v, _ := strconv.ParseUint(hex[2*i:2*i+2], 16, 8)
		c := float64(v) / 255
		if c <= 0.04045 {
			channels[i] = c / 12.92
		} else {
			channels[i] = math.Pow((c+0.055)/1.055, 2.4)
		}
	}
	return 0.2126*channels[0] + 0.7152*channels[1] + 0.0722*channels[2]
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// stylesheet generates brand.css. Every interpolated value has matched a
// grammar above; file names matched fileName.
func stylesheet(faces []fontSpec, common, light, dark map[string]string, extraName string, extra []byte) []byte {
	var css bytes.Buffer
	css.WriteString("/* Generated by huisclos from the active brand. */\n")
	for _, f := range faces {
		fmt.Fprintf(&css, "@font-face { font-family: \"%s\"; src: url(\"%s\") format(\"woff2\"); font-weight: %s; font-style: %s; font-display: swap; }\n",
			f.Family, f.File, f.Weight, f.Style)
	}
	css.WriteString(":root {\n  color-scheme: light dark;\n")
	for _, k := range sortedKeys(common) {
		fmt.Fprintf(&css, "  --hc-%s: %s;\n", k, common[k])
	}
	for _, k := range sortedKeys(light) {
		fmt.Fprintf(&css, "  --hc-%s: %s;\n", k, light[k])
	}
	css.WriteString("}\n@media (prefers-color-scheme: dark) {\n  :root {\n")
	for _, k := range sortedKeys(dark) {
		fmt.Fprintf(&css, "    --hc-%s: %s;\n", k, dark[k])
	}
	css.WriteString("  }\n}\n")
	if len(extra) > 0 {
		fmt.Fprintf(&css, "/* Operator stylesheet %s */\n", extraName)
		css.Write(extra)
		if extra[len(extra)-1] != '\n' {
			css.WriteByte('\n')
		}
	}
	return css.Bytes()
}

var (
	cssURL       = regexp.MustCompile(`(?i)url\(\s*(?:"([^"]*)"|'([^']*)'|([^\s"'()]*))\s*\)`)
	cssForbidden = []string{"@import", "@namespace", "image-set(", "src(", "expression(", "javascript:",
		"vbscript:", "</", "<!--"}
)

// checkCSS accepts an operator stylesheet that cannot fetch anything but the
// brand's own files. The CSP (same origin only) is the second barrier.
func checkCSS(data []byte, files map[string]File) error {
	if !utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0 {
		return errors.New("must be UTF-8 text without NUL")
	}
	if bytes.IndexByte(data, '\\') >= 0 {
		return errors.New("backslash escapes are not allowed")
	}
	lower := strings.ToLower(string(data))
	for _, word := range cssForbidden {
		if strings.Contains(lower, word) {
			return fmt.Errorf("%q is not allowed", word)
		}
	}
	matches := cssURL.FindAllStringSubmatchIndex(lower, -1)
	if strings.Count(lower, "url(") != len(matches) {
		return errors.New("every url() must name a brand file, quoted or bare")
	}
	for _, m := range cssURL.FindAllStringSubmatch(string(data), -1) {
		target := m[1] + m[2] + m[3]
		if _, ok := files[target]; !ok || target == StylesheetName {
			return fmt.Errorf("url(%q) does not name a file declared in brand.json", target)
		}
	}
	return nil
}

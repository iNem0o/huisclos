//go:build browser

package browser

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/emulation"
	"github.com/chromedp/chromedp"
)

// Automated accessibility review of the portal pages: the
// vendored axe-core engine (testdata/axe-core/README.md) runs inside the
// real page, under the portal's strict CSP, through Runtime.evaluate. The CSP
// is never bypassed: DevTools evaluation is not a page script.

//go:embed testdata/axe-core/axe.min.js
var axeSource string

const (
	axeVersion = "4.14.0"
	axeSHA256  = "20c09fe157a8a34a30e241aaa1fcdade657734f08ab379ecfbeb7d45cc46e878"
)

// axeTags selects WCAG 2.0/2.1/2.2 levels A and AA plus Deque's best practices.
var axeTags = []string{"wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"}

type axeViolation struct {
	ID      string   `json:"id"`
	Impact  string   `json:"impact"`
	Help    string   `json:"help"`
	Targets []string `json:"targets"`
}

type axeResult struct {
	Version    string         `json:"version"`
	Violations []axeViolation `json:"violations"`
	Incomplete []string       `json:"incomplete"`
}

// a11yVariant is one rendering of a page: colour scheme and viewport.
type a11yVariant struct {
	name          string
	scheme        string
	width, height int64
	mobile        bool
}

var a11yVariants = []a11yVariant{
	{"light-mobile", "light", 390, 844, true},
	{"dark-mobile", "dark", 390, 844, true},
	{"light-desktop", "light", 1280, 900, false},
	{"dark-desktop", "dark", 1280, 900, false},
}

// runAxe injects axe-core once per document and returns the analysis of the
// current page. Only rule identifiers, impacts, generic help texts and CSS
// selectors leave the page: never node HTML, which may hold a secret.
func runAxe(t *testing.T, ctx context.Context) axeResult {
	t.Helper()
	digest := sha256.Sum256([]byte(axeSource))
	if hex.EncodeToString(digest[:]) != axeSHA256 {
		t.Fatal("vendored axe.min.js does not match its recorded SHA-256")
	}
	if !eval[bool](t, ctx, `typeof window.axe === "object"`) {
		if _, err := chromedp.Run(ctx, chromedp.Evaluate[bool](axeSource+"\n;true")); err != nil {
			t.Fatalf("inject axe-core: %v", err)
		}
	}
	tags, _ := json.Marshal(axeTags)
	raw, err := chromedp.Run(ctx, chromedp.Evaluate[string](`(async () => {
		const r = await axe.run(document, {runOnly: {type: "tag", values: `+string(tags)+`}});
		return JSON.stringify({
			version: axe.version,
			violations: r.violations.map((v) => ({id: v.id, impact: v.impact || "", help: v.help,
				targets: v.nodes.slice(0, 10).map((n) => n.target.join(" "))})),
			incomplete: r.incomplete.map((v) => v.id),
		});
	})()`, chromedp.EvalAwaitPromise))
	if err != nil {
		t.Fatalf("axe.run: %v", err)
	}
	var result axeResult
	if err := json.Unmarshal([]byte(raw), &result); err != nil {
		t.Fatalf("axe result: %v", err)
	}
	if result.Version != axeVersion {
		t.Fatalf("axe-core version %q, want %q", result.Version, axeVersion)
	}
	return result
}

func describe(violations []axeViolation) string {
	var b strings.Builder
	for _, v := range violations {
		fmt.Fprintf(&b, "\n  - %s (%s): %s\n      %s", v.ID, v.impact(), v.Help, strings.Join(v.Targets, "\n      "))
	}
	return b.String()
}

func (v axeViolation) impact() string {
	if v.Impact == "" {
		return "unknown"
	}
	return v.Impact
}

// emulate sets the colour scheme and viewport of the page in ctx.
func emulate(t *testing.T, ctx context.Context, variant a11yVariant) {
	t.Helper()
	action := chromedp.Action[chromedp.Void](func(ctx context.Context, target *chromedp.Target) (chromedp.Void, error) {
		if _, err := cdp.Call(ctx, target, emulation.SetEmulatedMedia, emulation.SetEmulatedMediaParams{
			Features: []*emulation.MediaFeature{{Name: "prefers-color-scheme", Value: variant.scheme}},
		}); err != nil {
			return chromedp.Void{}, err
		}
		_, err := cdp.Call(ctx, target, emulation.SetDeviceMetricsOverride, emulation.SetDeviceMetricsOverrideParams{
			Width: variant.width, Height: variant.height, DeviceScaleFactor: 1, Mobile: variant.mobile,
		})
		return chromedp.Void{}, err
	})
	if err := chromedp.Do(ctx, action); err != nil {
		t.Fatalf("emulate %s: %v", variant.name, err)
	}
}

// resetEmulation returns the page to the browser defaults.
func resetEmulation(t *testing.T, ctx context.Context) {
	t.Helper()
	action := chromedp.Action[chromedp.Void](func(ctx context.Context, target *chromedp.Target) (chromedp.Void, error) {
		if _, err := cdp.Call(ctx, target, emulation.SetEmulatedMedia, emulation.SetEmulatedMediaParams{}); err != nil {
			return chromedp.Void{}, err
		}
		_, err := cdp.Call(ctx, target, emulation.ClearDeviceMetricsOverride, cdp.Empty{})
		return chromedp.Void{}, err
	})
	if err := chromedp.Do(ctx, action); err != nil {
		t.Fatalf("reset emulation: %v", err)
	}
}

// layoutIssues tests the viewport left by desktop zoom and the text-spacing
// overrides in E5. Never return page content, field values or dynamic IDs.
func layoutIssues(t *testing.T, ctx context.Context, width int64, spacing bool) []string {
	t.Helper()
	return eval[[]string](t, ctx, fmt.Sprintf(`(() => {
		const root = document.documentElement, problems = [];
		const sheets = [...document.adoptedStyleSheets];
		try {
			if (%t) {
				const sheet = new CSSStyleSheet();
				sheet.replaceSync('* { line-height: 1.5 !important; letter-spacing: .12em !important; word-spacing: .16em !important } p { margin-bottom: 2em !important }');
				document.adoptedStyleSheets = [...sheets, sheet];
				const body = getComputedStyle(document.body);
				if (Math.abs(parseFloat(body.letterSpacing) / parseFloat(body.fontSize) - .12) > .001)
					problems.push('spacing not applied');
			}
			// innerWidth includes the scrollbar. Content must fit the narrower clientWidth.
			if (window.innerWidth !== %d) problems.push('unexpected viewport');
			if (root.scrollWidth > root.clientWidth) problems.push('horizontal overflow');
			for (const node of document.querySelectorAll('main, section, h1, h2, h3, label, p, a, button, input, select, textarea, [role=img], [role=alert]')) {
				if (!node.getClientRects().length) continue;
				const box = node.getBoundingClientRect();
				if (box.left < -1 || box.right > root.clientWidth + 1)
					problems.push(node.tagName + ' outside viewport');
				if (!node.matches('input, textarea, select') && node.clientWidth &&
					(node.scrollWidth > node.clientWidth + 1 || node.scrollHeight > node.clientHeight + 1))
					problems.push(node.tagName + ' overflowing content');
			}
			return [...new Set(problems)];
		} finally {
			document.adoptedStyleSheets = sheets;
		}
	})()`, spacing, width))
}

func checkReflow(t *testing.T, ctx context.Context, page string) {
	t.Helper()
	for _, width := range []int64{640, 320} {
		emulate(t, ctx, a11yVariant{"reflow", "light", width, width * 900 / 1280, false})
		for _, spaced := range []bool{false, true} {
			if issues := layoutIssues(t, ctx, width, spaced); len(issues) != 0 {
				t.Errorf("reflow %s at %d CSS px (text spacing %t): %v", page, width, spaced, issues)
			}
		}
	}
}

func TestReflowDetectsOverflowAndRestoresSpacing(t *testing.T) {
	parent, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	ctx := browser(t, devtools(t, parent))
	navigate(t, ctx, "data:text/html;charset=utf-8,"+url.PathEscape(
		`<!doctype html><html lang="fr"><body><main style="width:700px"><p style="height:5px;overflow:hidden">Test</p></main></body></html>`))
	emulate(t, ctx, a11yVariant{"witness", "light", 320, 225, false})
	issues := layoutIssues(t, ctx, 320, true)
	if !slices.Contains(issues, "horizontal overflow") || !slices.Contains(issues, "P overflowing content") {
		t.Errorf("layout defects missed: %v", issues)
	}
	if !eval[bool](t, ctx, `document.adoptedStyleSheets.length === 0`) {
		t.Fatal("test stylesheet left behind")
	}
}

// accessible fails the test when axe-core reports any violation on the
// current page in any variant. "Incomplete" results (rules axe cannot decide
// automatically) are logged for the manual review.
func accessible(t *testing.T, ctx context.Context, page string) {
	t.Helper()
	defer resetEmulation(t, ctx)
	checkReflow(t, ctx, page)
	failed := false
	for _, variant := range a11yVariants {
		emulate(t, ctx, variant)
		result := runAxe(t, ctx)
		if len(result.Incomplete) > 0 {
			t.Logf("a11y %s [%s]: needs manual review: %s", page, variant.name, strings.Join(result.Incomplete, ", "))
		}
		if len(result.Violations) > 0 {
			failed = true
			t.Errorf("a11y %s [%s]: %d axe-core violation(s):%s", page, variant.name, len(result.Violations), describe(result.Violations))
		}
	}
	if failed {
		t.FailNow()
	}
	t.Logf("a11y %s: no axe-core %s violation in %d variants", page, strings.Join(axeTags, "/"), len(a11yVariants))
}

// TestAxeDetectsViolations is the negative witness: the same check must
// report the defects of a deliberately inaccessible page.
func TestAxeDetectsViolations(t *testing.T) {
	parent, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	allocator := devtools(t, parent)
	ctx := browser(t, allocator)
	faulty := `<!doctype html><html><head><title>x</title></head><body>` +
		`<img src="/missing.png"><button></button><input type="text">` +
		`<p style="color:#bbbbbb;background:#ffffff">contraste insuffisant</p></body></html>`
	navigate(t, ctx, "data:text/html;charset=utf-8,"+url.PathEscape(faulty))
	for _, variant := range a11yVariants[:1] {
		emulate(t, ctx, variant)
		result := runAxe(t, ctx)
		found := make([]string, 0, len(result.Violations))
		for _, v := range result.Violations {
			found = append(found, v.ID)
		}
		for _, want := range []string{"html-has-lang", "image-alt", "button-name", "label", "color-contrast", "landmark-one-main"} {
			if !slices.Contains(found, want) {
				t.Errorf("axe-core missed %q on the faulty page; found %v", want, found)
			}
		}
	}
}

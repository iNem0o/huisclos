package portal

import (
	"encoding/base64"
	"encoding/json"
	"math/rand/v2"
	"strconv"
	"testing"

	corazaconf "github.com/corazawaf/coraza-coreruleset/coraza/v3"
	crs "github.com/corazawaf/coraza-coreruleset/crs/v4"
	"github.com/corazawaf/coraza/v3"
	"github.com/jcchavezs/mergefs"
)

// The examples run every request, /_huisclos/ included, through Coraza with
// the OWASP CRS at paranoia level 1 (see examples/*/Caddyfile, `(waf)`). The
// connect bodies carry long base64url strings, a free-form device name and
// scope triples: none of them may trip a rule.
const exampleWAFDirectives = `
Include @coraza.conf-recommended
Include @crs-setup.conf.example
Include @owasp_crs/*.conf
SecRuleEngine On
SecAuditEngine Off
SecResponseBodyAccess Off
SecRequestBodyLimit 65536
SecRequestBodyNoFilesLimit 65536
SecRequestBodyInMemoryLimit 65536
SecRequestBodyLimitAction Reject
`

// exampleWAF builds the profile from the two file systems the coraza-caddy
// connector merges for load_owasp_crs, so the test runs the shipped rules.
// It returns the ID of the blocking rule, or 0 when the request passes.
func exampleWAF(t *testing.T) func(method, path string, body []byte, headers map[string]string) int {
	t.Helper()
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithRootFS(mergefs.Merge(crs.FS, corazaconf.FS)).WithDirectives(exampleWAFDirectives))
	if err != nil {
		t.Fatal(err)
	}
	return func(method, path string, body []byte, headers map[string]string) int {
		tx := waf.NewTransaction()
		defer tx.Close()
		tx.ProcessConnection("192.0.2.10", 50000, "192.0.2.1", 443)
		tx.ProcessURI(path, method, "HTTP/1.1")
		tx.AddRequestHeader("Host", "auth.example.test")
		tx.AddRequestHeader("Accept", "application/json")
		if body != nil {
			tx.AddRequestHeader("Content-Type", "application/json")
			tx.AddRequestHeader("Content-Length", strconv.Itoa(len(body)))
		}
		for name, value := range headers {
			tx.AddRequestHeader(name, value)
		}
		if it := tx.ProcessRequestHeaders(); it != nil {
			return it.RuleID
		}
		if it, _, err := tx.WriteRequestBody(body); err != nil {
			t.Fatal(err)
		} else if it != nil {
			return it.RuleID
		}
		it, err := tx.ProcessRequestBody()
		if err != nil {
			t.Fatal(err)
		}
		if it != nil {
			return it.RuleID
		}
		return 0
	}
}

func TestExampleCRSProfileAcceptsConnectBodies(t *testing.T) {
	t.Parallel()
	inspect := exampleWAF(t)
	blocked := func(path string, body []byte, userAgent string) bool {
		headers := map[string]string{}
		if userAgent != "" {
			headers["User-Agent"] = userAgent
		}
		return inspect("POST", path, body, headers) != 0
	}
	// Deterministic pseudo-random material of the real sizes: CSR DER (P-256
	// to RSA 4096), 32-byte codes and challenges, base64url verifiers of 43 to
	// 128 characters. RFC 7636 also allows "." and "~", but CRS rule 932270
	// (paranoia 1) blocks "~+" or "~-" followed by digits after a boundary:
	// clients must draw their verifier as base64url.
	random := rand.New(rand.NewChaCha8([32]byte{'h', 'u', 'i', 's', 'c', 'l', 'o', 's'}))
	encoded := func(n int) string {
		raw := make([]byte, n)
		for i := range raw {
			raw[i] = byte(random.UintN(256))
		}
		return base64.RawURLEncoding.EncodeToString(raw)
	}
	names := []string{"Poste d'Erin", "MacBook Pro (Léa)", "laptop-01", "PC bureau — étage 2", "Erin's \"work\" laptop"}
	for i := range 300 {
		verifier := encoded(32 + random.IntN(65)) // 43 to 128 characters
		csr := encoded([]int{250, 420, 700, 1100}[i%4])
		approve, _ := json.Marshal(map[string]any{"csr": csr, "name": names[i%len(names)], "audience": "demo",
			"scope": [][]string{{"demo", "read", "/documents"}, {"demo", "write", "/documents/reports"}}, "redirect_port": 1024 + random.IntN(64511),
			"code_challenge": encoded(32)})
		preview, _ := json.Marshal(map[string]string{"csr": csr})
		token, _ := json.Marshal(map[string]string{"code": encoded(32), "code_verifier": verifier})
		for path, body := range map[string][]byte{
			"/_huisclos/api/connect/preview": preview, "/_huisclos/api/connect/approve": approve, "/_huisclos/api/connect/token": token,
		} {
			for _, agent := range []string{"", "huisclos-desktop/0.1", "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0"} {
				if blocked(path, body, agent) {
					t.Fatalf("CRS blocked %s (user agent %q): %s", path, agent, body)
				}
			}
		}
	}
	// The profile is live: an obvious injection in the same field is blocked.
	attack, _ := json.Marshal(map[string]string{"code": "1' UNION SELECT password FROM users--", "code_verifier": "<script>alert(1)</script>"})
	if !blocked("/_huisclos/api/connect/token", attack, "huisclos-desktop/0.1") {
		t.Fatal("the CRS profile did not block an injection: the test does not exercise the rules")
	}
}

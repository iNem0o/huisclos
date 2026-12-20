package portal

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"log"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iNem0o/huisclos/internal/identity"
	"github.com/iNem0o/huisclos/internal/state"
	"github.com/iNem0o/huisclos/internal/testauthn"
)

const connectVerifier = "connect-verifier-0123456789_abcdefghijklmnopqrstuvwxyz~ABC"

type connectEnv struct {
	*env
	user    state.User
	device  *testauthn.Authenticator
	session string
	issuer  fakeIssuer
}

func newConnectEnv(t *testing.T) *connectEnv {
	t.Helper()
	e := newEnv(t)
	u, device := e.enrolled("erin")
	read := state.Permission{Service: "demo", Action: "read", Resource: "/documents"}
	role, err := e.store.CreateRole(context.Background(), operator, state.RoleInput{Name: "readers", Permissions: []state.Permission{read}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.store.SetUserRoles(context.Background(), operator, u.ID, []string{role.ID}); err != nil {
		t.Fatal(err)
	}
	issuer := newFakeIssuer(t)
	e.svc.EnableMachines(nil, issuer)
	// Every test request comes from the same httptest address; the limiter
	// has its own test (TestConnectPublicEndpointsAreRateLimitedPerClient).
	e.svc.tokenLimiter = newRateLimiter(1000, connectRateWindow, connectRateEntries)
	return &connectEnv{env: e, user: u, device: device, session: e.session(device), issuer: issuer}
}

// connectCSR returns a CSR (DER, base64url as in the fragment) and its key.
func connectCSR(t *testing.T) (string, *ecdsa.PrivateKey) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	// Like the desktop launcher: P-256, ECDSA-SHA256, empty subject, no extension.
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{SignatureAlgorithm: x509.ECDSAWithSHA256}, key)
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(der), key
}

type approveInput struct {
	CSR           string      `json:"csr"`
	Name          string      `json:"name"`
	Audience      string      `json:"audience"`
	Scope         [][]string  `json:"scope"`
	RedirectPort  any         `json:"redirect_port"`
	CodeChallenge string      `json:"code_challenge"`
	Extra         interface{} `json:"extra,omitempty"`
}

func (c *connectEnv) approveInput(csr string) approveInput {
	return approveInput{CSR: csr, Name: "Poste d'Erin", Audience: "demo", Scope: [][]string{{"demo", "read", "/documents"}},
		RedirectPort: 49152, CodeChallenge: state.S256Challenge(connectVerifier)}
}

func (c *connectEnv) approve(input approveInput) reply {
	c.t.Helper()
	body, err := json.Marshal(input)
	if err != nil {
		c.t.Fatal(err)
	}
	return c.sessionCall("connect/approve", c.session, "", body)
}

func (c *connectEnv) approvedCode(csr string) string {
	c.t.Helper()
	r := c.approve(c.approveInput(csr))
	var out struct {
		Code string `json:"code"`
	}
	if r.status != http.StatusOK || json.Unmarshal(r.body, &out) != nil || !state.ValidSecret(out.Code) {
		c.t.Fatalf("approve: %d %s", r.status, r.body)
	}
	return out.Code
}

// redeem calls the token endpoint the way a native client does: no Origin,
// no cookie, no custom header.
func (c *connectEnv) redeem(code, verifier string) reply {
	c.t.Helper()
	body, _ := json.Marshal(map[string]string{"code": code, "code_verifier": verifier})
	return c.do(http.MethodPost, identity.PortalPrefix+"api/connect/token", body, func(r *http.Request) {
		r.Header.Del("Origin")
		r.Header.Del("Huisclos-Request")
	})
}

type tokenReply struct {
	Certificate struct {
		ID       string     `json:"id"`
		Name     string     `json:"name"`
		Audience string     `json:"audience"`
		Scope    [][]string `json:"scope"`
		NotAfter time.Time  `json:"not_after"`
	} `json:"certificate"`
	LeafPEM  string `json:"certificate_pem"`
	ChainPEM string `json:"chain_pem"`
}

func parsePEM(t *testing.T, data string) []*x509.Certificate {
	t.Helper()
	var out []*x509.Certificate
	rest := []byte(data)
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, certificate)
	}
	return out
}

func TestConnectHappyPathIssuesTheCSRKeyChainedToTheCA(t *testing.T) {
	c := newConnectEnv(t)
	csr, key := connectCSR(t)

	preview := c.do(http.MethodPost, identity.PortalPrefix+"api/connect/preview", []byte(`{"csr":"`+csr+`"}`), nil)
	der, _ := base64.RawURLEncoding.DecodeString(csr)
	request, _ := x509.ParseCertificateRequest(der)
	sum := sha256.Sum256(request.RawSubjectPublicKeyInfo)
	if want := `{"verification_code":"` + hex.EncodeToString(sum[:])[:8] + `"}`; preview.status != http.StatusOK || strings.TrimSpace(string(preview.body)) != want {
		t.Fatalf("preview: %d %s, want %s", preview.status, preview.body, want)
	}

	code := c.approvedCode(csr)
	r := c.redeem(code, connectVerifier)
	var out tokenReply
	if r.status != http.StatusOK || json.Unmarshal(r.body, &out) != nil {
		t.Fatalf("token: %d %s", r.status, r.body)
	}
	if out.Certificate.Name != "Poste d'Erin" || out.Certificate.Audience != "demo" || len(out.Certificate.Scope) != 1 ||
		strings.Join(out.Certificate.Scope[0], " ") != "demo read /documents" || out.Certificate.ID == "" {
		t.Fatalf("certificate summary: %+v", out.Certificate)
	}
	if days := time.Until(out.Certificate.NotAfter).Hours() / 24; days < 89 || days > 90.1 {
		t.Fatalf("default validity is not 90 days: %.1f", days)
	}
	leaves := parsePEM(t, out.LeafPEM)
	chain := parsePEM(t, out.ChainPEM)
	if len(leaves) != 1 || len(chain) == 0 || strings.Contains(string(r.body), "PRIVATE KEY") {
		t.Fatalf("unexpected PEM material: %s", r.body)
	}
	leaf := leaves[0]
	if !leaf.PublicKey.(*ecdsa.PublicKey).Equal(&key.PublicKey) || leaf.Subject.CommonName != "Poste d'Erin" || !leaf.NotAfter.Equal(out.Certificate.NotAfter) {
		t.Fatal("the issued certificate does not carry the CSR's key and imposed name")
	}
	roots := x509.NewCertPool()
	roots.AddCert(c.issuer.chain[len(c.issuer.chain)-1])
	verified, err := leaf.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
	if err != nil {
		t.Fatalf("issued certificate does not chain to the CA: %v", err)
	}

	// whoami: identity of the presented certificate, only with a TLS-verified chain.
	whoami := func(state *tls.ConnectionState) reply {
		return c.do(http.MethodGet, identity.PortalPrefix+"api/connect/whoami", nil, func(r *http.Request) { r.TLS = state })
	}
	r = whoami(&tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: verified})
	var me struct {
		UserID       string    `json:"user_id"`
		Username     string    `json:"username"`
		AuthMethod   string    `json:"auth_method"`
		CredentialID string    `json:"credential_id"`
		Name         string    `json:"name"`
		NotAfter     time.Time `json:"not_after"`
	}
	if r.status != http.StatusOK || json.Unmarshal(r.body, &me) != nil || me.UserID != c.user.ID || me.Username != "erin" || me.AuthMethod != "mtls" ||
		me.CredentialID != out.Certificate.ID || me.Name != "Poste d'Erin" || !me.NotAfter.Equal(out.Certificate.NotAfter) {
		t.Fatalf("whoami: %d %s", r.status, r.body)
	}
	for name, state := range map[string]*tls.ConnectionState{
		"no TLS":          nil,
		"unverified":      {PeerCertificates: []*x509.Certificate{leaf}},
		"no certificate":  {},
		"unregistered CA": {PeerCertificates: c.issuer.chain, VerifiedChains: [][]*x509.Certificate{c.issuer.chain}},
	} {
		if r := whoami(state); r.status != http.StatusUnauthorized || errorCode(t, r) != "certificate_required" {
			t.Errorf("whoami %s: %d %s", name, r.status, r.body)
		}
	}
	if r := c.do(http.MethodGet, identity.PortalPrefix+"api/connect/whoami?x=1", nil, nil); r.status != http.StatusBadRequest {
		t.Errorf("whoami with a query: %d", r.status)
	}
	if err := c.store.RevokeCertificate(context.Background(), operator, c.user.ID, out.Certificate.ID); err != nil {
		t.Fatal(err)
	}
	if r := whoami(&tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: verified}); r.status != http.StatusUnauthorized {
		t.Fatalf("whoami after revocation: %d %s", r.status, r.body)
	}
}

func TestConnectGrantRefusalsAreUniform(t *testing.T) {
	c := newConnectEnv(t)
	invalid := func(name string, r reply) {
		t.Helper()
		if r.status != http.StatusBadRequest || strings.TrimSpace(string(r.body)) != `{"error":{"code":"grant_invalid","message":"The authorization code is invalid or has expired."}}` {
			t.Errorf("%s: %d %s", name, r.status, r.body)
		}
	}
	csr, _ := connectCSR(t)

	// Replayed grant.
	code := c.approvedCode(csr)
	if r := c.redeem(code, connectVerifier); r.status != http.StatusOK {
		t.Fatalf("first redemption: %d %s", r.status, r.body)
	}
	invalid("replayed grant", c.redeem(code, connectVerifier))

	// Wrong verifier, then the right one: the grant is burned.
	csr, _ = connectCSR(t)
	code = c.approvedCode(csr)
	invalid("wrong verifier", c.redeem(code, strings.Repeat("A", 43)))
	invalid("grant burned by a wrong verifier", c.redeem(code, connectVerifier))

	// Unknown code, malformed verifier, malformed bodies.
	csr, _ = connectCSR(t)
	code = c.approvedCode(csr)
	invalid("unknown code", c.redeem(strings.Repeat("A", 43), connectVerifier))
	invalid("short verifier", c.redeem(code, "short"))
	path := identity.PortalPrefix + "api/connect/token"
	for name, body := range map[string]string{
		"unknown field": `{"code":"` + code + `","code_verifier":"` + connectVerifier + `","x":1}`,
		"trailing data": `{"code":"` + code + `","code_verifier":"` + connectVerifier + `"}{}`,
		"oversized":     `{"code":"` + code + `","code_verifier":"` + strings.Repeat("a", 2000) + `"}`,
		"not JSON":      `code=` + code,
	} {
		invalid(name, c.do(http.MethodPost, path, []byte(body), func(r *http.Request) { r.Header.Del("Origin") }))
	}
	valid, _ := json.Marshal(map[string]string{"code": code, "code_verifier": connectVerifier})
	invalid("foreign origin", c.do(http.MethodPost, path, valid, func(r *http.Request) { r.Header.Set("Origin", "https://evil.example") }))
	invalid("cross-site fetch", c.do(http.MethodPost, path, valid, func(r *http.Request) {
		r.Header.Del("Origin")
		r.Header.Set("Sec-Fetch-Site", "cross-site")
	}))
	invalid("query string", c.do(http.MethodPost, path+"?code="+code, valid, func(r *http.Request) { r.Header.Del("Origin") }))
	invalid("wrong media type", c.do(http.MethodPost, path, valid, func(r *http.Request) {
		r.Header.Del("Origin")
		r.Header.Set("Content-Type", "text/plain")
	}))
	if r := c.do(http.MethodGet, path, nil, nil); r.status != http.StatusMethodNotAllowed {
		t.Errorf("GET token: %d", r.status)
	}
	// None of the refusals above consumed the grant.
	if r := c.redeem(code, connectVerifier); r.status != http.StatusOK {
		t.Fatalf("grant consumed by a malformed request: %d %s", r.status, r.body)
	}
}

func TestConnectApprovalValidation(t *testing.T) {
	c := newConnectEnv(t)
	csr, _ := connectCSR(t)
	for name, mutate := range map[string]func(*approveInput){
		"port below 1024":    func(i *approveInput) { i.RedirectPort = 1023 },
		"port above 65535":   func(i *approveInput) { i.RedirectPort = 65536 },
		"port zero":          func(i *approveInput) { i.RedirectPort = 0 },
		"port as a string":   func(i *approveInput) { i.RedirectPort = "49152" },
		"port not integer":   func(i *approveInput) { i.RedirectPort = 49152.5 },
		"challenge padded":   func(i *approveInput) { i.CodeChallenge += "=" },
		"challenge short":    func(i *approveInput) { i.CodeChallenge = i.CodeChallenge[:42] },
		"challenge alphabet": func(i *approveInput) { i.CodeChallenge = strings.Repeat("+", 43) },
		"csr padded":         func(i *approveInput) { i.CSR += "==" },
		"csr garbage":        func(i *approveInput) { i.CSR = "AAAA" },
		"empty name":         func(i *approveInput) { i.Name = " " },
		"control in name":    func(i *approveInput) { i.Name = "a\u0007b" },
		"long name":          func(i *approveInput) { i.Name = strings.Repeat("n", 65) },
		"empty scope":        func(i *approveInput) { i.Scope = nil },
		"pair in scope":      func(i *approveInput) { i.Scope = [][]string{{"demo", "read"}} },
		"other service":      func(i *approveInput) { i.Scope = [][]string{{"other", "read", "/documents"}} },
		"unknown field":      func(i *approveInput) { i.Extra = true },
	} {
		input := c.approveInput(csr)
		mutate(&input)
		r := c.approve(input)
		if r.status != http.StatusBadRequest {
			t.Errorf("%s: %d %s", name, r.status, r.body)
		}
	}
	// Scope beyond the user's current rights: nothing issued.
	input := c.approveInput(csr)
	input.Scope = [][]string{{"demo", "write", "/documents"}}
	if r := c.approve(input); r.status != http.StatusForbidden || errorCode(t, r) != "scope_exceeds_rights" {
		t.Fatalf("scope beyond rights: %d %s", r.status, r.body)
	}
	certificates, err := c.store.ListCertificates(context.Background(), c.user.ID)
	if err != nil || len(certificates) != 0 {
		t.Fatalf("a refused approval registered a certificate: %d %v", len(certificates), err)
	}
	// Approval requires a fresh authentication and the CSRF contract.
	c.svc.freshness = time.Nanosecond
	if r := c.approve(c.approveInput(csr)); r.status != http.StatusForbidden || errorCode(t, r) != "reauthentication_required" {
		t.Fatalf("approved without a fresh authentication: %d %s", r.status, r.body)
	}
	c.svc.freshness = state.FreshAuthentication
	body, _ := json.Marshal(c.approveInput(csr))
	if r := c.do(http.MethodPost, identity.PortalPrefix+"api/connect/approve", body, func(r *http.Request) {
		r.AddCookie(&http.Cookie{Name: SessionCookie, Value: c.session})
		r.Header.Set("Origin", "https://evil.example")
	}); r.status != http.StatusForbidden || errorCode(t, r) != "origin_forbidden" {
		t.Fatalf("cross-origin approval: %d %s", r.status, r.body)
	}
	if r := c.do(http.MethodPost, identity.PortalPrefix+"api/connect/approve", body, nil); r.status != http.StatusUnauthorized {
		t.Fatalf("approval without a session: %d %s", r.status, r.body)
	}
	// Preview: CSRF-protected, no session, signature checked.
	der, _ := base64.RawURLEncoding.DecodeString(csr)
	der[len(der)-1] ^= 1
	tampered := base64.RawURLEncoding.EncodeToString(der)
	if r := c.do(http.MethodPost, identity.PortalPrefix+"api/connect/preview", []byte(`{"csr":"`+tampered+`"}`), nil); r.status != http.StatusBadRequest {
		t.Fatalf("preview of a tampered CSR: %d %s", r.status, r.body)
	}
	if r := c.do(http.MethodPost, identity.PortalPrefix+"api/connect/preview", []byte(`{"csr":"`+csr+`"}`), func(r *http.Request) { r.Header.Del("Origin") }); r.status != http.StatusForbidden {
		t.Fatalf("preview without Origin: %d %s", r.status, r.body)
	}
}

func TestConnectPageIsStaticAndRefusesQueries(t *testing.T) {
	e := newEnv(t)
	page := e.do(http.MethodGet, identity.ConnectPath, nil, nil)
	if page.status != http.StatusOK || page.header.Get("Content-Security-Policy") != contentSecurityPolicy ||
		bytes.Contains(page.body, []byte("<script>")) || !bytes.Contains(page.body, []byte("/_huisclos/assets/connect.js")) {
		t.Fatalf("connect page: %d %s", page.status, page.header)
	}
	for _, path := range []string{identity.ConnectPath + "?csr=x", identity.ConnectPath + "?state=abc&redirect_port=49152"} {
		if r := e.do(http.MethodGet, path, nil, nil); r.status != http.StatusBadRequest {
			t.Errorf("%s: %d", path, r.status)
		}
	}
	if r := e.do(http.MethodGet, identity.PortalPrefix+"assets/connect.js", nil, nil); r.status != http.StatusOK {
		t.Errorf("connect.js: %d", r.status)
	}
}

func TestConcurrentTokenRedemptionsHaveOneWinner(t *testing.T) {
	c := newConnectEnv(t)
	csr, _ := connectCSR(t)
	code := c.approvedCode(csr)
	const attempts = 8
	var wg sync.WaitGroup
	statuses := make(chan int, attempts)
	for range attempts {
		wg.Add(1)
		go func() {
			defer wg.Done()
			statuses <- c.redeem(code, connectVerifier).status
		}()
	}
	wg.Wait()
	close(statuses)
	won := 0
	for status := range statuses {
		switch status {
		case http.StatusOK:
			won++
		case http.StatusBadRequest:
		default:
			t.Fatalf("unexpected status %d", status)
		}
	}
	if won != 1 {
		t.Fatalf("%d redemptions succeeded, want exactly 1", won)
	}
}

// Sentinel: the code and the verifier never appear in process
// logs, in audit events or in any response other than the one that issues
// the code.
func TestConnectSecretsStayOutOfLogsAndAudit(t *testing.T) {
	var logs bytes.Buffer
	previousWriter, previousSlog := log.Writer(), slog.Default()
	log.SetOutput(&logs)
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() {
		log.SetOutput(previousWriter)
		slog.SetDefault(previousSlog)
	})
	c := newConnectEnv(t)
	csr, _ := connectCSR(t)
	code := c.approvedCode(csr)
	var responses []reply
	responses = append(responses, c.redeem(code, strings.Repeat("W", 43)))         // burns the grant
	responses = append(responses, c.redeem(code, connectVerifier))                 // refused
	responses = append(responses, c.redeem(c.approvedCode(csr), connectVerifier))  // success
	responses = append(responses, c.redeem("sentinel-"+code[9:], connectVerifier)) // malformed
	for i, r := range responses {
		if strings.Contains(string(r.body), code) || strings.Contains(string(r.body), connectVerifier) {
			t.Fatalf("response %d echoes a connect secret: %s", i, r.body)
		}
	}
	events, err := c.store.Audit(context.Background(), 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	actions := map[string]int{}
	for _, e := range events {
		actions[e.Action]++
		if strings.Contains(fmt.Sprint(e), code) || strings.Contains(fmt.Sprint(e), connectVerifier) {
			t.Fatalf("audit event %s carries a connect secret", e.Action)
		}
	}
	if actions["connect.approved"] != 2 || actions["connect.redeemed"] != 1 || actions["connect.refused"] != 1 {
		t.Fatalf("connect audit trail: %v", actions)
	}
	if strings.Contains(logs.String(), code) || strings.Contains(logs.String(), connectVerifier) {
		t.Fatal("a connect secret reached the logs")
	}
}

func TestConnectPublicEndpointsAreRateLimitedPerClient(t *testing.T) {
	c := newConnectEnv(t)
	c.svc.tokenLimiter = newRateLimiter(connectRateLimit, connectRateWindow, connectRateEntries)
	from := func(address string) func(*http.Request) {
		return func(r *http.Request) {
			r.Header.Del("Origin")
			r.RemoteAddr = address
		}
	}
	body := []byte(`{"code":"x","code_verifier":"y"}`)
	path := identity.PortalPrefix + "api/connect/token"
	for i := range connectRateLimit {
		if r := c.do(http.MethodPost, path, body, from("192.0.2.1:1000")); r.status != http.StatusBadRequest {
			t.Fatalf("attempt %d: %d", i, r.status)
		}
	}
	r := c.do(http.MethodPost, path, body, from("192.0.2.1:2000"))
	if r.status != http.StatusTooManyRequests || errorCode(t, r) != "rate_limited" || r.header.Get("Retry-After") == "" {
		t.Fatalf("over budget: %d %s", r.status, r.body)
	}
	if r := c.do(http.MethodPost, path, body, from("192.0.2.2:1000")); r.status != http.StatusBadRequest {
		t.Fatalf("another client was limited: %d", r.status)
	}
	// The client address comes from the installed resolver (Caddy's client
	// IP, which honours trusted_proxies), not from a request header.
	c.svc.SetClientAddress(func(*http.Request) string { return "198.51.100.7" })
	if r := c.do(http.MethodPost, path, body, func(r *http.Request) {
		r.Header.Del("Origin")
		r.RemoteAddr = "192.0.2.1:3000"
		r.Header.Set("X-Forwarded-For", "203.0.113.9")
	}); r.status != http.StatusBadRequest {
		t.Fatalf("resolver ignored: %d", r.status)
	}
}

func TestRateLimiterIsBounded(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	l := newRateLimiter(2, time.Minute, 2)
	l.now = func() time.Time { return now }
	if !l.allow("a") || !l.allow("a") || l.allow("a") {
		t.Fatal("per-key budget not enforced")
	}
	if !l.allow("b") || l.allow("c") {
		t.Fatal("a full table admitted a new key")
	}
	now = now.Add(time.Minute)
	if !l.allow("c") || !l.allow("a") || len(l.entries) > 2 {
		t.Fatalf("expired windows were not reclaimed: %d entries", len(l.entries))
	}
	if rateKey("2001:db8:1:2:3:4:5:6") != rateKey("2001:db8:1:2:ffff::1") || rateKey("2001:db8:1:2::1") == rateKey("2001:db8:1:3::1") {
		t.Fatal("IPv6 clients are not grouped by /64")
	}
	if rateKey("192.0.2.1") == rateKey("192.0.2.2") || rateKey("not an ip") != "invalid" {
		t.Fatal("unexpected IPv4 or invalid keys")
	}
}

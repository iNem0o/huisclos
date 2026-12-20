//go:build browser

// Package browser drives the real portal pages in headless Chromium with a
// CDP virtual WebAuthn authenticator. It runs
// inside the browser-e2e Compose stack, sharing the gateway's network
// namespace so that http://localhost:8080 is the declared relying party
// origin for Chromium. It is a test binary, never part of a product image.
package browser

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/cdproto/webauthn"
	"github.com/chromedp/chromedp"
	"github.com/chromedp/chromedp/remote"
)

// sentinel declares a throwaway secret to the orchestrator, which searches
// the gateway logs for it and removes these lines before saving any report.
func sentinel(value string) {
	fmt.Println("HUISCLOS_SENTINEL " + value)
}

// throwaway returns a random marker that must never appear in any log.
func throwaway(t *testing.T, label string) string {
	t.Helper()
	random := make([]byte, 16)
	if _, err := rand.Read(random); err != nil {
		t.Fatal(err)
	}
	value := label + "-" + hex.EncodeToString(random)
	sentinel(value)
	return value
}

func env(t *testing.T, name string) string {
	t.Helper()
	value := os.Getenv(name)
	if value == "" {
		t.Fatalf("%s is required by the isolated browser test", name)
	}
	return value
}

type harness struct {
	t      *testing.T
	origin string
	ctl    []string
}

// accessctl runs the real CLI against the gateway's private Unix socket.
func (h *harness) accessctl(args ...string) map[string]any {
	h.t.Helper()
	command := exec.Command(h.ctl[0], append(h.ctl[1:], args...)...)
	output, err := command.Output()
	if err != nil {
		h.t.Fatalf("accessctl %v: %v", args, err)
	}
	var value map[string]any
	if err := json.Unmarshal(output, &value); err != nil {
		h.t.Fatalf("accessctl %v: invalid JSON", args)
	}
	return value
}

// browser opens a fresh browser context (separate cookies) with its own
// virtual platform authenticator supporting resident keys and UV.
func browser(t *testing.T, parent context.Context) context.Context {
	t.Helper()
	ctx, _ := browserWithAuthenticator(t, parent)
	return ctx
}

// browserWithAuthenticator is browser, also returning the authenticator ID so
// that a test can read or copy its credentials.
func browserWithAuthenticator(t *testing.T, parent context.Context) (context.Context, webauthn.AuthenticatorID) {
	t.Helper()
	ctx, cancel := chromedp.NewContext(parent, chromedp.WithNewBrowserContext())
	t.Cleanup(cancel)
	var id webauthn.AuthenticatorID
	setup := chromedp.Action[chromedp.Void](func(ctx context.Context, target *chromedp.Target) (chromedp.Void, error) {
		if _, err := cdp.Call(ctx, target, webauthn.Enable, webauthn.EnableParams{}); err != nil {
			return chromedp.Void{}, err
		}
		added, err := cdp.Call(ctx, target, webauthn.AddVirtualAuthenticator, webauthn.AddVirtualAuthenticatorParams{
			Options: &webauthn.VirtualAuthenticatorOptions{
				Protocol: webauthn.AuthenticatorProtocolCtap2, Ctap2version: webauthn.Ctap2versionCtap21,
				Transport: webauthn.AuthenticatorTransportInternal, HasResidentKey: true,
				HasUserVerification: true, IsUserVerified: true, AutomaticPresenceSimulation: true,
			},
		})
		if err != nil {
			return chromedp.Void{}, err
		}
		id = added.AuthenticatorID
		return chromedp.Void{}, nil
	})
	if err := chromedp.Do(ctx, chromedp.Navigate("about:blank"), setup); err != nil {
		t.Fatalf("virtual authenticator: %v", err)
	}
	return ctx, id
}

func eval[T any](t *testing.T, ctx context.Context, expression string) T {
	t.Helper()
	value, err := chromedp.Run(ctx, chromedp.Evaluate[T](expression))
	if err != nil {
		t.Fatalf("evaluate %q: %v", expression, err)
	}
	return value
}

// waitFor polls a boolean page expression.
func waitFor(t *testing.T, ctx context.Context, expression, what string) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		if ok, err := chromedp.Run(ctx, chromedp.Evaluate[bool](expression)); err == nil && ok {
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
	status, _ := chromedp.Run(ctx, chromedp.Evaluate[string](`(document.getElementById("status")||{}).textContent||document.body.innerText.slice(0,300)`))
	t.Fatalf("timed out waiting for %s; page says %q", what, status)
}

func click(t *testing.T, ctx context.Context, selector string) {
	t.Helper()
	if err := chromedp.Do(ctx, chromedp.WaitVisible(chromedp.CSS(selector)), chromedp.Click(chromedp.CSS(selector))); err != nil {
		t.Fatalf("click %s: %v", selector, err)
	}
}

func navigate(t *testing.T, ctx context.Context, url string) {
	t.Helper()
	if err := chromedp.Do(ctx, chromedp.Navigate(url)); err != nil {
		t.Fatalf("navigate %s: %v", url, err)
	}
}

// devtools waits for the Chromium DevTools endpoint and returns an allocator
// context for it.
func devtools(t *testing.T, parent context.Context) context.Context {
	t.Helper()
	cdpURL := env(t, "HUISCLOS_E2E_CDP")
	deadline := time.Now().Add(60 * time.Second)
	for {
		response, err := http.Get(cdpURL + "/json/version")
		if err == nil {
			response.Body.Close()
			if response.StatusCode == http.StatusOK {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("Chromium DevTools endpoint not ready: %v", err)
		}
		time.Sleep(250 * time.Millisecond)
	}
	allocator, cancelAllocator := remote.NewAllocator(parent, cdpURL)
	t.Cleanup(cancelAllocator)
	return allocator
}

func TestPasskeyJourneyInARealBrowser(t *testing.T) {
	h := &harness{t: t, origin: env(t, "HUISCLOS_E2E_ORIGIN"),
		ctl: []string{env(t, "HUISCLOS_E2E_ACCESSCTL"), "--socket", env(t, "HUISCLOS_E2E_SOCKET")}}
	parent, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	allocator := devtools(t, parent)

	// Provision through the real control plane: a reader role that activates
	// on enrollment, a PRE_AUTH user holding it, and a single-use invitation.
	permissions, err := os.CreateTemp("", "permissions-*.json")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(permissions.Name())
	fmt.Fprint(permissions, `[{"service":"demo","action":"read","resource":"/documents"},{"service":"demo","action":"stream","resource":"/stream"},{"service":"demo","action":"upload","resource":"/uploads"}]`)
	permissions.Close()
	role := h.accessctl("roles", "create", "--name", "readers", "--permissions", permissions.Name())
	h.accessctl("roles", "activation", "--id", role["id"].(string), "--automatic")
	user := h.accessctl("users", "create", "--username", "alice", "--display-name", "Alice Browser")
	h.accessctl("users", "roles", "--id", user["id"].(string), "--role", role["id"].(string))
	link := h.accessctl("users", "invite", "--id", user["id"].(string))["link"].(string)
	sentinel(link[strings.Index(link, "#")+1:])
	if !strings.HasPrefix(link, h.origin+"/_huisclos/enroll#") {
		t.Fatalf("unexpected invitation link origin")
	}

	alice := browser(t, allocator)

	// Enrollment: the fragment secret is consumed by the page and removed.
	navigate(t, alice, link)
	waitFor(t, alice, `document.readyState === "complete" && location.hash === ""`, "the secret to leave the address bar")
	accessible(t, alice, "enroll")
	click(t, alice, "#enroll")
	// An active account is redirected to the login page after enrollment.
	waitFor(t, alice, `location.pathname === "/_huisclos/login" || (document.getElementById("status")||{textContent:""}).textContent.includes("actif")`, "enrollment to activate the account")
	if state := h.accessctl("users", "get", "--id", user["id"].(string))["state"]; state != "ACTIVE" {
		t.Fatalf("account state after browser enrollment: %v", state)
	}

	// A protected page redirects to the login page, which signs in.
	navigate(t, alice, h.origin+"/documents")
	waitFor(t, alice, `location.pathname === "/_huisclos/login"`, "redirect to the login page")
	accessible(t, alice, "login")
	click(t, alice, "#login")
	waitFor(t, alice, `location.pathname === "/"`, "sign-in to complete")
	navigate(t, alice, h.origin+"/documents")
	waitFor(t, alice, `document.body.innerText.includes("X-Huisclos-User-Id")`, "the upstream echo")
	echo := eval[string](t, alice, `document.body.innerText`)
	if !strings.Contains(echo, user["id"].(string)) || !strings.Contains(echo, `"alice"`) {
		t.Fatal("upstream did not receive the proxy-produced identity headers")
	}
	if strings.Contains(echo, "huisclos-session") || strings.Contains(echo, "huisclos-ceremony") {
		t.Fatal("a huisclos cookie reached the upstream")
	}
	if httpOnly := eval[string](t, alice, `document.cookie`); strings.Contains(httpOnly, "huisclos") {
		t.Fatal("portal cookies are readable by page scripts")
	}
	// The live session cookie (HttpOnly, read through CDP) is declared as a
	// sentinel: its value must never appear in the gateway or upstream logs.
	jar, err := chromedp.Call(alice, network.GetCookies, network.GetCookiesParams{URLs: []string{h.origin}})
	if err != nil {
		t.Fatal(err)
	}
	sessionCookie := false
	for _, cookie := range jar.Cookies {
		if cookie.Name == "__Host-huisclos-session" {
			sessionCookie = true
			sentinel(cookie.Value)
			if !cookie.HTTPOnly || !cookie.Secure || cookie.SameSite != network.CookieSameSiteStrict || cookie.Path != "/" || cookie.Domain != originHost(t, h.origin) {
				t.Fatalf("session cookie attributes: httpOnly=%v secure=%v sameSite=%v path=%q domain=%q",
					cookie.HTTPOnly, cookie.Secure, cookie.SameSite, cookie.Path, cookie.Domain)
			}
		}
	}
	if !sessionCookie {
		t.Fatal("no session cookie after sign-in")
	}

	// Account page lists the passkey; logout ends the session.
	navigate(t, alice, h.origin+"/_huisclos/account")
	waitFor(t, alice, `document.querySelectorAll("#keys li").length === 1`, "the account page to list one passkey")
	accessible(t, alice, "account")
	// The add-a-phone QR code and the page it links to, left unused.
	click(t, alice, "#device-begin")
	waitFor(t, alice, `!document.getElementById("device").hidden && document.querySelector("#device-qr svg") !== null`, "the add-a-phone QR code")
	accessible(t, alice, "account-qr")
	deviceLink := eval[string](t, alice, `document.getElementById("device-link").href`)
	marker := strings.Index(deviceLink, "#")
	if marker < 0 || !strings.HasPrefix(deviceLink, h.origin+"/_huisclos/device#") {
		t.Fatal("unexpected add-a-phone link")
	}
	sentinel(deviceLink[marker+1:])
	phone := browser(t, allocator)
	navigate(t, phone, deviceLink)
	waitFor(t, phone, `document.readyState === "complete" && location.hash === ""`, "the device link to leave the address bar")
	accessible(t, phone, "device")
	// The native-client page without a request shows its refusal.
	navigate(t, phone, h.origin+"/_huisclos/connect")
	waitFor(t, phone, `document.getElementById("status").textContent !== ""`, "the connect page to refuse an empty request")
	accessible(t, phone, "connect-refused")
	click(t, alice, "#logout")
	waitFor(t, alice, `location.pathname === "/_huisclos/login"`, "logout to return to the login page")
	navigate(t, alice, h.origin+"/documents")
	waitFor(t, alice, `location.pathname === "/_huisclos/login"`, "the protected page to require a new sign-in")

	// Machine token: issued by the operator within Alice's rights, accepted by
	// the route, identity produced by the proxy, token header never forwarded.
	issued := h.accessctl("users", "create-token", "--id", user["id"].(string), "--name", "ci",
		"--audience", "demo", "--scope", permissions.Name(), "--ttl", "1h")
	secret := issued["secret"].(string)
	sentinel(secret)
	call := func(token string) (int, string) {
		request, err := http.NewRequest(http.MethodGet, h.origin+"/documents", nil)
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Huisclos-Token", token)
		response, err := http.DefaultClient.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		body, _ := io.ReadAll(io.LimitReader(response.Body, 1<<20))
		return response.StatusCode, string(body)
	}
	status, body := call(secret)
	if status != http.StatusOK || !strings.Contains(body, `"X-Huisclos-Auth-Method":["token"]`) || strings.Contains(body, secret) ||
		strings.Contains(body, "Huisclos-Token") || !strings.Contains(body, user["id"].(string)) {
		t.Fatalf("machine token request: %d %.300s", status, body)
	}
	// A body sentinel reaches the upstream intact (hash only in its echo)
	// and is never logged by the gateway or the upstream.
	bodySentinel := throwaway(t, "body")
	bodyRequest, err := http.NewRequest(http.MethodPost, h.origin+"/documents", strings.NewReader(`{"note":"`+bodySentinel+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	bodyRequest.Header.Set("Content-Type", "application/json")
	bodyRequest.Header.Set("Huisclos-Token", secret)
	bodyResponse, err := http.DefaultClient.Do(bodyRequest)
	if err != nil {
		t.Fatal(err)
	}
	bodyEcho, _ := io.ReadAll(io.LimitReader(bodyResponse.Body, 1<<20))
	bodyResponse.Body.Close()
	bodyDigest := sha256.Sum256([]byte(`{"note":"` + bodySentinel + `"}`))
	if bodyResponse.StatusCode != http.StatusOK || !strings.Contains(string(bodyEcho), hex.EncodeToString(bodyDigest[:])) {
		t.Fatalf("authenticated body request: %d %.200s", bodyResponse.StatusCode, bodyEcho)
	}
	// Early refusals: a URL sentinel on a request blocked by a WAF rule and
	// on an unauthenticated request; neither may echo or log it.
	for _, target := range []string{
		"/documents?stage0_block=yes&marker=" + throwaway(t, "url-waf"),
		"/documents?marker=" + throwaway(t, "url-anonymous"),
	} {
		response, err := http.Get(h.origin + target)
		if err != nil {
			t.Fatal(err)
		}
		refused, _ := io.ReadAll(io.LimitReader(response.Body, 1<<20))
		response.Body.Close()
		if response.StatusCode != http.StatusForbidden && response.StatusCode != http.StatusUnauthorized {
			t.Fatalf("early refusal expected for %s: %d", target[:20], response.StatusCode)
		}
		if strings.Contains(string(refused), "marker=") || strings.Contains(string(refused), "url-") {
			t.Fatal("an early refusal echoed the request URL")
		}
	}
	if status, _ := call(secret[:len(secret)-2] + "AA"); status != http.StatusUnauthorized {
		t.Fatalf("forged token accepted: %d", status)
	}
	h.accessctl("users", "revoke-token", "--id", user["id"].(string), "--token", issued["token"].(map[string]any)["id"].(string))
	if status, _ := call(secret); status != http.StatusUnauthorized {
		t.Fatalf("revoked token accepted: %d", status)
	}

	// Webhooks through Coraza: the signature still verifies after WAF body
	// inspection and the upstream receives exactly the delivered bytes.
	hook := func(provider, path string) string {
		created := h.accessctl("users", "create-webhook", "--id", user["id"].(string), "--name", provider,
			"--audience", "demo", "--provider", provider, "--path", path)
		value := created["secret"].(string)
		sentinel(value)
		return value
	}
	payload := []byte("{\n  \"ref\": \"refs/heads/main\",\n  \"commits\": [{\"message\": \"écrit à la main\"}],\n  \"pad\": \"" + strings.Repeat("x", 4096) + "\"\n}")
	deliver := func(path string, headers map[string]string, body []byte) (int, map[string]any) {
		request, err := http.NewRequest(http.MethodPost, h.origin+path, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Content-Type", "application/json")
		for name, value := range headers {
			request.Header.Set(name, value)
		}
		response, err := http.DefaultClient.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		var echo map[string]any
		_ = json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&echo)
		return response.StatusCode, echo
	}
	digest := sha256.Sum256(payload)
	gitlabSecret := hook("gitlab-token", "/hooks/gitlab")
	status, delivered := deliver("/hooks/gitlab", map[string]string{"X-Gitlab-Token": gitlabSecret}, payload)
	if status != http.StatusOK || delivered["body_sha256"] != hex.EncodeToString(digest[:]) || strings.Contains(fmt.Sprint(delivered["headers"]), gitlabSecret) {
		t.Fatalf("GitLab delivery through the WAF: %d %v", status, delivered["body_sha256"])
	}
	githubSecret := hook("github-hmac", "/hooks/github")
	mac := hmac.New(sha256.New, []byte(githubSecret))
	mac.Write(payload)
	signature := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	status, delivered = deliver("/hooks/github", map[string]string{"X-Hub-Signature-256": signature}, payload)
	if status != http.StatusOK || delivered["body_sha256"] != hex.EncodeToString(digest[:]) {
		t.Fatalf("GitHub HMAC delivery through the WAF: %d %v", status, delivered["body_sha256"])
	}
	if status, _ := deliver("/hooks/github", map[string]string{"X-Hub-Signature-256": signature}, append(payload, ' ')); status != http.StatusUnauthorized {
		t.Fatalf("altered body accepted: %d", status)
	}

	largeUploads(t, h, user["id"].(string))
	streamsThroughTheWAF(t, h, user["id"].(string))
	mutualTLS(t, h, user["id"].(string))

	// The consumed link is useless in another browser.
	other := browser(t, allocator)
	navigate(t, other, link)
	click(t, other, "#enroll")
	waitFor(t, other, `document.getElementById("status").classList.contains("error")`, "a consumed link to be refused")
	accessible(t, other, "enroll-refused")
}

// tempFile writes content (a scope or a CSR) for accessctl and returns its path.
func tempFile(t *testing.T, content string) string {
	t.Helper()
	file, err := os.CreateTemp("", "scope-*.json")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Remove(file.Name()) })
	fmt.Fprint(file, content)
	file.Close()
	return file.Name()
}

// streamsThroughTheWAF opens a WebSocket tunnel and an SSE response through
// Coraza, access_guard and reverse_proxy in the assembled binary, then checks
// that revoking each token closes its open flow within the 5 s target.
func streamsThroughTheWAF(t *testing.T, h *harness, userID string) {
	t.Helper()
	const target = 5 * time.Second
	scope := tempFile(t, `[{"service":"demo","action":"stream","resource":"/stream"}]`)
	newToken := func(name string) (string, string) {
		issued := h.accessctl("users", "create-token", "--id", userID, "--name", name, "--audience", "demo", "--scope", scope, "--ttl", "1h")
		secret := issued["secret"].(string)
		sentinel(secret)
		return issued["token"].(map[string]any)["id"].(string), secret
	}
	endpoint, err := url.Parse(h.origin)
	if err != nil {
		t.Fatal(err)
	}
	dial := func() (net.Conn, error) {
		if endpoint.Scheme == "https" {
			// Through a TLS edge, upgrades need HTTP/1.1 over TLS.
			return tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", net.JoinHostPort(endpoint.Hostname(), "443"),
				&tls.Config{ServerName: endpoint.Hostname(), NextProtos: []string{"http/1.1"}, MinVersion: tls.VersionTLS12})
		}
		return net.DialTimeout("tcp", endpoint.Host, 5*time.Second)
	}
	waitClosed := func(read func() error, since time.Time, what string) {
		t.Helper()
		done := make(chan time.Duration, 1)
		go func() {
			for read() == nil {
			}
			done <- time.Since(since)
		}()
		select {
		case elapsed := <-done:
			if elapsed > target {
				t.Fatalf("%s closed %s after revocation (target %s)", what, elapsed, target)
			}
			fmt.Printf("%s closed %s after revocation\n", what, elapsed.Round(time.Millisecond))
		case <-time.After(target + 2*time.Second):
			t.Fatalf("%s still open after revocation", what)
		}
	}

	// WebSocket upgrade through the WAF: authorized at opening, echo works.
	wsID, wsToken := newToken("ws")
	conn, err := dial()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	upgrade, _ := http.NewRequest(http.MethodGet, h.origin+"/stream/ws", nil)
	upgrade.Header.Set("Connection", "Upgrade")
	upgrade.Header.Set("Upgrade", "websocket")
	upgrade.Header.Set("Sec-WebSocket-Version", "13")
	upgrade.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	upgrade.Header.Set("Huisclos-Token", wsToken)
	if err := upgrade.Write(conn); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(conn)
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	switched, err := http.ReadResponse(reader, upgrade)
	if err != nil || switched.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("WebSocket upgrade through the WAF: %v %v", switched, err)
	}
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	echo := make([]byte, 4)
	if _, err := io.ReadFull(reader, echo); err != nil || string(echo) != "ping" {
		t.Fatalf("tunnel does not echo: %q %v", echo, err)
	}
	// Opening without a token or with the WAF block marker is refused.
	for name, request := range map[string]func(*http.Request){
		"anonymous": func(r *http.Request) {},
		"waf block": func(r *http.Request) {
			r.Header.Set("Huisclos-Token", wsToken)
			r.URL.RawQuery = url.Values{"stage0_block": {"yes"}}.Encode()
		},
	} {
		probe, _ := http.NewRequest(http.MethodGet, h.origin+"/stream/ws", nil)
		probe.Header.Set("Connection", "Upgrade")
		probe.Header.Set("Upgrade", "websocket")
		request(probe)
		response, err := http.DefaultClient.Do(probe)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		if response.StatusCode == http.StatusSwitchingProtocols || response.StatusCode < 400 {
			t.Fatalf("%s WebSocket opening accepted: %d", name, response.StatusCode)
		}
	}
	_ = conn.SetReadDeadline(time.Time{})
	start := time.Now()
	h.accessctl("users", "revoke-token", "--id", userID, "--token", wsID)
	buffer := make([]byte, 64)
	waitClosed(func() error { _, err := reader.Read(buffer); return err }, start, "WebSocket through the WAF")

	// SSE through the WAF, then revocation of its token.
	sseID, sseToken := newToken("sse")
	request, _ := http.NewRequest(http.MethodGet, h.origin+"/stream/sse", nil)
	request.Header.Set("Huisclos-Token", sseToken)
	response, err := (&http.Client{Timeout: 30 * time.Second}).Do(request)
	if err != nil || response.StatusCode != http.StatusOK {
		t.Fatalf("SSE through the WAF: %v %v", response, err)
	}
	defer response.Body.Close()
	events := bufio.NewReader(response.Body)
	if line, err := events.ReadString('\n'); err != nil || !strings.HasPrefix(line, "data: ") {
		t.Fatalf("no SSE event: %q %v", line, err)
	}
	start = time.Now()
	h.accessctl("users", "revoke-token", "--id", userID, "--token", sseID)
	waitClosed(func() error { _, err := events.ReadString('\n'); return err }, start, "SSE through the WAF")
}

// mutualTLS issues a client certificate from a CSR through accessctl (Caddy
// pki authority), then uses it over a real TLS handshake with the gateway.
func mutualTLS(t *testing.T, h *harness, userID string) {
	t.Helper()
	tlsOrigin := env(t, "HUISCLOS_E2E_TLS_ORIGIN")
	rootPEM, err := os.ReadFile(env(t, "HUISCLOS_E2E_SERVER_ROOT"))
	if err != nil {
		t.Fatalf("server root: %v", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(rootPEM) {
		t.Fatal("server root is not PEM")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "requested-admin"}}, key)
	if err != nil {
		t.Fatal(err)
	}
	csrFile := tempFile(t, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr})))
	issued := h.accessctl("users", "issue-certificate", "--id", userID, "--name", "e2e-agent", "--audience", "demo",
		"--scope", tempFile(t, `[{"service":"demo","action":"read","resource":"/documents"}]`), "--csr", csrFile, "--ttl", "24h")
	leaf, _ := pem.Decode([]byte(issued["certificate_pem"].(string)))
	intermediate, _ := pem.Decode([]byte(issued["chain_pem"].(string)))
	if leaf == nil || intermediate == nil {
		t.Fatal("issuance did not return a leaf and its chain")
	}
	certificateID := issued["certificate"].(map[string]any)["id"].(string)
	client := func(certificate *tls.Certificate) *http.Client {
		config := &tls.Config{RootCAs: roots, ServerName: "localhost", MinVersion: tls.VersionTLS13}
		if certificate != nil {
			config.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return certificate, nil }
		}
		return &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: config, ForceAttemptHTTP2: true}}
	}
	get := func(c *http.Client) (int, string) {
		t.Helper()
		response, err := c.Get(tlsOrigin + "/documents")
		if err != nil {
			t.Fatalf("mTLS request: %v", err)
		}
		defer response.Body.Close()
		body, _ := io.ReadAll(io.LimitReader(response.Body, 1<<20))
		return response.StatusCode, string(body)
	}
	if status, _ := get(client(nil)); status != http.StatusUnauthorized {
		t.Fatalf("mTLS site without a certificate: %d", status)
	}
	machine := client(&tls.Certificate{Certificate: [][]byte{leaf.Bytes, intermediate.Bytes}, PrivateKey: key})
	status, body := get(machine)
	if status != http.StatusOK || !strings.Contains(body, `"X-Huisclos-Auth-Method":["mtls"]`) || !strings.Contains(body, certificateID) {
		t.Fatalf("issued certificate through the assembled binary: %d %.300s", status, body)
	}
	if _, err := client(&tls.Certificate{Certificate: [][]byte{leaf.Bytes}, PrivateKey: key}).Get(tlsOrigin + "/documents"); err == nil {
		t.Fatal("leaf without its intermediate passed the handshake")
	}
	h.accessctl("users", "revoke-certificate", "--id", userID, "--certificate", certificateID)
	if status, _ := get(machine); status != http.StatusUnauthorized {
		t.Fatalf("revoked certificate accepted on the open connection: %d", status)
	}
}

// largeUploads qualifies the large-upload profile: bodies up to the
// route's inspected limit reach the upstream byte for byte, an attack inside
// a large body is still blocked, and anything larger is rejected (413).
func largeUploads(t *testing.T, h *harness, userID string) {
	t.Helper()
	issued := h.accessctl("users", "create-token", "--id", userID, "--name", "uploader", "--audience", "demo",
		"--scope", tempFile(t, `[{"service":"demo","action":"upload","resource":"/uploads"}]`), "--ttl", "1h")
	token := issued["secret"].(string)
	sentinel(token)
	upload := func(contentType string, body []byte) (int, map[string]any) {
		t.Helper()
		request, err := http.NewRequest(http.MethodPost, h.origin+"/uploads/file", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Content-Type", contentType)
		request.Header.Set("Huisclos-Token", token)
		response, err := (&http.Client{Timeout: 60 * time.Second}).Do(request)
		if err != nil {
			t.Fatalf("upload of %d bytes: %v", len(body), err)
		}
		defer response.Body.Close()
		raw, _ := io.ReadAll(io.LimitReader(response.Body, 1<<20))
		var echo map[string]any
		if json.Unmarshal(raw, &echo) != nil {
			echo = map[string]any{"refusal": string(raw[:min(len(raw), 200)])}
		}
		return response.StatusCode, echo
	}
	// multipartFile wraps content as a browser file upload (CRS allows
	// multipart/form-data, not application/octet-stream, by default).
	multipartFile := func(content []byte) (string, []byte) {
		var buffer bytes.Buffer
		writer := multipart.NewWriter(&buffer)
		part, err := writer.CreateFormFile("file", "upload.bin")
		if err != nil {
			t.Fatal(err)
		}
		part.Write(content)
		writer.Close()
		return writer.FormDataContentType(), buffer.Bytes()
	}
	large := make([]byte, 4<<20)
	if _, err := rand.Read(large); err != nil {
		t.Fatal(err)
	}
	if status, echo := upload(multipartFile([]byte("small text file"))); status != http.StatusOK {
		t.Fatalf("small multipart upload: %d %q", status, echo["refusal"])
	}
	// Contract: the CRS restricts the Expect header (rule 920450), so a
	// client must not send "Expect: 100-continue" (curl: -H 'Expect:').
	contentType, small := multipartFile([]byte("small text file"))
	expecting, _ := http.NewRequest(http.MethodPost, h.origin+"/uploads/file", bytes.NewReader(small))
	expecting.Header.Set("Content-Type", contentType)
	expecting.Header.Set("Huisclos-Token", token)
	expecting.Header.Set("Expect", "100-continue")
	// Behind an HTTP/2 edge (HUISCLOS_E2E_EDGE=1) the Expect header never
	// reaches huisclos, so the contract only applies to direct HTTP/1.1.
	if response, err := http.DefaultClient.Do(expecting); err != nil {
		t.Fatal(err)
	} else {
		response.Body.Close()
		if os.Getenv("HUISCLOS_E2E_EDGE") == "" && response.StatusCode != http.StatusForbidden {
			t.Fatalf("Expect: 100-continue is not refused by the CRS profile: %d", response.StatusCode)
		}
	}
	contentType, body := multipartFile(large)
	digest := sha256.Sum256(body)
	status, echo := upload(contentType, body)
	if status != http.StatusOK || echo["body_sha256"] != hex.EncodeToString(digest[:]) || echo["body_length"] != float64(len(body)) {
		t.Fatalf("4 MiB multipart upload: %d %v %v %q", status, echo["body_length"], echo["body_sha256"], echo["refusal"])
	}
	attack := append([]byte("comment=%3Cscript%3Ealert(1)%3C%2Fscript%3E&pad="), bytes.Repeat([]byte("a"), 3<<20)...)
	if status, _ := upload("application/x-www-form-urlencoded", attack); status != http.StatusForbidden {
		t.Fatalf("attack inside a 3 MiB form was not blocked: %d", status)
	}
	contentType, body = multipartFile(make([]byte, 9<<20))
	if status, _ := upload(contentType, body); status != http.StatusRequestEntityTooLarge {
		t.Fatalf("9 MiB upload above the inspected limit: %d", status)
	}
	// The default routes keep the strict 64 KiB profile.
	contentType, body = multipartFile(make([]byte, 128<<10))
	request, _ := http.NewRequest(http.MethodPost, h.origin+"/documents", bytes.NewReader(body))
	request.Header.Set("Content-Type", contentType)
	response, err := (&http.Client{Timeout: 30 * time.Second}).Do(request)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("128 KiB body on the strict profile: %d", response.StatusCode)
	}
}

// originHost is the host-only cookie domain expected for the tested origin.
func originHost(t *testing.T, origin string) string {
	t.Helper()
	parsed, err := url.Parse(origin)
	if err != nil {
		t.Fatal(err)
	}
	return parsed.Hostname()
}

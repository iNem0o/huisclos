//go:build deploy

// Package deploy is the client side of the deployment recipe smoke test.
// It runs inside the product image on the
// smoke network, against a gateway configured by deploy/compose.yaml in one
// exposure topology, and proves through the real network path:
//   - a passkey enrollment, a sign-in and a session-protected request;
//   - the client IP that huisclos resolved (X-Forwarded-For produced by the
//     proxy for the upstream) is this container's own address, not a relay's;
//   - the connect rate limiter keys on that address (a second client with
//     another address is not throttled by the first one's exhaustion);
//   - a client certificate issued by the huisclos_clients authority
//     authenticates through the TLS path of the topology (passthrough
//     included), and connect/whoami identifies it;
//   - topology B only: a PROXY header sent by an address outside the allow
//     list is refused.
//
// It is a test binary, never part of a product image. testauthn is a
// software authenticator for tests only.
package deploy

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iNem0o/huisclos/internal/testauthn"
)

func env(t *testing.T, name string) string {
	t.Helper()
	value := os.Getenv(name)
	if value == "" {
		t.Fatalf("%s is required by the isolated deployment test", name)
	}
	return value
}

// evidence prints one machine-readable line collected by the orchestrator.
func evidence(name string, value map[string]any) {
	value["check"] = name
	line, _ := json.Marshal(value)
	fmt.Println("DEPLOY_EVIDENCE " + string(line))
}

func roots(t *testing.T) *x509.CertPool {
	t.Helper()
	pool := x509.NewCertPool()
	for _, path := range strings.Split(env(t, "DEPLOY_ROOTS"), ",") {
		data, err := os.ReadFile(path)
		if err != nil || !pool.AppendCertsFromPEM(data) {
			t.Fatalf("trust root %s unreadable: %v", path, err)
		}
	}
	// ACME variants: the issuance root of the test CA (Pebble) is generated
	// at its start; read it over TLS verified by the roots above.
	if extra := os.Getenv("DEPLOY_EXTRA_ROOT_URL"); extra != "" {
		fetch := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}}
		var lastErr error
		for i := 0; i < 60; i++ {
			response, err := fetch.Get(extra)
			if err == nil {
				data, _ := io.ReadAll(io.LimitReader(response.Body, 1<<20))
				response.Body.Close()
				if response.StatusCode == http.StatusOK && pool.AppendCertsFromPEM(data) {
					return pool
				}
				err = fmt.Errorf("status %d", response.StatusCode)
			}
			lastErr = err
			time.Sleep(time.Second)
		}
		t.Fatalf("test CA root %s: %v", extra, lastErr)
	}
	return pool
}

// client is an HTTPS client that records the local address of its last
// connection, i.e. the address this container used on the smoke network.
type client struct {
	http  *http.Client
	mu    sync.Mutex
	local string
}

func newClient(t *testing.T, pool *x509.CertPool, certificate *tls.Certificate) *client {
	t.Helper()
	c := &client{}
	config := &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	if certificate != nil {
		config.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return certificate, nil }
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	jar, _ := cookiejar.New(nil)
	c.http = &http.Client{
		Jar:     jar,
		Timeout: 30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Transport: &http.Transport{
			TLSClientConfig:   config,
			ForceAttemptHTTP2: true,
			DisableKeepAlives: true,
			DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
				conn, err := dialer.DialContext(ctx, network, address)
				if err == nil {
					host, _, _ := net.SplitHostPort(conn.LocalAddr().String())
					c.mu.Lock()
					c.local = host
					c.mu.Unlock()
				}
				return conn, err
			},
		},
	}
	return c
}

func (c *client) localAddress() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.local
}

type reply struct {
	status int
	body   []byte
	header http.Header
	tls    *tls.ConnectionState
}

func (c *client) do(t *testing.T, method, target, origin string, body []byte) reply {
	t.Helper()
	request, err := http.NewRequest(method, target, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Accept", "application/json")
	if method == http.MethodPost {
		request.Header.Set("Origin", origin)
		request.Header.Set("Huisclos-Request", "1")
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := c.http.Do(request)
	if err != nil {
		t.Fatalf("%s %s: %v", method, target, err)
	}
	defer response.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	return reply{status: response.StatusCode, body: data, header: response.Header, tls: response.TLS}
}

func accessctl(t *testing.T, args ...string) map[string]any {
	t.Helper()
	command := exec.Command(env(t, "DEPLOY_ACCESSCTL"), append([]string{"--socket", env(t, "DEPLOY_SOCKET")}, args...)...)
	var stderr bytes.Buffer
	command.Stderr = &stderr
	output, err := command.Output()
	if err != nil {
		t.Fatalf("accessctl %v: %v: %s", args, err, stderr.String())
	}
	var value map[string]any
	if err := json.Unmarshal(output, &value); err != nil {
		t.Fatalf("accessctl %v: invalid JSON", args)
	}
	return value
}

func tempFile(t *testing.T, content string) string {
	t.Helper()
	file, err := os.CreateTemp("", "deploy-*")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if _, err := file.WriteString(content); err != nil {
		t.Fatal(err)
	}
	return file.Name()
}

func csr(t *testing.T) (*ecdsa.PrivateKey, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "deploy-smoke"}}, key)
	if err != nil {
		t.Fatal(err)
	}
	return key, der
}

// echo decodes the test upstream's reflection of the forwarded request.
func echo(t *testing.T, r reply) http.Header {
	t.Helper()
	var value struct {
		Headers http.Header `json:"headers"`
	}
	if err := json.Unmarshal(r.body, &value); err != nil {
		t.Fatalf("upstream echo expected, got %d %q", r.status, r.body)
	}
	return value.Headers
}

func firstForwarded(header http.Header) string {
	return strings.TrimSpace(strings.Split(header.Get("X-Forwarded-For"), ",")[0])
}

// TestRecipe dispatches on DEPLOY_MODE: full | fresh-client | spoof.
func TestRecipe(t *testing.T) {
	switch mode := env(t, "DEPLOY_MODE"); mode {
	case "full":
		full(t)
	case "fresh-client":
		freshClient(t)
	case "spoof":
		spoof(t)
	default:
		t.Fatalf("unknown DEPLOY_MODE %q", mode)
	}
}

func full(t *testing.T) {
	origin, mtlsOrigin := env(t, "DEPLOY_ORIGIN"), env(t, "DEPLOY_MTLS_ORIGIN")
	pool := roots(t)
	browser := newClient(t, pool, nil)

	// The server certificate may still be on its way (ACME variants): wait
	// for a verified TLS handshake on the topology's path.
	deadline := time.Now().Add(150 * time.Second)
	for {
		response, err := browser.http.Get(origin + "/_huisclos/login")
		if err == nil {
			response.Body.Close()
			evidence("server-certificate", map[string]any{"issuer": response.TLS.PeerCertificates[0].Issuer.String(),
				"dns_names": response.TLS.PeerCertificates[0].DNSNames})
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no verified TLS handshake with %s: %v", origin, err)
		}
		time.Sleep(2 * time.Second)
	}

	// Topologies A and B: the HTTP port only redirects to HTTPS (through the
	// relay and its PROXY header in topology B).
	if os.Getenv("DEPLOY_HTTP_REDIRECT") == "1" {
		plain := &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		response, err := plain.Get(strings.Replace(origin, "https://", "http://", 1) + "/documents")
		if err != nil {
			t.Fatalf("HTTP port: %v", err)
		}
		response.Body.Close()
		if response.StatusCode != http.StatusPermanentRedirect || response.Header.Get("Location") != origin+"/documents" {
			t.Fatalf("HTTP port: %d %q", response.StatusCode, response.Header.Get("Location"))
		}
		evidence("http-redirect", map[string]any{"http_status": response.StatusCode, "location": response.Header.Get("Location")})
	}

	// Closed by default: no credential, no upstream; the portal answers.
	if r := browser.do(t, http.MethodGet, origin+"/documents", "", nil); r.status != http.StatusUnauthorized {
		t.Fatalf("anonymous /documents: %d %s", r.status, r.body)
	}
	page := browser.do(t, http.MethodGet, origin+"/_huisclos/login", "", nil)
	if page.status != http.StatusOK {
		t.Fatalf("portal login page: %d", page.status)
	}
	// Operator brand mounted by HUISCLOS_BRAND_DIR.
	if name := os.Getenv("DEPLOY_BRAND_NAME"); name != "" {
		if !strings.Contains(string(page.body), name) && !strings.Contains(string(page.body), html.EscapeString(name)) {
			t.Fatalf("operator brand %q absent from the portal", name)
		}
		evidence("operator-brand", map[string]any{"name": name})
	}

	// Provision through the real control plane (Unix socket).
	permissions := tempFile(t, `[{"service":"demo","action":"read","resource":"/documents"}]`)
	role := accessctl(t, "roles", "create", "--name", "readers", "--permissions", permissions)
	accessctl(t, "roles", "activation", "--id", role["id"].(string), "--automatic")
	user := accessctl(t, "users", "create", "--username", "smoke")
	userID := user["id"].(string)
	accessctl(t, "users", "roles", "--id", userID, "--role", role["id"].(string))
	link := accessctl(t, "users", "invite", "--id", userID)["link"].(string)
	if !strings.HasPrefix(link, origin+"/_huisclos/enroll#") {
		t.Fatalf("invitation link is not on the declared origin")
	}
	secret := link[strings.Index(link, "#")+1:]

	// Passkey enrollment and sign-in over the topology's network path.
	device := testauthn.New(origin)
	begin, _ := json.Marshal(map[string]string{"secret": secret})
	r := browser.do(t, http.MethodPost, origin+"/_huisclos/api/enroll/begin", origin, begin)
	if r.status != http.StatusOK {
		t.Fatalf("enroll begin: %d %s", r.status, r.body)
	}
	credential, err := device.Register(r.body, testauthn.NoFault)
	if err != nil {
		t.Fatal(err)
	}
	finish, _ := json.Marshal(map[string]any{"credential": json.RawMessage(credential), "name": "smoke key"})
	if r = browser.do(t, http.MethodPost, origin+"/_huisclos/api/enroll/finish", origin, finish); r.status != http.StatusOK {
		t.Fatalf("enroll finish: %d %s", r.status, r.body)
	}
	if state := accessctl(t, "users", "get", "--id", userID)["state"]; state != "ACTIVE" {
		t.Fatalf("state after enrollment: %v", state)
	}
	if r = browser.do(t, http.MethodPost, origin+"/_huisclos/api/login/begin", origin, []byte("{}")); r.status != http.StatusOK {
		t.Fatalf("login begin: %d %s", r.status, r.body)
	}
	assertion, err := device.Login(r.body, testauthn.NoFault)
	if err != nil {
		t.Fatal(err)
	}
	login, _ := json.Marshal(map[string]any{"credential": json.RawMessage(assertion)})
	if r = browser.do(t, http.MethodPost, origin+"/_huisclos/api/login/finish", origin, login); r.status != http.StatusOK {
		t.Fatalf("login finish: %d %s", r.status, r.body)
	}

	// Session request: the upstream sees the identity produced by the proxy
	// and the client address that huisclos resolved.
	r = browser.do(t, http.MethodGet, origin+"/documents", "", nil)
	if r.status != http.StatusOK {
		t.Fatalf("session /documents: %d %s", r.status, r.body)
	}
	headers := echo(t, r)
	if headers.Get("X-Huisclos-Auth-Method") != "session" || headers.Get("X-Huisclos-Username") != "smoke" {
		t.Fatalf("identity headers: %v", headers)
	}
	local := browser.localAddress()
	if firstForwarded(headers) != local {
		t.Fatalf("client IP seen by huisclos %q, this client is %q", headers.Get("X-Forwarded-For"), local)
	}
	evidence("session-client-ip", map[string]any{"client_address": local, "x_forwarded_for": headers.Get("X-Forwarded-For"),
		"tls_version": tls.VersionName(r.tls.Version), "alpn": r.tls.NegotiatedProtocol})

	// The connect rate limiter keys on the same resolved address: ten
	// requests pass, the eleventh is throttled.
	_, previewCSR := csr(t)
	preview, _ := json.Marshal(map[string]string{"csr": base64.RawURLEncoding.EncodeToString(previewCSR)})
	statuses := []int{}
	for i := 0; i < 11; i++ {
		statuses = append(statuses, browser.do(t, http.MethodPost, origin+"/_huisclos/api/connect/preview", origin, preview).status)
	}
	for i, status := range statuses {
		if (i < 10 && status != http.StatusOK) || (i == 10 && status != http.StatusTooManyRequests) {
			t.Fatalf("connect preview statuses %v: expected 10 x 200 then 429", statuses)
		}
	}
	evidence("rate-limit-exhausted", map[string]any{"client_address": browser.localAddress(), "statuses": statuses})

	// Client certificate issued by the huisclos_clients authority.
	key, der := csr(t)
	csrFile := tempFile(t, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})))
	scope := tempFile(t, `[{"service":"demo","action":"read","resource":"/documents"}]`)
	issued := accessctl(t, "users", "issue-certificate", "--id", userID, "--name", "smoke-agent", "--audience", "demo",
		"--scope", scope, "--csr", csrFile, "--ttl", "24h")
	leaf, _ := pem.Decode([]byte(issued["certificate_pem"].(string)))
	intermediate, _ := pem.Decode([]byte(issued["chain_pem"].(string)))
	if leaf == nil || intermediate == nil {
		t.Fatal("issuance did not return a leaf and its chain")
	}
	certificate := &tls.Certificate{Certificate: [][]byte{leaf.Bytes, intermediate.Bytes}, PrivateKey: key}
	machine := newClient(t, pool, certificate)
	r = machine.do(t, http.MethodGet, mtlsOrigin+"/documents", "", nil)
	if r.status != http.StatusOK {
		t.Fatalf("mTLS /documents: %d %s", r.status, r.body)
	}
	headers = echo(t, r)
	if headers.Get("X-Huisclos-Auth-Method") != "mtls" || headers.Get("X-Huisclos-Username") != "smoke" {
		t.Fatalf("mTLS identity headers: %v", headers)
	}
	if firstForwarded(headers) != machine.localAddress() {
		t.Fatalf("mTLS: client IP seen by huisclos %q, this client is %q", headers.Get("X-Forwarded-For"), machine.localAddress())
	}
	whoami := machine.do(t, http.MethodGet, mtlsOrigin+"/_huisclos/api/connect/whoami", "", nil)
	var identity map[string]any
	if whoami.status != http.StatusOK || json.Unmarshal(whoami.body, &identity) != nil || identity["username"] != "smoke" {
		t.Fatalf("connect whoami: %d %s", whoami.status, whoami.body)
	}
	anonymous := newClient(t, pool, nil).do(t, http.MethodGet, mtlsOrigin+"/documents", "", nil)
	if anonymous.status != http.StatusUnauthorized {
		t.Fatalf("mTLS origin without certificate: %d", anonymous.status)
	}
	evidence("mtls", map[string]any{"origin": mtlsOrigin, "http_status": r.status, "auth_method": headers.Get("X-Huisclos-Auth-Method"),
		"x_forwarded_for": headers.Get("X-Forwarded-For"), "client_address": machine.localAddress(),
		"tls_version": tls.VersionName(r.tls.Version), "whoami": whoami.status, "whoami_auth_method": identity["auth_method"],
		"without_certificate": anonymous.status})
}

// freshClient runs from another address after full: its connect bucket is
// its own, so it is not throttled by the first client's exhaustion.
func freshClient(t *testing.T) {
	origin := env(t, "DEPLOY_ORIGIN")
	c := newClient(t, roots(t), nil)
	_, der := csr(t)
	preview, _ := json.Marshal(map[string]string{"csr": base64.RawURLEncoding.EncodeToString(der)})
	r := c.do(t, http.MethodPost, origin+"/_huisclos/api/connect/preview", origin, preview)
	if r.status != http.StatusOK {
		t.Fatalf("second client throttled or refused: %d %s", r.status, r.body)
	}
	evidence("rate-limit-per-client", map[string]any{"client_address": c.localAddress(), "http_status": r.status})
}

// spoof connects straight to the gateway, bypassing the relay, from an
// address outside HUISCLOS_PROXY_PROTOCOL_ALLOW.
func spoof(t *testing.T) {
	address := env(t, "DEPLOY_DIRECT_ADDR")
	host := strings.TrimPrefix(env(t, "DEPLOY_ORIGIN"), "https://")
	pool := roots(t)
	handshake := func(header string) error {
		conn, err := net.DialTimeout("tcp", address, 10*time.Second)
		if err != nil {
			return err
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		if header != "" {
			if _, err := io.WriteString(conn, header); err != nil {
				return err
			}
		}
		return tls.Client(conn, &tls.Config{ServerName: host, RootCAs: pool, MinVersion: tls.VersionTLS12}).Handshake()
	}
	forged := "PROXY TCP4 198.51.100.7 " + strings.Split(address, ":")[0] + " 40000 443\r\n"
	forgedErr := handshake(forged)
	if forgedErr == nil {
		t.Fatal("a PROXY header from an address outside the allow list was accepted")
	}
	plainErr := handshake("")
	if plainErr != nil {
		t.Fatalf("a direct TLS connection without PROXY header failed: %v", plainErr)
	}
	// Without a header the TCP address is kept: still closed by default.
	direct := newClient(t, pool, nil)
	direct.http.Transport.(*http.Transport).DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, address)
	}
	r := direct.do(t, http.MethodGet, (&url.URL{Scheme: "https", Host: host, Path: "/documents"}).String(), "", nil)
	if r.status != http.StatusUnauthorized {
		t.Fatalf("direct request without credential: %d", r.status)
	}
	evidence("proxy-protocol-spoof", map[string]any{"forged_header_refused": forgedErr.Error(), "direct_without_header": r.status})
}

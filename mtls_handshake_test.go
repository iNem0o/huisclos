package accessguard

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	_ "github.com/caddyserver/caddy/v2/modules/standard"
	"github.com/iNem0o/huisclos/internal/admin"
	"github.com/iNem0o/huisclos/internal/state"
)

// TestIssuedClientCertificateThroughRealTLSHandshake runs the assembled
// modules in-process: a Caddy pki authority signs a CSR through the
// administration API, Caddy verifies the client chain during a real TLS 1.3
// handshake against that authority's root, and access_guard then requires the
// registration and the owner's current rights on every request, including
// later requests multiplexed on the same HTTP/2 connection.
func TestIssuedClientCertificateThroughRealTLSHandshake(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	database, socket := filepath.Join(dir, "state.db"), filepath.Join(dir, "admin.sock")
	ctx := context.Background()
	if err := state.Initialize(ctx, database); err != nil {
		t.Fatal(err)
	}
	read := state.Permission{Service: "demo", Action: "read", Resource: "/documents"}
	owner := activeOwner(t, database, read)

	var upstreamHeaders http.Header
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHeaders = r.Header.Clone()
		_, _ = io.WriteString(w, "document")
	}))
	t.Cleanup(upstream.Close)

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	listener.Close()
	storage := filepath.Join(dir, "caddy")
	config := map[string]any{
		"admin":   map[string]any{"disabled": true, "config": map[string]any{"persist": false}},
		"storage": map[string]any{"module": "file_system", "root": storage},
		"logging": map[string]any{"logs": map[string]any{"default": map[string]any{"writer": map[string]any{"output": "discard"}}}},
		"apps": map[string]any{
			"pki": map[string]any{"certificate_authorities": map[string]any{
				"local":            map[string]any{"install_trust": false},
				"huisclos_clients": map[string]any{"name": "huisclos clients", "install_trust": false, "intermediate_lifetime": "8760h"},
			}},
			"access_control": map[string]any{"database": database, "admin_socket": socket, "client_ca": "huisclos_clients",
				"rp_id": "localhost", "rp_display_name": "huisclos", "rp_origins": []string{"https://localhost"}},
			"tls": map[string]any{
				"certificates": map[string]any{"automate": []string{"localhost"}},
				"automation":   map[string]any{"policies": []any{map[string]any{"subjects": []string{"localhost"}, "issuers": []any{map[string]any{"module": "internal", "ca": "local"}}}}},
			},
			"http": map[string]any{"servers": map[string]any{"mtls": map[string]any{
				"listen":          []string{address},
				"automatic_https": map[string]any{"disable": true},
				"tls_connection_policies": []any{map[string]any{"client_authentication": map[string]any{
					"mode": "verify_if_given",
					"ca":   map[string]any{"provider": "pki_root", "authority": []string{"huisclos_clients"}},
				}}},
				"routes": []any{map[string]any{
					// Deployment recipe: whoami answered by
					// Caddy itself from the identity headers access_guard produced.
					"match": []any{map[string]any{"path": []string{"/example/whoami"}}},
					"handle": []any{
						map[string]any{"handler": "access_guard", "permission": read, "accept_client_certs": true},
						map[string]any{"handler": "static_response", "status_code": 200,
							"headers": map[string]any{"Content-Type": []string{"application/json"}, "Cache-Control": []string{"no-store"}},
							"body":    whoamiRecipeBody},
					},
					"terminal": true,
				}, map[string]any{"handle": []any{
					map[string]any{"handler": "access_guard", "permission": read, "accept_client_certs": true},
					map[string]any{"handler": "reverse_proxy", "upstreams": []any{map[string]any{"dial": upstream.Listener.Addr().String()}}},
				}}},
			}}},
		},
	}
	raw, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	if err := caddy.Load(raw, true); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := caddy.Stop(); err != nil {
			t.Error(err)
		}
	})

	serverRoots := x509.NewCertPool()
	rootPEM, err := os.ReadFile(filepath.Join(storage, "pki", "authorities", "local", "root.crt"))
	if err != nil || !serverRoots.AppendCertsFromPEM(rootPEM) {
		t.Fatalf("server root unavailable: %v", err)
	}

	control, err := admin.NewClient(socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(control.Close)
	issue := func(name string) (tls.Certificate, tls.Certificate, string) {
		t.Helper()
		key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "requested-admin"}}, key)
		if err != nil {
			t.Fatal(err)
		}
		var result struct {
			Certificate state.CertificateInfo `json:"certificate"`
			LeafPEM     string                `json:"certificate_pem"`
			ChainPEM    string                `json:"chain_pem"`
		}
		err = control.Call(ctx, http.MethodPost, "/v1/admin/users/"+owner.ID+"/certificates/issue", map[string]any{
			"name": name, "audience": "demo", "scope": []state.Permission{read},
			"csr_pem": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})), "ttl_seconds": 86400,
		}, &result)
		if err != nil {
			t.Fatalf("issue %s: %v", name, err)
		}
		leaf, _ := pem.Decode([]byte(result.LeafPEM))
		intermediate, _ := pem.Decode([]byte(result.ChainPEM))
		if leaf == nil || intermediate == nil {
			t.Fatal("issuance did not return a leaf and its chain")
		}
		parsed, err := x509.ParseCertificate(leaf.Bytes)
		if err != nil || parsed.Subject.CommonName != name || result.Certificate.Fingerprint != state.Fingerprint(leaf.Bytes) {
			t.Fatalf("issued certificate does not match its registration: %v", err)
		}
		full := tls.Certificate{Certificate: [][]byte{leaf.Bytes, intermediate.Bytes}, PrivateKey: key}
		bare := tls.Certificate{Certificate: [][]byte{leaf.Bytes}, PrivateKey: key}
		return full, bare, result.Certificate.ID
	}
	// GetClientCertificate always presents the given certificate: Go's default
	// selection silently sends none when the chain does not match the CAs the
	// server advertises, which would test an anonymous client instead.
	var fetch func(client *http.Client, path string) (int, []byte, error)
	newClient := func(certificates ...tls.Certificate) *http.Client {
		config := &tls.Config{ServerName: "localhost", RootCAs: serverRoots, MinVersion: tls.VersionTLS13}
		if len(certificates) == 1 {
			config.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &certificates[0], nil }
		}
		return &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: config, ForceAttemptHTTP2: true}}
	}
	get := func(client *http.Client) (int, error) {
		status, _, err := fetch(client, "/documents")
		return status, err
	}
	fetch = func(client *http.Client, path string) (int, []byte, error) {
		request, _ := http.NewRequest(http.MethodGet, "https://"+address+path, nil)
		request.Host = "localhost" // client auth enables strict SNI/Host matching (421 otherwise)
		request.Header.Set(UserIDHeader, "forged")
		response, err := client.Do(request)
		if err != nil {
			return 0, nil, err
		}
		defer response.Body.Close()
		body, _ := io.ReadAll(io.LimitReader(response.Body, 1<<16))
		if response.ProtoMajor != 2 {
			t.Fatalf("expected HTTP/2 over the mTLS connection, got %s", response.Proto)
		}
		return response.StatusCode, body, nil
	}

	// The server certificate is obtained in the background; wait for TLS.
	anonymous := newClient()
	deadline := time.Now().Add(15 * time.Second)
	status, err := get(anonymous)
	for err != nil && time.Now().Before(deadline) {
		time.Sleep(100 * time.Millisecond)
		status, err = get(anonymous)
	}
	if err != nil || status != http.StatusUnauthorized {
		t.Fatalf("request without client certificate: %d %v", status, err)
	}

	full, bare, certificateID := issue("ci-runner")
	machine := newClient(full)
	upstreamHeaders = nil
	if status, err := get(machine); err != nil || status != http.StatusOK {
		t.Fatalf("issued certificate refused: %d %v", status, err)
	}
	if upstreamHeaders.Get(UserIDHeader) != owner.ID || upstreamHeaders.Get("X-Huisclos-Auth-Method") != "mtls" ||
		upstreamHeaders.Get("X-Huisclos-Credential-Id") != certificateID {
		t.Fatalf("upstream identity not produced by the proxy: %v", upstreamHeaders)
	}
	// The portal sees the TLS state Caddy verified: whoami names
	// the credential of this connection, and nobody without one.
	whoami := func(client *http.Client) (int, map[string]any) {
		t.Helper()
		status, body, err := fetch(client, "/_huisclos/api/connect/whoami")
		var out map[string]any
		if err != nil || json.Unmarshal(body, &out) != nil {
			t.Fatalf("whoami: %v %s", err, body)
		}
		return status, out
	}
	if status, me := whoami(machine); status != http.StatusOK || me["user_id"] != owner.ID || me["credential_id"] != certificateID || me["name"] != "ci-runner" {
		t.Fatalf("whoami with the issued certificate: %d %v", status, me)
	}
	if status, _ := whoami(anonymous); status != http.StatusUnauthorized {
		t.Fatalf("whoami without a certificate: %d", status)
	}
	status, body, err := fetch(machine, "/example/whoami")
	var recipe map[string]string
	if err != nil || status != http.StatusOK || json.Unmarshal(body, &recipe) != nil || recipe["user_id"] != owner.ID ||
		recipe["username"] != owner.Username || recipe["auth_method"] != "mtls" || recipe["credential_id"] != certificateID {
		t.Fatalf("respond-route whoami recipe: %d %v %s", status, err, body)
	}
	if status, _, err := fetch(anonymous, "/example/whoami"); err != nil || status != http.StatusUnauthorized {
		t.Fatalf("respond-route whoami without a certificate: %d %v", status, err)
	}

	// Without its intermediate the leaf does not chain to the trusted root:
	// the handshake itself fails before any HTTP processing.
	if status, err := get(newClient(bare)); err == nil {
		t.Fatalf("leaf without its intermediate passed the handshake: %d", status)
	}
	// A certificate from another authority is rejected during the handshake.
	if status, err := get(newClient(foreignClientCertificate(t))); err == nil {
		t.Fatalf("certificate from an untrusted authority passed the handshake: %d", status)
	}

	// Revocation applies to the next request on the SAME TLS connection.
	if err := control.Call(ctx, http.MethodPost, "/v1/admin/users/"+owner.ID+"/certificates/"+certificateID+"/revoke", struct{}{}, nil); err != nil {
		t.Fatal(err)
	}
	if status, err := get(machine); err != nil || status != http.StatusUnauthorized {
		t.Fatalf("revoked certificate still accepted on an open connection: %d %v", status, err)
	}
	if status, _ := whoami(machine); status != http.StatusUnauthorized {
		t.Fatalf("whoami still names a revoked certificate: %d", status)
	}

	// Rights are the owner's current ones: removing the role closes access.
	second, _, _ := issue("backup-agent")
	agent := newClient(second)
	if status, err := get(agent); err != nil || status != http.StatusOK {
		t.Fatalf("second certificate refused: %d %v", status, err)
	}
	if err := control.Call(ctx, http.MethodPut, "/v1/admin/users/"+owner.ID+"/roles", map[string]any{"role_ids": []string{}}, nil); err != nil {
		t.Fatal(err)
	}
	if status, err := get(agent); err != nil || status != http.StatusForbidden {
		t.Fatalf("certificate kept access after its owner lost the role: %d %v", status, err)
	}
}

// whoamiRecipeBody is the static_response body used for this route. The
// templated values are UUIDs, a username limited to [a-z0-9._-] and a fixed
// method name: none needs JSON escaping.
const whoamiRecipeBody = `{"user_id":"{http.request.header.X-Huisclos-User-Id}","username":"{http.request.header.X-Huisclos-Username}",` +
	`"auth_method":"{http.request.header.X-Huisclos-Auth-Method}","credential_id":"{http.request.header.X-Huisclos-Credential-Id}"}`

func activeOwner(t *testing.T, database string, permission state.Permission) state.User {
	t.Helper()
	ctx := context.Background()
	store, err := state.Open(database)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	operator := state.Actor{UID: uint32(os.Geteuid())}
	user, err := store.CreateUser(ctx, operator, state.UserInput{Username: "machine-owner"})
	if err != nil {
		t.Fatal(err)
	}
	invitation, _, err := store.CreateInvitation(ctx, operator, user.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	ceremony, err := store.CreateCeremony(ctx, state.CeremonyInput{Kind: state.CeremonyEnroll, UserID: user.ID, InvitationID: invitation.ID, Data: []byte("{}"), TTL: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.CompleteEnrollment(ctx, ceremony, state.NewCredential{ID: []byte("k"), Name: "P", PublicKey: []byte{1}}); err != nil {
		t.Fatal(err)
	}
	role, err := store.CreateRole(ctx, operator, state.RoleInput{Name: "readers", Permissions: []state.Permission{permission}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.SetUserRoles(ctx, operator, user.ID, []string{role.ID}); err != nil {
		t.Fatal(err)
	}
	user, err = store.GetUser(ctx, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	if user.State != state.Active {
		t.Fatal(errors.New("owner is not active"))
	}
	return user
}

func foreignClientCertificate(t *testing.T) tls.Certificate {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTemplate := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "foreign CA"}, IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	ca, _ := x509.ParseCertificate(caDER)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	template := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: fmt.Sprintf("foreign-%d", time.Now().UnixNano())},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, template, ca, &key.PublicKey, caKey)
	return tls.Certificate{Certificate: [][]byte{der, caDER}, PrivateKey: key}
}

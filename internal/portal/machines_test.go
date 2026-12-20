package portal

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/iNem0o/huisclos/internal/clientca"
	"github.com/iNem0o/huisclos/internal/state"
)

type fakeIssuer struct {
	chain []*x509.Certificate
	key   crypto.Signer
}

func (f fakeIssuer) Issue(request *x509.CertificateRequest, name string, ttl time.Duration) (clientca.Issued, error) {
	return clientca.Issue(request, name, ttl, f.chain, f.key, time.Now())
}

func newFakeIssuer(t *testing.T) fakeIssuer {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"}, IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(365 * 24 * time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	certificate, _ := x509.ParseCertificate(der)
	return fakeIssuer{chain: []*x509.Certificate{certificate}, key: key}
}

func csrPEM(t *testing.T) string {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "x"}}, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

func TestUsersIssueTheirOwnCertificatesAndWebhooks(t *testing.T) {
	e := newEnv(t)
	u, device := e.enrolled("dana")
	read := state.Permission{Service: "demo", Action: "read", Resource: "/documents"}
	role, err := e.store.CreateRole(context.Background(), operator, state.RoleInput{Name: "readers", Permissions: []state.Permission{read}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.store.SetUserRoles(context.Background(), operator, u.ID, []string{role.ID}); err != nil {
		t.Fatal(err)
	}
	token := e.session(device)
	csr, _ := json.Marshal(csrPEM(t))
	certificate := func(scope string) reply {
		return e.sessionCall("machines/certificate", token, "", []byte(`{"name":"laptop","audience":"demo","scope":`+scope+`,"csr_pem":`+string(csr)+`,"ttl_days":30}`))
	}
	webhook := func(provider, path string) reply {
		return e.sessionCall("machines/webhook", token, "", []byte(`{"name":"ci","audience":"demo","provider":"`+provider+`","method":"POST","path":"`+path+`"}`))
	}
	scope := `[{"service":"demo","action":"read","resource":"/documents"}]`

	// Without a configured authority or webhook key, creation is refused.
	if r := certificate(scope); r.status != http.StatusConflict || errorCode(t, r) != "client_ca_unconfigured" {
		t.Fatalf("issued without an authority: %d %s", r.status, r.body)
	}
	if r := webhook(state.ProviderGitHubHMAC, "/hooks/gh"); r.status != http.StatusConflict || errorCode(t, r) != "webhook_key_unconfigured" {
		t.Fatalf("HMAC webhook without a key: %d %s", r.status, r.body)
	}

	sealer, err := state.NewSealer([]byte("test-only-webhook-sealing-key-32"))
	if err != nil {
		t.Fatal(err)
	}
	e.svc.EnableMachines(sealer, newFakeIssuer(t))
	if r := certificate(`[{"service":"demo","action":"admin","resource":"/"}]`); r.status != http.StatusForbidden || errorCode(t, r) != "scope_exceeds_rights" {
		t.Fatalf("certificate beyond rights: %d %s", r.status, r.body)
	}
	if r := e.sessionCall("machines/certificate", token, "", []byte(`{"name":"laptop","audience":"demo","scope":`+scope+`,"csr_pem":"junk"}`)); r.status != http.StatusBadRequest {
		t.Fatalf("invalid CSR accepted: %d", r.status)
	}
	// The page sends the request as base64url DER; both forms at once are ambiguous.
	block, _ := pem.Decode([]byte(csrPEM(t)))
	der := base64.RawURLEncoding.EncodeToString(block.Bytes)
	for form, want := range map[string]int{`"csr":"` + der + `"`: http.StatusCreated, `"csr":"` + der + `","csr_pem":` + string(csr): http.StatusBadRequest,
		`"csr":"` + der + `="`: http.StatusBadRequest, `"csr":"AAAA"`: http.StatusBadRequest, `"csr":""`: http.StatusBadRequest} {
		if r := e.sessionCall("machines/certificate", token, "", []byte(`{"name":"laptop-der","audience":"demo","scope":`+scope+`,`+form+`}`)); r.status != want {
			t.Fatalf("certificate request %.20s: %d %s", form, r.status, r.body)
		}
	}
	r := certificate(scope)
	if r.status != http.StatusCreated {
		t.Fatalf("issue: %d %s", r.status, r.body)
	}
	var issued struct {
		Certificate state.CertificateInfo `json:"certificate"`
		LeafPEM     string                `json:"certificate_pem"`
		ChainPEM    string                `json:"chain_pem"`
	}
	if err := json.Unmarshal(r.body, &issued); err != nil || !strings.Contains(issued.LeafPEM, "BEGIN CERTIFICATE") || issued.ChainPEM == "" ||
		issued.Certificate.UserID != u.ID || strings.Contains(string(r.body), "PRIVATE KEY") {
		t.Fatalf("issued response: %v %s", err, r.body)
	}

	r = webhook(state.ProviderGitHubHMAC, "/hooks/gh")
	var created struct {
		Webhook state.WebhookInfo `json:"webhook"`
		Secret  string            `json:"secret"`
	}
	if r.status != http.StatusCreated || json.Unmarshal(r.body, &created) != nil || created.Secret == "" || created.Webhook.UserID != u.ID {
		t.Fatalf("webhook: %d %s", r.status, r.body)
	}
	list := e.do(http.MethodGet, "/_huisclos/api/machines", nil, withCookie(SessionCookie, token))
	if strings.Contains(string(list.body), created.Secret) || !strings.Contains(string(list.body), created.Webhook.ID) ||
		!strings.Contains(string(list.body), issued.Certificate.ID) {
		t.Fatalf("inventory leaks the secret or misses the new credentials: %s", list.body)
	}

	// Creation requires a fresh authentication, like every sensitive action.
	e.svc.freshness = time.Nanosecond
	if r := webhook(state.ProviderGitLabToken, "/hooks/gl"); r.status != http.StatusForbidden || errorCode(t, r) != "reauthentication_required" {
		t.Fatalf("created without a fresh authentication: %d %s", r.status, r.body)
	}
}

package admin

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/iNem0o/huisclos/internal/clientca"
)

type testIssuer struct {
	chain []*x509.Certificate
	key   *ecdsa.PrivateKey
	calls int
}

func (i *testIssuer) Issue(request *x509.CertificateRequest, name string, ttl time.Duration) (clientca.Issued, error) {
	i.calls++
	return clientca.Issue(request, name, ttl, i.chain, i.key, time.Now())
}

func newTestIssuer(t *testing.T) *testIssuer {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test issuer"}, IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(365 * 24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certificate, _ := x509.ParseCertificate(der)
	return &testIssuer{chain: []*x509.Certificate{certificate}, key: key}
}

func csrJSON(t *testing.T) string {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "x"}}, key)
	if err != nil {
		t.Fatal(err)
	}
	encoded, _ := json.Marshal(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})))
	return string(encoded)
}

func TestUnixAPIRefusesIssuanceWithoutClientCA(t *testing.T) {
	f := startFixture(t)
	u := createPreAuthUser(t, f, "erin")
	status, body := request(t, f, http.MethodPost, "/v1/admin/users/"+u.ID+"/certificates/issue",
		`{"name":"ci","audience":"demo","scope":[{"service":"demo","action":"read","resource":"/d"}],"csr_pem":`+csrJSON(t)+`}`, nil)
	requireStatus(t, status, http.StatusConflict, body)
	if code := object[ErrorResponse](t, body).Error.Code; code != "client_ca_unconfigured" {
		t.Fatalf("unexpected code %q", code)
	}
}

func TestUnixAPIIssuanceValidatesBeforeRegistering(t *testing.T) {
	f := stateFixture(t)
	issuer := newTestIssuer(t)
	server, err := New(Config{SocketPath: f.socket, Issuer: issuer}, f.store)
	if err != nil {
		t.Fatal(err)
	}
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	startClient(t, f, server)
	u := createPreAuthUser(t, f, "frank")
	path := "/v1/admin/users/" + u.ID + "/certificates/issue"
	scope := `"scope":[{"service":"demo","action":"read","resource":"/d"}]`
	for name, body := range map[string]string{
		"malformed csr": `{"name":"ci","audience":"demo",` + scope + `,"csr_pem":"-----BEGIN CERTIFICATE REQUEST-----\nAA==\n-----END CERTIFICATE REQUEST-----\n"}`,
		"negative ttl":  `{"name":"ci","audience":"demo",` + scope + `,"csr_pem":` + csrJSON(t) + `,"ttl_seconds":-1}`,
		"ttl too long":  `{"name":"ci","audience":"demo",` + scope + `,"csr_pem":` + csrJSON(t) + `,"ttl_seconds":99999999}`,
		"ttl too short": `{"name":"ci","audience":"demo",` + scope + `,"csr_pem":` + csrJSON(t) + `,"ttl_seconds":60}`,
		"unknown field": `{"name":"ci","audience":"demo",` + scope + `,"csr_pem":` + csrJSON(t) + `,"is_ca":true}`,
		"empty name":    `{"name":"","audience":"demo",` + scope + `,"csr_pem":` + csrJSON(t) + `}`,
	} {
		status, response := request(t, f, http.MethodPost, path, body, nil)
		if status != http.StatusBadRequest {
			t.Errorf("%s: status %d %s", name, status, response)
		}
	}
	// A valid request for a PRE_AUTH owner is signed but never registered:
	// nothing is returned and nothing usable exists afterwards.
	status, response := request(t, f, http.MethodPost, path, `{"name":"ci","audience":"demo",`+scope+`,"csr_pem":`+csrJSON(t)+`}`, nil)
	requireStatus(t, status, http.StatusConflict, response)
	if strings.Contains(string(response), "BEGIN CERTIFICATE") {
		t.Fatal("a refused issuance returned a certificate")
	}
	status, response = request(t, f, http.MethodGet, "/v1/admin/users/"+u.ID+"/certificates", "", nil)
	requireStatus(t, status, http.StatusOK, response)
	if !strings.Contains(string(response), `"items":[]`) {
		t.Fatalf("refused issuance registered a certificate: %s", response)
	}
	if status, response := request(t, f, http.MethodGet, path, "", nil); status != http.StatusMethodNotAllowed {
		t.Fatalf("GET on issue: %d %s", status, response)
	}
}

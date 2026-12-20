package accessguard

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/iNem0o/huisclos/internal/access"
	"github.com/iNem0o/huisclos/internal/state"
)

func clientChain(t *testing.T) (*x509.Certificate, *x509.Certificate) {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTemplate := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "machines CA"}, IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	ca, _ := x509.ParseCertificate(caDER)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafTemplate := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "agent"},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	leafDER, _ := x509.CreateCertificate(rand.Reader, leafTemplate, ca, &key.PublicKey, caKey)
	leaf, _ := x509.ParseCertificate(leafDER)
	return leaf, ca
}

func TestClientCertificatesRequireVerifiedChainAndRegistration(t *testing.T) {
	ctx := context.Background()
	app := initializedApp(t)
	if err := app.Start(); err != nil {
		t.Fatal(err)
	}
	store := app.stateStore()
	operator := state.Actor{UID: uint32(os.Geteuid())}
	read := state.Permission{Service: "demo", Action: "read", Resource: "/documents"}
	user, err := store.CreateUser(ctx, operator, state.UserInput{Username: "machine-owner"})
	if err != nil {
		t.Fatal(err)
	}
	invitation, _, _ := store.CreateInvitation(ctx, operator, user.ID, time.Hour)
	ceremony, _ := store.CreateCeremony(ctx, state.CeremonyInput{Kind: state.CeremonyEnroll, UserID: user.ID, InvitationID: invitation.ID, Data: []byte("{}"), TTL: time.Minute})
	if _, err := store.CompleteEnrollment(ctx, ceremony, state.NewCredential{ID: []byte("k"), Name: "P", PublicKey: []byte{1}}); err != nil {
		t.Fatal(err)
	}
	role, _ := store.CreateRole(ctx, operator, state.RoleInput{Name: "readers", Permissions: []state.Permission{read}})
	if _, err := store.SetUserRoles(ctx, operator, user.ID, []string{role.ID}); err != nil {
		t.Fatal(err)
	}
	leaf, ca := clientChain(t)
	registered, err := store.RegisterCertificate(ctx, operator, user.ID, state.CertificateInput{Name: "agent", Audience: "demo",
		Scope: []state.Permission{read}, PEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw}))})
	if err != nil {
		t.Fatal(err)
	}
	policy, _ := access.NewPolicy(nil)
	guard := &Middleware{Permission: &read, AcceptClientCerts: true, AcceptTokens: true, policy: policy, control: app}
	verified := &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf, ca}}}
	serve := func(m *Middleware, connection *tls.ConnectionState, token string) (int, http.Header) {
		r := httptest.NewRequest(http.MethodGet, "/documents", nil)
		r.TLS = connection
		r.Header.Set("X-Huisclos-User-Id", "forged")
		if token != "" {
			r.Header.Set(TokenHeader, token)
		}
		w := httptest.NewRecorder()
		var forwarded http.Header
		next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
			forwarded = r.Header.Clone()
			w.WriteHeader(http.StatusNoContent)
			return nil
		})
		if err := m.ServeHTTP(w, r, next); err != nil {
			t.Fatal(err)
		}
		return w.Code, forwarded
	}
	status, forwarded := serve(guard, verified, "")
	if status != http.StatusNoContent || forwarded.Get(AuthMethodHeader) != "mtls" || forwarded.Get(UserIDHeader) != user.ID ||
		forwarded.Get(CredentialIDHeader) != registered.ID {
		t.Fatalf("verified registered certificate: %d %v", status, forwarded)
	}
	if status, _ := serve(guard, &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}}, ""); status != http.StatusUnauthorized {
		t.Fatalf("unverified chain accepted: %d", status)
	}
	if status, _ := serve(guard, verified, "hct_anything"); status != http.StatusBadRequest {
		t.Fatalf("certificate plus token accepted: %d", status)
	}
	other, otherCA := clientChain(t)
	if status, _ := serve(guard, &tls.ConnectionState{PeerCertificates: []*x509.Certificate{other}, VerifiedChains: [][]*x509.Certificate{{other, otherCA}}}, ""); status != http.StatusUnauthorized {
		t.Fatalf("unregistered certificate accepted: %d", status)
	}
	noCerts := &Middleware{Permission: &read, policy: policy, control: app}
	// Without accept_client_certs the certificate is ignored; with no session
	// (and no relying party in this app) the request never reaches upstream.
	if status, forwarded := serve(noCerts, verified, ""); status == http.StatusNoContent || forwarded != nil {
		t.Fatalf("certificate accepted on a route without accept_client_certs: %d", status)
	}
	if err := store.RevokeCertificate(ctx, operator, user.ID, registered.ID); err != nil {
		t.Fatal(err)
	}
	// Same TLS state, as on a reused HTTP/2 connection: the next request fails.
	if status, _ := serve(guard, verified, ""); status != http.StatusUnauthorized {
		t.Fatalf("revoked certificate accepted on an established connection: %d", status)
	}
}

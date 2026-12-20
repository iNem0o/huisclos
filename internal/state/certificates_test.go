package state

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"testing"
	"time"
)

// testCertificate returns a PEM certificate and its DER, signed by a fresh CA.
func testCertificate(t *testing.T, mutate func(*x509.Certificate)) (string, []byte) {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"}, IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "agent-01"},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, KeyUsage: x509.KeyUsageDigitalSignature,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	if mutate != nil {
		mutate(leaf)
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, caCert, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), der
}

func TestRegisteredCertificatesAuthorizeWithinScopeAndOwnerRights(t *testing.T) {
	ctx := context.Background()
	s, u := tokenFixture(t)
	certificatePEM, der := testCertificate(t, nil)
	info, err := s.RegisterCertificate(ctx, testActor, u.ID, CertificateInput{Name: "agent", Audience: "demo", Scope: []Permission{readDocs}, PEM: certificatePEM})
	if err != nil || info.Fingerprint != Fingerprint(der) || info.Subject != "CN=agent-01" {
		t.Fatalf("registration: %+v %v", info, err)
	}
	if p, err := s.AuthorizeCertificate(ctx, der, readDocs); err != nil || p.CertificateID != info.ID {
		t.Fatalf("registered certificate refused: %v", err)
	}
	if _, err := s.AuthorizeCertificate(ctx, der, writeDocs); !errors.Is(err, ErrForbidden) {
		t.Fatalf("certificate used beyond scope: %v", err)
	}
	_, unregistered := testCertificate(t, nil)
	if _, err := s.AuthorizeCertificate(ctx, unregistered, readDocs); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unregistered certificate accepted: %v", err)
	}
	if _, err := s.RegisterCertificate(ctx, testActor, u.ID, CertificateInput{Name: "dup", Audience: "demo", Scope: []Permission{readDocs}, PEM: certificatePEM}); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate certificate registered: %v", err)
	}
	if _, err := s.SetUserRoles(ctx, testActor, u.ID, []string{}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AuthorizeCertificate(ctx, der, readDocs); !errors.Is(err, ErrForbidden) {
		t.Fatalf("certificate survived the owner's role removal: %v", err)
	}
	if err := s.RevokeCertificate(ctx, testActor, u.ID, info.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AuthorizeCertificate(ctx, der, readDocs); !errors.Is(err, ErrNotFound) {
		t.Fatalf("revoked certificate accepted: %v", err)
	}
}

func TestCertificateProfileIsEnforcedAtRegistration(t *testing.T) {
	ctx := context.Background()
	s, u := tokenFixture(t)
	for name, mutate := range map[string]func(*x509.Certificate){
		"ca": func(c *x509.Certificate) {
			c.IsCA, c.BasicConstraintsValid, c.KeyUsage = true, true, x509.KeyUsageCertSign
		},
		"server only": func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth} },
		"expired": func(c *x509.Certificate) {
			c.NotBefore, c.NotAfter = time.Now().Add(-2*time.Hour), time.Now().Add(-time.Hour)
		},
		"not yet": func(c *x509.Certificate) { c.NotBefore = time.Now().Add(time.Hour) },
	} {
		certificatePEM, _ := testCertificate(t, mutate)
		if _, err := s.RegisterCertificate(ctx, testActor, u.ID, CertificateInput{Name: "x", Audience: "demo", Scope: []Permission{readDocs}, PEM: certificatePEM}); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s certificate registered: %v", name, err)
		}
	}
	certificatePEM, _ := testCertificate(t, nil)
	for name, input := range map[string]CertificateInput{
		"two certificates": {Name: "x", Audience: "demo", Scope: []Permission{readDocs}, PEM: certificatePEM + certificatePEM},
		"private key":      {Name: "x", Audience: "demo", Scope: []Permission{readDocs}, PEM: "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"},
		"no scope":         {Name: "x", Audience: "demo", PEM: certificatePEM},
	} {
		if _, err := s.RegisterCertificate(ctx, testActor, u.ID, input); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s accepted: %v", name, err)
		}
	}
	admin := Permission{Service: "demo", Action: "admin", Resource: "/"}
	if _, err := s.RegisterCertificate(ctx, testActor, u.ID, CertificateInput{Name: "x", Audience: "demo", Scope: []Permission{admin}, PEM: certificatePEM}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("certificate scope beyond the owner's rights: %v", err)
	}
	if _, err := s.ResetUser(ctx, testActor, u.ID); err != nil {
		t.Fatal(err)
	}
}

package clientca

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"net/url"
	"testing"
	"time"
)

type authority struct {
	root         *x509.Certificate
	intermediate *x509.Certificate
	key          crypto.Signer
}

func newAuthority(t *testing.T, intermediateLifetime time.Duration) authority {
	t.Helper()
	now := time.Now()
	rootKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rootTemplate := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test root"}, IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(10 * 365 * 24 * time.Hour)}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTemplate, rootTemplate, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	root, _ := x509.ParseCertificate(rootDER)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	template := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "test intermediate"}, IsCA: true,
		BasicConstraintsValid: true, MaxPathLenZero: true, KeyUsage: x509.KeyUsageCertSign,
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(intermediateLifetime)}
	der, err := x509.CreateCertificate(rand.Reader, template, root, &key.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	intermediate, _ := x509.ParseCertificate(der)
	return authority{root: root, intermediate: intermediate, key: key}
}

func request(t *testing.T, key crypto.Signer, template *x509.CertificateRequest) string {
	t.Helper()
	if template == nil {
		template = &x509.CertificateRequest{Subject: pkix.Name{CommonName: "agent"}}
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, template, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

func TestIssueImposesTheClientProfile(t *testing.T) {
	ca := newAuthority(t, 365*24*time.Hour)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	evil, _ := url.Parse("spiffe://evil/admin")
	csr := request(t, key, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "root", Organization: []string{"admins"}},
		DNSNames: []string{"admin.example.test"}, EmailAddresses: []string{"admin@example.test"}, URIs: []*url.URL{evil}})
	parsed, err := ParseRequest(csr)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	issued, err := Issue(parsed, "ci-runner", 30*24*time.Hour, []*x509.Certificate{ca.intermediate}, ca.key, now)
	if err != nil {
		t.Fatal(err)
	}
	leaf := issued.Certificate
	if leaf.Subject.CommonName != "ci-runner" || len(leaf.Subject.Organization) != 0 || len(leaf.DNSNames)+len(leaf.EmailAddresses)+len(leaf.URIs) != 0 {
		t.Fatalf("request identity copied into the certificate: %+v", leaf.Subject)
	}
	if leaf.IsCA || len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth || leaf.KeyUsage != x509.KeyUsageDigitalSignature {
		t.Fatal("certificate profile is not client authentication only")
	}
	if !leaf.PublicKey.(*ecdsa.PublicKey).Equal(&key.PublicKey) {
		t.Fatal("certificate does not carry the requested key")
	}
	if got := leaf.NotAfter.Sub(now); got < 30*24*time.Hour-time.Second || got > 30*24*time.Hour+time.Second {
		t.Fatalf("unexpected lifetime %s", got)
	}
	roots, intermediates := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(ca.root)
	rest := []byte(issued.ChainPEM)
	for {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			break
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		intermediates.AddCert(cert)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatalf("issued chain does not verify for client auth: %v", err)
	}
	block, _ := pem.Decode([]byte(issued.LeafPEM))
	if block == nil || string(block.Bytes) != string(leaf.Raw) {
		t.Fatal("leaf PEM does not match the certificate")
	}
	other, _ := Issue(parsed, "ci-runner", 0, []*x509.Certificate{ca.intermediate}, ca.key, now)
	if other.Certificate.SerialNumber.Cmp(leaf.SerialNumber) == 0 {
		t.Fatal("serial numbers repeat")
	}
	if got := other.Certificate.NotAfter.Sub(now); got < DefaultTTL-time.Second || got > DefaultTTL+time.Second {
		t.Fatalf("default lifetime is %s", got)
	}
}

func TestIssueNeverOutlivesTheIssuer(t *testing.T) {
	now := time.Now()
	short := newAuthority(t, 10*24*time.Hour)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	parsed, err := ParseRequest(request(t, key, nil))
	if err != nil {
		t.Fatal(err)
	}
	issued, err := Issue(parsed, "agent", 90*24*time.Hour, []*x509.Certificate{short.intermediate}, short.key, now)
	if err != nil {
		t.Fatal(err)
	}
	if !issued.Certificate.NotAfter.Equal(short.intermediate.NotAfter) {
		t.Fatalf("leaf expires %s after issuer %s", issued.Certificate.NotAfter, short.intermediate.NotAfter)
	}
	expiring := newAuthority(t, 30*time.Minute)
	if _, err := Issue(parsed, "agent", 0, []*x509.Certificate{expiring.intermediate}, expiring.key, now); !errors.Is(err, ErrIssuerExpiring) {
		t.Fatalf("issuer about to expire signed anyway: %v", err)
	}
	if _, err := Issue(parsed, "agent", 0, nil, short.key, now); !errors.Is(err, ErrIssuerUnavailable) {
		t.Fatalf("missing issuer accepted: %v", err)
	}
	if _, err := Issue(parsed, "agent", 0, []*x509.Certificate{short.intermediate}, nil, now); !errors.Is(err, ErrIssuerUnavailable) {
		t.Fatalf("missing key accepted: %v", err)
	}
}

func TestRequestsAndParametersAreValidated(t *testing.T) {
	ca := newAuthority(t, 365*24*time.Hour)
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	_, edKey, _ := ed25519.GenerateKey(rand.Reader)
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	for name, key := range map[string]crypto.Signer{"p384": p384, "ed25519": edKey, "rsa2048": rsaKey} {
		if _, err := ParseRequest(request(t, key, nil)); err != nil {
			t.Errorf("%s refused: %v", name, err)
		}
	}
	weakRSA, _ := rsa.GenerateKey(rand.Reader, 1024)
	p224, _ := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	p256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	valid := request(t, p256, nil)
	block, _ := pem.Decode([]byte(valid))
	tampered := append([]byte{}, block.Bytes...)
	tampered[len(tampered)-1] ^= 0xff
	certificate := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.intermediate.Raw})
	refused := map[string]string{
		"rsa1024":       request(t, weakRSA, nil),
		"p224":          request(t, p224, nil),
		"bad signature": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: tampered})),
		"certificate":   string(certificate),
		"two requests":  valid + valid,
		"trailing data": valid + "junk",
		"empty":         "",
		"not pem":       "MIIB",
		"oversized":     valid + string(make([]byte, maxCSRSize)),
	}
	for name, data := range refused {
		if _, err := ParseRequest(data); !errors.Is(err, ErrInvalidRequest) {
			t.Errorf("%s accepted: %v", name, err)
		}
	}
	parsed, _ := ParseRequest(valid)
	chain := []*x509.Certificate{ca.intermediate}
	for name, call := range map[string]func() error{
		"too short":    func() error { _, err := Issue(parsed, "a", 30*time.Minute, chain, ca.key, time.Now()); return err },
		"too long":     func() error { _, err := Issue(parsed, "a", MaxTTL+time.Hour, chain, ca.key, time.Now()); return err },
		"empty name":   func() error { _, err := Issue(parsed, "", 0, chain, ca.key, time.Now()); return err },
		"newline name": func() error { _, err := Issue(parsed, "a\nb", 0, chain, ca.key, time.Now()); return err },
		"nil request":  func() error { _, err := Issue(nil, "a", 0, chain, ca.key, time.Now()); return err },
	} {
		if err := call(); !errors.Is(err, ErrInvalidRequest) {
			t.Errorf("%s accepted: %v", name, err)
		}
	}
	leafAsIssuer, _ := Issue(parsed, "a", 0, chain, ca.key, time.Now())
	if _, err := Issue(parsed, "a", 0, []*x509.Certificate{leafAsIssuer.Certificate}, p256, time.Now()); !errors.Is(err, ErrIssuerUnavailable) {
		t.Errorf("non-CA issuer accepted: %v", err)
	}
}

func TestDERRequestsAndTheirVerificationCode(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "x"}}, key)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseRequestDER(der)
	if err != nil {
		t.Fatal(err)
	}
	spki, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	sum := sha256.Sum256(spki)
	if code := VerificationCode(parsed); code != hex.EncodeToString(sum[:])[:8] || len(code) != 8 {
		t.Fatalf("verification code %q is not the SPKI digest prefix", code)
	}
	tampered := append([]byte(nil), der...)
	tampered[len(tampered)-1] ^= 1
	weak, _ := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	weakDER, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, weak)
	for name, input := range map[string][]byte{"empty": nil, "tampered": tampered, "weak key": weakDER, "oversized": make([]byte, maxCSRSize+1)} {
		if _, err := ParseRequestDER(input); !errors.Is(err, ErrInvalidRequest) {
			t.Errorf("%s accepted: %v", name, err)
		}
	}
}

// Package clientca signs TLS client-authentication certificates from a
// certificate signing request. It is independent of Caddy: the caller supplies
// the issuing chain and key (in production, a Caddy `pki` authority).
//
// Only the public key of the request is used, after its self-signature has
// been verified. Subject, extensions, validity and usage are imposed here and
// never copied from the request.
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
	"strings"
	"time"
)

const (
	DefaultTTL = 90 * 24 * time.Hour
	MinTTL     = time.Hour
	MaxTTL     = 397 * 24 * time.Hour
	maxCSRSize = 16384
)

var (
	// ErrInvalidRequest covers malformed or badly signed requests, weak or
	// unsupported keys, out-of-range lifetimes and invalid names.
	ErrInvalidRequest = errors.New("invalid certificate signing request")
	// ErrIssuerUnavailable means no usable issuing certificate and key.
	ErrIssuerUnavailable = errors.New("client certificate authority unavailable")
	// ErrIssuerExpiring means the issuing certificate expires too soon to
	// sign a certificate valid for at least MinTTL.
	ErrIssuerExpiring = errors.New("issuing certificate expires too soon")
)

// Issued is a signed leaf and the intermediates a client must present with it.
type Issued struct {
	Certificate *x509.Certificate
	LeafPEM     string
	ChainPEM    string
}

// ParseRequest decodes exactly one PEM certificate request, checks its
// self-signature and accepts only keys at least as strong as P-256.
func ParseRequest(data string) (*x509.CertificateRequest, error) {
	if len(data) > maxCSRSize {
		return nil, ErrInvalidRequest
	}
	block, rest := pem.Decode([]byte(data))
	if block == nil || block.Type != "CERTIFICATE REQUEST" || strings.TrimSpace(string(rest)) != "" {
		return nil, ErrInvalidRequest
	}
	return ParseRequestDER(block.Bytes)
}

// ParseRequestDER applies the checks of ParseRequest to one DER-encoded
// certificate request (the native-client enrollment transports DER).
func ParseRequestDER(der []byte) (*x509.CertificateRequest, error) {
	if len(der) == 0 || len(der) > maxCSRSize {
		return nil, ErrInvalidRequest
	}
	request, err := x509.ParseCertificateRequest(der)
	if err != nil || request.CheckSignature() != nil {
		return nil, ErrInvalidRequest
	}
	switch key := request.PublicKey.(type) {
	case *ecdsa.PublicKey:
		if key.Curve != elliptic.P256() && key.Curve != elliptic.P384() {
			return nil, ErrInvalidRequest
		}
	case ed25519.PublicKey:
	case *rsa.PublicKey:
		if bits := key.N.BitLen(); bits < 2048 || bits > 8192 {
			return nil, ErrInvalidRequest
		}
	default:
		return nil, ErrInvalidRequest
	}
	return request, nil
}

// VerificationCode is the first 8 hexadecimal characters (32 bits) of the
// SHA-256 of the request's SubjectPublicKeyInfo (DER). The approving user
// compares it with the code the native client displays.
func VerificationCode(request *x509.CertificateRequest) string {
	sum := sha256.Sum256(request.RawSubjectPublicKeyInfo)
	return hex.EncodeToString(sum[:4])
}

// Issue signs a client certificate for the request's key. The leaf never
// outlives the issuing certificate; the effective expiry is in the result.
func Issue(request *x509.CertificateRequest, name string, ttl time.Duration, chain []*x509.Certificate, key crypto.Signer, now time.Time) (Issued, error) {
	if ttl == 0 {
		ttl = DefaultTTL
	}
	if request == nil || ttl < MinTTL || ttl > MaxTTL || name == "" || len(name) > 128 || strings.ContainsAny(name, "\x00\r\n") {
		return Issued{}, ErrInvalidRequest
	}
	if len(chain) == 0 || chain[0] == nil || key == nil || !chain[0].IsCA {
		return Issued{}, ErrIssuerUnavailable
	}
	issuer := chain[0]
	notAfter := now.Add(ttl)
	if issuer.NotAfter.Before(notAfter) {
		notAfter = issuer.NotAfter
	}
	if notAfter.Sub(now) < MinTTL {
		return Issued{}, ErrIssuerExpiring
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return Issued{}, err
	}
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, issuer, request.PublicKey, key)
	if err != nil {
		return Issued{}, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return Issued{}, err
	}
	var chainPEM strings.Builder
	for _, intermediate := range chain {
		chainPEM.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: intermediate.Raw}))
	}
	return Issued{
		Certificate: leaf,
		LeafPEM:     string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		ChainPEM:    chainPEM.String(),
	}, nil
}

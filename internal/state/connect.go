package state

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"errors"
	"time"
)

// Native-client enrollment. A signed-in user approves a CSR shown
// by a desktop application; the certificate is issued and registered at once,
// and the application collects it with a single-use authorization code bound
// to a PKCE S256 challenge (RFC 7636), delivered on a loopback redirect
// (RFC 8252). Neither the code nor the verifier is ever stored or audited.

// ConnectGrantTTL bounds the time between approval and redemption.
const ConnectGrantTTL = 2 * time.Minute

// ErrGrantInvalid covers every redemption failure: unknown, expired, already
// consumed, wrong verifier, revoked certificate or inactive owner. Callers
// must not distinguish them.
var ErrGrantInvalid = errors.New("connect grant invalid")

// ConnectApproval is a CSR-issued certificate to register together with its
// redemption grant.
type ConnectApproval struct {
	Certificate   CertificateInput
	ChainPEM      string
	CodeChallenge string
}

// ConnectRedemption is what a redeemed grant hands to the native client.
type ConnectRedemption struct {
	Certificate CertificateInfo
	LeafPEM     string
	ChainPEM    string
}

// CertificateIdentity describes the owner of a presented client certificate.
type CertificateIdentity struct {
	UserID        string
	Username      string
	CertificateID string
	Name          string
	NotAfter      time.Time
}

// ValidCodeChallenge accepts exactly the base64url (unpadded) encoding of 32
// bytes, i.e. a SHA-256 digest as produced by the S256 method.
func ValidCodeChallenge(challenge string) bool {
	if len(challenge) != 43 {
		return false
	}
	raw, err := base64.RawURLEncoding.DecodeString(challenge)
	return err == nil && len(raw) == sha256.Size && base64.RawURLEncoding.EncodeToString(raw) == challenge
}

// ValidCodeVerifier enforces RFC 7636 §4.1: 43 to 128 unreserved characters.
func ValidCodeVerifier(verifier string) bool {
	if len(verifier) < 43 || len(verifier) > 128 {
		return false
	}
	for i := 0; i < len(verifier); i++ {
		c := verifier[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '.' || c == '_' || c == '~') {
			return false
		}
	}
	return true
}

// S256Challenge derives the PKCE S256 challenge of a verifier.
func S256Challenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// ApproveConnect registers the issued certificate exactly as
// RegisterCertificate does (ACTIVE owner, scope within current rights) and, in
// the SAME transaction, stores a single-use grant. It returns the code once.
func (s *Store) ApproveConnect(ctx context.Context, actor Actor, userID string, input ConnectApproval) (CertificateInfo, string, error) {
	if !ValidCodeChallenge(input.CodeChallenge) || input.ChainPEM == "" || len(input.ChainPEM) > 65536 || len(input.Certificate.PEM) > 32768 {
		return CertificateInfo{}, "", ErrInvalid
	}
	pending, err := prepareCertificate(userID, input.Certificate)
	if err != nil {
		return CertificateInfo{}, "", err
	}
	code, hash, err := newSecret()
	if err != nil {
		return CertificateInfo{}, "", err
	}
	var result CertificateInfo
	err = s.transaction(ctx, func(tx *sql.Tx) error {
		now := time.Now().UTC()
		// Opportunistic purge: expired grants are useless, consumed or not.
		if _, err := tx.ExecContext(ctx, "DELETE FROM connect_grants WHERE expires_at<?", formatFixed(now)); err != nil {
			return err
		}
		if result, err = pending.register(ctx, tx, actor); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO connect_grants(code_hash,certificate_id,code_challenge,certificate_pem,chain_pem,created_at,expires_at,consumed_at)
VALUES (?,?,?,?,?,?,?,NULL)`, hash, pending.id, input.CodeChallenge, input.Certificate.PEM, input.ChainPEM,
			formatFixed(now), formatFixed(now.Add(ConnectGrantTTL))); err != nil {
			return err
		}
		return appendAudit(ctx, tx, actor, "connect.approved", pending.id)
	})
	if err != nil {
		return CertificateInfo{}, "", err
	}
	return result, code, nil
}

// RedeemConnect consumes a grant with ONE conditional UPDATE: of concurrent
// redemptions of the same code, exactly one changes the row. The update also
// requires an unexpired grant, a certificate still ACTIVE and an ACTIVE
// owner. The S256 verification follows inside the same transaction; a wrong
// verifier therefore burns the grant as well. Every failure is
// ErrGrantInvalid; storage failures are returned as such.
func (s *Store) RedeemConnect(ctx context.Context, actor Actor, code, verifier string) (ConnectRedemption, error) {
	if !ValidSecret(code) || !ValidCodeVerifier(verifier) {
		return ConnectRedemption{}, ErrGrantInvalid
	}
	var result ConnectRedemption
	err := s.transaction(ctx, func(tx *sql.Tx) error {
		now := formatFixed(time.Now().UTC())
		var certificateID, challenge, leaf, chain string
		err := tx.QueryRowContext(ctx, `UPDATE connect_grants SET consumed_at=?
WHERE code_hash=? AND consumed_at IS NULL AND expires_at>?
AND EXISTS (SELECT 1 FROM client_certificates c JOIN users u ON u.id=c.user_id
WHERE c.id=connect_grants.certificate_id AND c.state='ACTIVE' AND u.state='ACTIVE')
RETURNING certificate_id,code_challenge,certificate_pem,chain_pem`, now, HashSecret(code), now).
			Scan(&certificateID, &challenge, &leaf, &chain)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrGrantInvalid
		}
		if err != nil {
			return err
		}
		if subtle.ConstantTimeCompare([]byte(S256Challenge(verifier)), []byte(challenge)) != 1 {
			// Commit the consumption: a code presented with a wrong verifier
			// is treated as leaked and can never be redeemed afterwards.
			return appendAudit(ctx, tx, actor, "connect.refused", certificateID)
		}
		info, err := certificateFrom(ctx, tx, certificateID)
		if err != nil {
			return err
		}
		result = ConnectRedemption{Certificate: info, LeafPEM: leaf, ChainPEM: chain}
		return appendAudit(ctx, tx, actor, "connect.redeemed", certificateID)
	})
	if err != nil {
		return ConnectRedemption{}, err
	}
	if result.LeafPEM == "" {
		return ConnectRedemption{}, ErrGrantInvalid
	}
	return result, nil
}

// IdentifyCertificate resolves a leaf certificate whose chain TLS has ALREADY
// verified to its registered credential: ACTIVE, unexpired, owner ACTIVE. It
// checks no permission (identity only) and changes nothing. Unknown, revoked
// or expired → ErrNotFound.
func (s *Store) IdentifyCertificate(ctx context.Context, leaf []byte) (CertificateIdentity, error) {
	if len(leaf) == 0 {
		return CertificateIdentity{}, ErrNotFound
	}
	var result CertificateIdentity
	err := s.transaction(ctx, func(tx *sql.Tx) error {
		var userID, state, expires string
		if err := tx.QueryRowContext(ctx, "SELECT id,user_id,name,state,expires_at FROM client_certificates WHERE fingerprint=?", Fingerprint(leaf)).
			Scan(&result.CertificateID, &userID, &result.Name, &state, &expires); err != nil {
			return err
		}
		expiry, err := time.Parse(fixedTime, expires)
		if err != nil {
			return ErrSchema
		}
		if state != "ACTIVE" || !time.Now().UTC().Before(expiry) {
			return ErrNotFound
		}
		owner, err := userFrom(ctx, tx, userID)
		if err != nil {
			return err
		}
		if owner.State != Active {
			return ErrNotFound
		}
		result.UserID, result.Username, result.NotAfter = owner.ID, owner.Username, expiry
		return nil
	})
	if errors.Is(err, ErrNotFound) || errors.Is(err, sql.ErrNoRows) {
		return CertificateIdentity{}, ErrNotFound
	}
	if err != nil {
		return CertificateIdentity{}, err
	}
	return result, nil
}

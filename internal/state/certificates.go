package state

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"strings"
	"time"
)

// CertificateInput registers a client certificate issued by any PKI. Only the
// public certificate is accepted; its private key stays with the client.
type CertificateInput struct {
	Name     string       `json:"name"`
	Audience string       `json:"audience"`
	Scope    []Permission `json:"scope"`
	PEM      string       `json:"certificate_pem"`
}

// CertificateInfo describes a registered client certificate.
type CertificateInfo struct {
	ID          string       `json:"id"`
	UserID      string       `json:"user_id"`
	Name        string       `json:"name"`
	Audience    string       `json:"audience"`
	Scope       []Permission `json:"scope"`
	Fingerprint string       `json:"fingerprint_sha256"`
	Subject     string       `json:"subject"`
	State       string       `json:"state"`
	CreatedAt   time.Time    `json:"created_at"`
	ExpiresAt   time.Time    `json:"expires_at"`
	LastUsedAt  *time.Time   `json:"last_used_at,omitempty"`
}

// CertificatePrincipal is an authenticated client certificate.
type CertificatePrincipal struct {
	User          User
	CertificateID string
}

// Fingerprint is the SHA-256 of a certificate's DER encoding.
func Fingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

// parseClientCertificate accepts exactly one PEM certificate usable for TLS
// client authentication: not a CA, ClientAuth extended key usage, currently
// valid. The profile is enforced, never copied from what a client requested.
func parseClientCertificate(data string) (*x509.Certificate, error) {
	block, rest := pem.Decode([]byte(data))
	if block == nil || block.Type != "CERTIFICATE" || strings.TrimSpace(string(rest)) != "" || len(block.Bytes) > 16384 {
		return nil, ErrInvalid
	}
	certificate, err := x509.ParseCertificate(block.Bytes)
	if err != nil || certificate.IsCA || certificate.BasicConstraintsValid && certificate.IsCA {
		return nil, ErrInvalid
	}
	clientAuth := false
	for _, usage := range certificate.ExtKeyUsage {
		clientAuth = clientAuth || usage == x509.ExtKeyUsageClientAuth
	}
	now := time.Now()
	if !clientAuth || now.Before(certificate.NotBefore) || !now.Before(certificate.NotAfter) {
		return nil, ErrInvalid
	}
	return certificate, nil
}

// RegisterCertificate binds a client certificate to an ACTIVE owner with a
// frozen scope inside the owner's current rights.
func (s *Store) RegisterCertificate(ctx context.Context, actor Actor, userID string, input CertificateInput) (result CertificateInfo, err error) {
	pending, err := prepareCertificate(userID, input)
	if err != nil {
		return CertificateInfo{}, err
	}
	err = s.transaction(ctx, func(tx *sql.Tx) error {
		result, err = pending.register(ctx, tx, actor)
		return err
	})
	if err != nil {
		return CertificateInfo{}, err
	}
	return result, nil
}

// pendingCertificate is a validated registration, ready to be written inside
// a transaction (alone, or with a native-client grant).
type pendingCertificate struct {
	id, userID, subject string
	input               CertificateInput
	certificate         *x509.Certificate
}

func prepareCertificate(userID string, input CertificateInput) (pendingCertificate, error) {
	if !idPattern.MatchString(userID) || !validTokenInput(TokenInput{Name: input.Name, Audience: input.Audience, Scope: input.Scope, TTL: time.Hour}) {
		return pendingCertificate{}, ErrInvalid
	}
	certificate, err := parseClientCertificate(input.PEM)
	if err != nil {
		return pendingCertificate{}, err
	}
	id, err := newID()
	if err != nil {
		return pendingCertificate{}, err
	}
	subject := certificate.Subject.String()
	if len(subject) > 512 {
		subject = subject[:512]
	}
	return pendingCertificate{id: id, userID: userID, subject: subject, input: input, certificate: certificate}, nil
}

// register checks the owner and the scope against the CURRENT rights, then
// writes the certificate, its frozen scope and the audit event.
func (c pendingCertificate) register(ctx context.Context, tx *sql.Tx, actor Actor) (CertificateInfo, error) {
	owner, err := userFrom(ctx, tx, c.userID)
	if err != nil {
		return CertificateInfo{}, err
	}
	if owner.State != Active {
		return CertificateInfo{}, ErrUserState
	}
	for _, p := range c.input.Scope {
		granted, err := ownerGrants(ctx, tx, c.userID, p)
		if err != nil {
			return CertificateInfo{}, err
		}
		if !granted {
			return CertificateInfo{}, ErrForbidden
		}
	}
	stamp := timestamp()
	if _, err := tx.ExecContext(ctx, `INSERT INTO client_certificates(id,user_id,name,audience,fingerprint,subject,state,created_at,expires_at,last_used_at,updated_at)
VALUES (?,?,?,?,?,?,'ACTIVE',?,?,NULL,?)`, c.id, c.userID, c.input.Name, c.input.Audience, Fingerprint(c.certificate.Raw), c.subject, stamp, formatFixed(c.certificate.NotAfter), stamp); err != nil {
		return CertificateInfo{}, err
	}
	for _, p := range c.input.Scope {
		if _, err := tx.ExecContext(ctx, "INSERT INTO client_certificate_scopes(certificate_id,service,action,resource) VALUES (?,?,?,?)", c.id, p.Service, p.Action, p.Resource); err != nil {
			return CertificateInfo{}, err
		}
	}
	if err := appendAudit(ctx, tx, actor, "certificate.registered", c.id); err != nil {
		return CertificateInfo{}, err
	}
	return certificateFrom(ctx, tx, c.id)
}

func certificateFrom(ctx context.Context, q querier, id string) (CertificateInfo, error) {
	var c CertificateInfo
	var created, expires string
	var lastUsed sql.NullString
	if err := q.QueryRowContext(ctx, "SELECT id,user_id,name,audience,fingerprint,subject,state,created_at,expires_at,last_used_at FROM client_certificates WHERE id=?", id).
		Scan(&c.ID, &c.UserID, &c.Name, &c.Audience, &c.Fingerprint, &c.Subject, &c.State, &created, &expires, &lastUsed); err != nil {
		return CertificateInfo{}, err
	}
	var err error
	if c.CreatedAt, err = parseTime(created); err != nil {
		return CertificateInfo{}, err
	}
	if c.ExpiresAt, err = time.Parse(fixedTime, expires); err != nil {
		return CertificateInfo{}, ErrSchema
	}
	if lastUsed.Valid {
		used, err := time.Parse(fixedTime, lastUsed.String)
		if err != nil {
			return CertificateInfo{}, ErrSchema
		}
		c.LastUsedAt = &used
	}
	rows, err := q.QueryContext(ctx, "SELECT service,action,resource FROM client_certificate_scopes WHERE certificate_id=? ORDER BY service,action,resource", id)
	if err != nil {
		return CertificateInfo{}, err
	}
	defer rows.Close()
	c.Scope = []Permission{}
	for rows.Next() {
		var p Permission
		if err := rows.Scan(&p.Service, &p.Action, &p.Resource); err != nil {
			return CertificateInfo{}, err
		}
		c.Scope = append(c.Scope, p)
	}
	return c, rows.Err()
}

// ListCertificates returns the client certificates of a user, newest first.
func (s *Store) ListCertificates(ctx context.Context, userID string) (result []CertificateInfo, err error) {
	if !idPattern.MatchString(userID) {
		return nil, ErrInvalid
	}
	err = s.transaction(ctx, func(tx *sql.Tx) error {
		if _, err := userFrom(ctx, tx, userID); err != nil {
			return err
		}
		rows, err := tx.QueryContext(ctx, "SELECT id FROM client_certificates WHERE user_id=? ORDER BY created_at DESC, id LIMIT 200", userID)
		if err != nil {
			return err
		}
		var ids []string
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return err
			}
			ids = append(ids, id)
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			return err
		}
		result = make([]CertificateInfo, 0, len(ids))
		for _, id := range ids {
			info, err := certificateFrom(ctx, tx, id)
			if err != nil {
				return err
			}
			result = append(result, info)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

// RevokeCertificate revokes a registered certificate; the next request using
// it is refused, including on an already established TLS connection.
func (s *Store) RevokeCertificate(ctx context.Context, actor Actor, userID, certificateID string) error {
	if !idPattern.MatchString(userID) || !idPattern.MatchString(certificateID) {
		return ErrInvalid
	}
	return s.transaction(ctx, func(tx *sql.Tx) error {
		var owner, state string
		if err := tx.QueryRowContext(ctx, "SELECT user_id,state FROM client_certificates WHERE id=?", certificateID).Scan(&owner, &state); err != nil {
			return err
		}
		if owner != userID || state != "ACTIVE" {
			return ErrNotFound
		}
		if _, err := tx.ExecContext(ctx, "UPDATE client_certificates SET state='REVOKED',updated_at=? WHERE id=?", timestamp(), certificateID); err != nil {
			return err
		}
		return appendAudit(ctx, tx, actor, "certificate.revoked", certificateID)
	})
}

// AuthorizeCertificate decides for a leaf certificate whose chain TLS has
// ALREADY verified. The leaf must be registered, ACTIVE and unexpired, its
// owner ACTIVE, and the permission within its audience, scope and the owner's
// current roles. Unregistered → ErrNotFound; not permitted → ErrForbidden.
func (s *Store) AuthorizeCertificate(ctx context.Context, leaf []byte, permission Permission) (principal CertificatePrincipal, err error) {
	if len(leaf) == 0 || !validPermission(permission) {
		return CertificatePrincipal{}, ErrNotFound
	}
	fingerprint := Fingerprint(leaf)
	err = s.transaction(ctx, func(tx *sql.Tx) error {
		var id, userID, audience, state, expires string
		var lastUsed sql.NullString
		if err := tx.QueryRowContext(ctx, "SELECT id,user_id,audience,state,expires_at,last_used_at FROM client_certificates WHERE fingerprint=?", fingerprint).
			Scan(&id, &userID, &audience, &state, &expires, &lastUsed); err != nil {
			return err
		}
		now := time.Now().UTC()
		expiry, err := time.Parse(fixedTime, expires)
		if err != nil {
			return ErrSchema
		}
		if state != "ACTIVE" || !now.Before(expiry) {
			return ErrNotFound
		}
		owner, err := userFrom(ctx, tx, userID)
		if err != nil {
			return err
		}
		if owner.State != Active {
			return ErrNotFound
		}
		if audience != permission.Service {
			return ErrForbidden
		}
		var inScope int
		if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM client_certificate_scopes WHERE certificate_id=? AND service=? AND action=? AND resource=?",
			id, permission.Service, permission.Action, permission.Resource).Scan(&inScope); err != nil {
			return err
		}
		granted, err := ownerGrants(ctx, tx, userID, permission)
		if err != nil {
			return err
		}
		if inScope == 0 || !granted {
			return ErrForbidden
		}
		if !lastUsed.Valid || func() bool {
			used, err := time.Parse(fixedTime, lastUsed.String)
			return err != nil || now.Sub(used) >= touchInterval
		}() {
			if _, err := tx.ExecContext(ctx, "UPDATE client_certificates SET last_used_at=? WHERE id=?", formatFixed(now), id); err != nil {
				return err
			}
		}
		principal = CertificatePrincipal{User: owner, CertificateID: id}
		return nil
	})
	if errors.Is(err, ErrNotFound) || errors.Is(err, sql.ErrNoRows) {
		return CertificatePrincipal{}, ErrNotFound
	}
	if err != nil {
		return CertificatePrincipal{}, err
	}
	return principal, nil
}

package state

import (
	"context"
	"database/sql"
	"math"
	"strings"
	"time"
)

// WebActorUID marks audit events caused by a browser principal acting on its
// own account (enrollment, login, key management). It is outside the range of
// UIDs the local Unix control plane can authenticate as a distinct operator.
const WebActorUID = math.MaxUint32

var webActor = Actor{UID: WebActorUID}

type CeremonyKind string

const (
	CeremonyEnroll CeremonyKind = "enroll"
	CeremonyLogin  CeremonyKind = "login"
	CeremonyAddKey CeremonyKind = "add_key"
	CeremonyReauth CeremonyKind = "reauth"
)

// fixedTime is a fixed-width UTC format: lexicographic order equals time order,
// which keeps opportunistic SQL purges of expired rows correct.
const fixedTime = "2006-01-02T15:04:05.000000000Z"

func formatFixed(t time.Time) string { return t.UTC().Format(fixedTime) }

// CeremonyInput binds a short WebAuthn ceremony to the browser that started it.
type CeremonyInput struct {
	Kind         CeremonyKind
	UserID       string
	InvitationID string
	SessionHash  string
	Data         []byte
	TTL          time.Duration
}

// Ceremony is a stored ceremony; its browser token is never stored.
type Ceremony struct {
	Kind         CeremonyKind
	UserID       string
	InvitationID string
	SessionHash  string
	Data         []byte
	ExpiresAt    time.Time
}

// EnrollmentTarget is the account an invitation secret currently designates.
type EnrollmentTarget struct {
	User         User
	InvitationID string
}

// EnrollmentTarget resolves a presented invitation secret WITHOUT consuming it
// (a GET or a begin request must never burn the link). Unknown, malformed,
// expired, non-pending or non-PRE_AUTH targets all yield ErrNotFound.
func (s *Store) EnrollmentTarget(ctx context.Context, secret string) (result EnrollmentTarget, err error) {
	if !ValidSecret(secret) {
		return EnrollmentTarget{}, ErrNotFound
	}
	err = s.transaction(ctx, func(tx *sql.Tx) error {
		var id, userID, state, expires string
		if err := tx.QueryRowContext(ctx, "SELECT id,user_id,state,expires_at FROM invitations WHERE secret_hash=?", HashSecret(secret)).
			Scan(&id, &userID, &state, &expires); err != nil {
			return err
		}
		expiry, err := parseTime(expires)
		if err != nil {
			return err
		}
		if InvitationState(state) != InvitationPending || !time.Now().UTC().Before(expiry) {
			return ErrNotFound
		}
		user, err := userFrom(ctx, tx, userID)
		if err != nil {
			return err
		}
		if user.State != PreAuth {
			return ErrNotFound
		}
		result = EnrollmentTarget{User: user, InvitationID: id}
		return nil
	})
	if err != nil {
		return EnrollmentTarget{}, err
	}
	return result, nil
}

// CreateCeremony stores a ceremony and returns the browser token to place in
// the ceremony cookie. Expired ceremonies are purged opportunistically.
func (s *Store) CreateCeremony(ctx context.Context, input CeremonyInput) (token string, err error) {
	if input.TTL <= 0 || input.TTL > 10*time.Minute || len(input.Data) == 0 || len(input.Data) > 65536 {
		return "", ErrInvalid
	}
	token, hash, err := newSecret()
	if err != nil {
		return "", err
	}
	nullable := func(value string) any {
		if value == "" {
			return nil
		}
		return value
	}
	err = s.transaction(ctx, func(tx *sql.Tx) error {
		now := time.Now().UTC()
		if _, err := tx.ExecContext(ctx, "DELETE FROM ceremonies WHERE expires_at<?", formatFixed(now)); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, "INSERT INTO ceremonies(id_hash,kind,user_id,invitation_id,session_hash,data,created_at,expires_at) VALUES (?,?,?,?,?,?,?,?)",
			hash, string(input.Kind), nullable(input.UserID), nullable(input.InvitationID), nullable(input.SessionHash),
			input.Data, formatFixed(now), formatFixed(now.Add(input.TTL)))
		return err
	})
	if err != nil {
		return "", err
	}
	return token, nil
}

// LoadCeremony reads an unexpired ceremony of the expected kind without
// consuming it, so cryptographic verification can run outside the write lock.
func (s *Store) LoadCeremony(ctx context.Context, token string, kind CeremonyKind) (result Ceremony, err error) {
	if !ValidSecret(token) {
		return Ceremony{}, ErrNotFound
	}
	err = s.transaction(ctx, func(tx *sql.Tx) error {
		result, err = ceremonyFrom(ctx, tx, HashSecret(token), kind)
		return err
	})
	if err != nil {
		return Ceremony{}, err
	}
	return result, nil
}

func ceremonyFrom(ctx context.Context, q querier, hash string, kind CeremonyKind) (Ceremony, error) {
	var c Ceremony
	var storedKind, expires string
	var userID, invitationID, sessionHash sql.NullString
	if err := q.QueryRowContext(ctx, "SELECT kind,user_id,invitation_id,session_hash,data,expires_at FROM ceremonies WHERE id_hash=?", hash).
		Scan(&storedKind, &userID, &invitationID, &sessionHash, &c.Data, &expires); err != nil {
		return Ceremony{}, err
	}
	expiry, err := time.Parse(fixedTime, expires)
	if err != nil {
		return Ceremony{}, ErrSchema
	}
	if CeremonyKind(storedKind) != kind || !time.Now().UTC().Before(expiry) {
		return Ceremony{}, ErrNotFound
	}
	c.Kind, c.UserID, c.InvitationID, c.SessionHash, c.ExpiresAt = kind, userID.String, invitationID.String, sessionHash.String, expiry
	return c, nil
}

// consumeCeremony deletes the exact ceremony inside the caller's transaction.
// Exactly one row must disappear: a replay or a concurrent finish fails here.
func consumeCeremony(ctx context.Context, tx *sql.Tx, token string, kind CeremonyKind) (Ceremony, error) {
	if !ValidSecret(token) {
		return Ceremony{}, ErrNotFound
	}
	hash := HashSecret(token)
	c, err := ceremonyFrom(ctx, tx, hash, kind)
	if err != nil {
		return Ceremony{}, err
	}
	deleted, err := tx.ExecContext(ctx, "DELETE FROM ceremonies WHERE id_hash=? AND kind=?", hash, string(kind))
	if err != nil {
		return Ceremony{}, err
	}
	if count, err := deleted.RowsAffected(); err != nil || count != 1 {
		return Ceremony{}, ErrNotFound
	}
	return c, nil
}

// DiscardCeremony removes a ceremony after a failed verification so a browser
// cannot retry the same challenge.
func (s *Store) DiscardCeremony(ctx context.Context, token string) error {
	if !ValidSecret(token) {
		return nil
	}
	return s.transaction(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, "DELETE FROM ceremonies WHERE id_hash=?", HashSecret(token))
		return err
	})
}

// NewCredential is a credential already verified by the WebAuthn library.
type NewCredential struct {
	ID              []byte
	Name            string
	PublicKey       []byte
	AttestationType string
	AAGUID          []byte
	SignCount       uint32
	Transports      []string
	BackupEligible  bool
	BackupState     bool
}

func (c NewCredential) valid() bool {
	if len(c.ID) == 0 || len(c.ID) > 1023 || len(c.PublicKey) == 0 || len(c.PublicKey) > 2048 ||
		len(c.AttestationType) > 64 || (len(c.AAGUID) != 16 && len(c.AAGUID) != 0) ||
		c.Name == "" || len(c.Name) > 128 || (c.BackupState && !c.BackupEligible) {
		return false
	}
	return len(strings.Join(c.Transports, ",")) <= 256
}

func insertCredential(ctx context.Context, tx *sql.Tx, userID string, c NewCredential) error {
	aaguid := c.AAGUID
	if len(aaguid) == 0 {
		aaguid = make([]byte, 16)
	}
	now := timestamp()
	_, err := tx.ExecContext(ctx, `INSERT INTO webauthn_credentials(id,user_id,name,public_key,attestation_type,aaguid,sign_count,transports,
backup_eligible,backup_state,state,created_at,last_used_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,'ACTIVE',?,NULL,?)`,
		c.ID, userID, c.Name, c.PublicKey, c.AttestationType, aaguid, int64(c.SignCount), strings.Join(c.Transports, ","),
		boolInt(c.BackupEligible), boolInt(c.BackupState), now, now)
	return err
}

func boolInt(value bool) int {
	if value {
		return 1
	}
	return 0
}

// CompleteEnrollment is the atomic finalization of the specification: within
// one transaction it consumes the ceremony and the invitation (one row each),
// re-checks expiry and the PRE_AUTH state, stores the credential, chooses
// ACTIVE or PENDING_ACTIVATION from the user's roles, and audits. Any failure
// leaves everything unchanged; two concurrent finishes cannot both succeed.
func (s *Store) CompleteEnrollment(ctx context.Context, token string, credential NewCredential) (result User, err error) {
	if !credential.valid() {
		return User{}, ErrInvalid
	}
	err = s.transaction(ctx, func(tx *sql.Tx) error {
		c, err := consumeCeremony(ctx, tx, token, CeremonyEnroll)
		if err != nil {
			return err
		}
		var invitationUser, invitationState, expires string
		if err := tx.QueryRowContext(ctx, "SELECT user_id,state,expires_at FROM invitations WHERE id=?", c.InvitationID).
			Scan(&invitationUser, &invitationState, &expires); err != nil {
			return err
		}
		expiry, err := parseTime(expires)
		if err != nil {
			return err
		}
		if invitationUser != c.UserID || InvitationState(invitationState) != InvitationPending || !time.Now().UTC().Before(expiry) {
			return ErrNotFound
		}
		consumed, err := tx.ExecContext(ctx, "UPDATE invitations SET state='CONSUMED',updated_at=? WHERE id=? AND state='PENDING'", timestamp(), c.InvitationID)
		if err != nil {
			return err
		}
		if count, err := consumed.RowsAffected(); err != nil || count != 1 {
			return ErrNotFound
		}
		if err := insertCredential(ctx, tx, c.UserID, credential); err != nil {
			return err
		}
		var independent int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM user_roles ur LEFT JOIN role_activation ra ON ra.role_id=ur.role_id
WHERE ur.user_id=? AND ra.role_id IS NULL`, c.UserID).Scan(&independent); err != nil {
			return err
		}
		next := Active
		if independent > 0 {
			next = PendingActivation
		}
		updated, err := tx.ExecContext(ctx, "UPDATE users SET state=?,updated_at=? WHERE id=? AND state='PRE_AUTH'", string(next), timestamp(), c.UserID)
		if err != nil {
			return err
		}
		if count, err := updated.RowsAffected(); err != nil || count != 1 {
			return ErrUserState
		}
		if err := appendAudit(ctx, tx, webActor, "user.enrolled", c.UserID); err != nil {
			return err
		}
		result, err = userFrom(ctx, tx, c.UserID)
		return err
	})
	if err != nil {
		return User{}, err
	}
	return result, nil
}

// ActiveCredentialIDs lists a user's usable credential IDs (for exclusions
// and allow lists); revoked credentials are never returned.
func (s *Store) ActiveCredentialIDs(ctx context.Context, userID string) (result [][]byte, err error) {
	err = s.transaction(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, "SELECT id FROM webauthn_credentials WHERE user_id=? AND state='ACTIVE' ORDER BY created_at", userID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id []byte
			if err := rows.Scan(&id); err != nil {
				return err
			}
			result = append(result, id)
		}
		return rows.Err()
	})
	return result, err
}

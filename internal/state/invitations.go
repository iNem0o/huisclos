package state

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"time"
)

type InvitationState string

const (
	InvitationPending    InvitationState = "PENDING"
	InvitationConsumed   InvitationState = "CONSUMED"
	InvitationRevoked    InvitationState = "REVOKED"
	InvitationSuperseded InvitationState = "SUPERSEDED"
)

// Invitation never carries its secret; the secret exists only in the value
// returned once by CreateInvitation and in the delivered link fragment.
type Invitation struct {
	ID        string          `json:"id"`
	UserID    string          `json:"user_id"`
	State     InvitationState `json:"state"`
	CreatedAt time.Time       `json:"created_at"`
	ExpiresAt time.Time       `json:"expires_at"`
	UpdatedAt time.Time       `json:"updated_at"`
}

const secretBytes = 32 // 256 bits

// newSecret returns a URL-safe 256-bit random secret and its storage hash.
//
// A value containing "--" is drawn again: after a leading digit it reads as an
// SQL comment (CRS rule 942100), and the WAF would refuse every request that
// carries the session cookie. This discards about 1 % of the values, hence
// about 0.015 bit of entropy. ValidSecret still accepts older secrets.
func newSecret() (secret, hash string, err error) {
	for {
		var raw [secretBytes]byte
		if _, err := rand.Read(raw[:]); err != nil {
			return "", "", err
		}
		secret = base64.RawURLEncoding.EncodeToString(raw[:])
		if !strings.Contains(secret, "--") {
			return secret, HashSecret(secret), nil
		}
	}
}

// HashSecret is the only form under which a bearer secret is stored or looked
// up. The secrets are 256-bit random values, so a plain SHA-256 suffices.
func HashSecret(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}

// ValidSecret checks the exact encoding produced by newSecret before any
// lookup, so arbitrary client input never reaches SQL in another shape.
func ValidSecret(secret string) bool {
	if len(secret) != base64.RawURLEncoding.EncodedLen(secretBytes) {
		return false
	}
	raw, err := base64.RawURLEncoding.DecodeString(secret)
	return err == nil && len(raw) == secretBytes && base64.RawURLEncoding.EncodeToString(raw) == secret
}

// CreateInvitation issues a single-use enrollment secret for a PRE_AUTH user.
// Any earlier pending invitation of that user is superseded in the same
// transaction, so at most one link is ever usable.
func (s *Store) CreateInvitation(ctx context.Context, actor Actor, userID string, ttl time.Duration) (result Invitation, secret string, err error) {
	if !idPattern.MatchString(userID) || ttl <= 0 {
		return Invitation{}, "", ErrInvalid
	}
	secret, hash, err := newSecret()
	if err != nil {
		return Invitation{}, "", err
	}
	id, err := newID()
	if err != nil {
		return Invitation{}, "", err
	}
	err = s.transaction(ctx, func(tx *sql.Tx) error {
		var state string
		if err := tx.QueryRowContext(ctx, "SELECT state FROM users WHERE id=?", userID).Scan(&state); err != nil {
			return err
		}
		if UserState(state) != PreAuth {
			return ErrUserState
		}
		now := time.Now().UTC()
		stamp := now.Format(time.RFC3339Nano)
		if _, err := tx.ExecContext(ctx, "UPDATE invitations SET state='SUPERSEDED',updated_at=? WHERE user_id=? AND state='PENDING'", stamp, userID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO invitations(id,user_id,secret_hash,state,created_at,expires_at,updated_at) VALUES (?,?,?,'PENDING',?,?,?)",
			id, userID, hash, stamp, now.Add(ttl).Format(time.RFC3339Nano), stamp); err != nil {
			return err
		}
		if err := appendAudit(ctx, tx, actor, "invitation.created", id); err != nil {
			return err
		}
		result, err = invitationFrom(ctx, tx, id)
		return err
	})
	if err != nil {
		return Invitation{}, "", err
	}
	return result, secret, nil
}

// RevokeInvitation revokes the pending invitation of a user, if any.
func (s *Store) RevokeInvitation(ctx context.Context, actor Actor, userID string) (result Invitation, err error) {
	if !idPattern.MatchString(userID) {
		return Invitation{}, ErrInvalid
	}
	err = s.transaction(ctx, func(tx *sql.Tx) error {
		var id string
		if err := tx.QueryRowContext(ctx, "SELECT id FROM invitations WHERE user_id=? AND state='PENDING'", userID).Scan(&id); err != nil {
			return err
		}
		updated, err := tx.ExecContext(ctx, "UPDATE invitations SET state='REVOKED',updated_at=? WHERE id=? AND state='PENDING'", timestamp(), id)
		if err != nil {
			return err
		}
		if count, err := updated.RowsAffected(); err != nil || count != 1 {
			return ErrConflict
		}
		if err := appendAudit(ctx, tx, actor, "invitation.revoked", id); err != nil {
			return err
		}
		result, err = invitationFrom(ctx, tx, id)
		return err
	})
	if err != nil {
		return Invitation{}, err
	}
	return result, nil
}

// ListInvitations returns the invitation history of a user, newest first.
func (s *Store) ListInvitations(ctx context.Context, userID string) (result []Invitation, err error) {
	if !idPattern.MatchString(userID) {
		return nil, ErrInvalid
	}
	err = s.transaction(ctx, func(tx *sql.Tx) error {
		var exists int
		if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM users WHERE id=?", userID).Scan(&exists); err != nil {
			return err
		}
		if exists != 1 {
			return ErrNotFound
		}
		rows, err := tx.QueryContext(ctx, "SELECT id FROM invitations WHERE user_id=? ORDER BY created_at DESC, id LIMIT 200", userID)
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
		result = make([]Invitation, 0, len(ids))
		for _, id := range ids {
			invitation, err := invitationFrom(ctx, tx, id)
			if err != nil {
				return err
			}
			result = append(result, invitation)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

func invitationFrom(ctx context.Context, q querier, id string) (Invitation, error) {
	var invitation Invitation
	var state, created, expires, updated string
	if err := q.QueryRowContext(ctx, "SELECT id,user_id,state,created_at,expires_at,updated_at FROM invitations WHERE id=?", id).
		Scan(&invitation.ID, &invitation.UserID, &state, &created, &expires, &updated); err != nil {
		return Invitation{}, err
	}
	invitation.State = InvitationState(state)
	var err error
	if invitation.CreatedAt, err = parseTime(created); err != nil {
		return Invitation{}, err
	}
	if invitation.ExpiresAt, err = parseTime(expires); err != nil {
		return Invitation{}, err
	}
	if invitation.UpdatedAt, err = parseTime(updated); err != nil {
		return Invitation{}, err
	}
	return invitation, nil
}

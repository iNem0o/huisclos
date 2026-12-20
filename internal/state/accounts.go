package state

import (
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"slices"
	"strings"
	"time"
)

var ErrLastCredential = errors.New("the last usable passkey of an active account cannot be removed this way")

// ErrAdminSecondMeans refuses a self-service removal that would leave an
// administrator with fewer than AdminMinimumPasskeys passkeys.
var ErrAdminSecondMeans = errors.New("an administrator keeps two independent passkeys")

// AdminMinimumPasskeys is the number of independent passkeys an
// administrator keeps; replacing one means adding the new key first.
const AdminMinimumPasskeys = 2

// FreshAuthentication is the maximum age of the last WebAuthn proof for
// sensitive self-service changes.
const FreshAuthentication = 5 * time.Minute

// CredentialInfo describes a passkey without its public key material.
type CredentialInfo struct {
	ID             string     `json:"id"` // base64url, as browsers report it
	Name           string     `json:"name"`
	State          string     `json:"state"`
	Transports     []string   `json:"transports"`
	BackupEligible bool       `json:"backup_eligible"`
	BackupState    bool       `json:"backup_state"`
	CreatedAt      time.Time  `json:"created_at"`
	LastUsedAt     *time.Time `json:"last_used_at,omitempty"`
}

// DecodeCredentialID parses the base64url form used by browsers and the API.
func DecodeCredentialID(id string) ([]byte, error) {
	raw, err := base64.RawURLEncoding.DecodeString(id)
	if err != nil || len(raw) == 0 || len(raw) > 1023 || base64.RawURLEncoding.EncodeToString(raw) != id {
		return nil, ErrInvalid
	}
	return raw, nil
}

// ActivateUser is the independent activation of an enrolled account by the
// local operator: PENDING_ACTIVATION becomes ACTIVE, nothing else changes.
func (s *Store) ActivateUser(ctx context.Context, actor Actor, id string) (result User, err error) {
	if !idPattern.MatchString(id) {
		return User{}, ErrInvalid
	}
	err = s.transaction(ctx, func(tx *sql.Tx) error {
		if _, err := userFrom(ctx, tx, id); err != nil {
			return err
		}
		updated, err := tx.ExecContext(ctx, "UPDATE users SET state='ACTIVE',updated_at=? WHERE id=? AND state='PENDING_ACTIVATION'", timestamp(), id)
		if err != nil {
			return err
		}
		if count, err := updated.RowsAffected(); err != nil || count != 1 {
			return ErrUserState
		}
		if err := appendAudit(ctx, tx, actor, "user.activated", id); err != nil {
			return err
		}
		result, err = userFrom(ctx, tx, id)
		return err
	})
	if err != nil {
		return User{}, err
	}
	return result, nil
}

// ResetUser is the administered recovery of SPECIFICATION (DISABLED or lost
// device -> PRE_AUTH): every passkey is revoked, sessions and ceremonies end,
// pending invitations are revoked and the epoch increments. Roles are kept;
// a new invitation then lets the person enroll again under independent
// activation rules. There is no public reset path.
func (s *Store) ResetUser(ctx context.Context, actor Actor, id string) (result User, err error) {
	if !idPattern.MatchString(id) {
		return User{}, ErrInvalid
	}
	err = s.transaction(ctx, func(tx *sql.Tx) error {
		user, err := userFrom(ctx, tx, id)
		if err != nil {
			return err
		}
		if user.State == Deleted {
			return ErrUserState
		}
		now := timestamp()
		for _, statement := range []string{
			"UPDATE users SET state='PRE_AUTH',auth_epoch=auth_epoch+1,updated_at=? WHERE id=?",
			"UPDATE webauthn_credentials SET state='REVOKED',updated_at=? WHERE user_id=? AND state='ACTIVE'",
			"UPDATE invitations SET state='REVOKED',updated_at=? WHERE user_id=? AND state='PENDING'",
			"UPDATE machine_tokens SET state='REVOKED',previous_hash=NULL,previous_until=NULL,updated_at=? WHERE user_id=? AND state='ACTIVE'",
			"UPDATE client_certificates SET state='REVOKED',updated_at=? WHERE user_id=? AND state='ACTIVE'",
			"UPDATE webhooks SET state='REVOKED',updated_at=? WHERE user_id=? AND state='ACTIVE'",
		} {
			if _, err := tx.ExecContext(ctx, statement, now, id); err != nil {
				return err
			}
		}
		for _, statement := range []string{"DELETE FROM ceremonies WHERE user_id=?", "DELETE FROM sessions WHERE user_id=?"} {
			if _, err := tx.ExecContext(ctx, statement, id); err != nil {
				return err
			}
		}
		if err := appendAudit(ctx, tx, actor, "user.reset", id); err != nil {
			return err
		}
		result, err = userFrom(ctx, tx, id)
		return err
	})
	if err != nil {
		return User{}, err
	}
	return result, nil
}

// SetRoleActivation chooses whether enrolling with this role activates the
// account directly. control.admin always requires independent activation.
func (s *Store) SetRoleActivation(ctx context.Context, actor Actor, roleID string, automatic bool) (result Role, err error) {
	if roleID == AdminRoleID {
		return Role{}, ErrImmutableRole
	}
	err = s.transaction(ctx, func(tx *sql.Tx) error {
		role, err := roleFrom(ctx, tx, roleID)
		if err != nil {
			return err
		}
		if role.BuiltIn {
			return ErrImmutableRole
		}
		statement := "DELETE FROM role_activation WHERE role_id=?"
		if automatic {
			statement = "INSERT OR IGNORE INTO role_activation(role_id,mode) VALUES (?,'automatic')"
		}
		if _, err := tx.ExecContext(ctx, statement, roleID); err != nil {
			return err
		}
		if err := appendAudit(ctx, tx, actor, "role.activation", roleID); err != nil {
			return err
		}
		result, err = roleFrom(ctx, tx, roleID)
		return err
	})
	if err != nil {
		return Role{}, err
	}
	return result, nil
}

// ListCredentials returns the passkeys of a user, newest first.
func (s *Store) ListCredentials(ctx context.Context, userID string) (result []CredentialInfo, err error) {
	if !idPattern.MatchString(userID) {
		return nil, ErrInvalid
	}
	err = s.transaction(ctx, func(tx *sql.Tx) error {
		if _, err := userFrom(ctx, tx, userID); err != nil {
			return err
		}
		rows, err := tx.QueryContext(ctx, `SELECT id,name,state,transports,backup_eligible,backup_state,created_at,last_used_at
FROM webauthn_credentials WHERE user_id=? ORDER BY created_at DESC LIMIT 200`, userID)
		if err != nil {
			return err
		}
		defer rows.Close()
		result = []CredentialInfo{}
		for rows.Next() {
			var c CredentialInfo
			var id []byte
			var transports, created string
			var lastUsed sql.NullString
			if err := rows.Scan(&id, &c.Name, &c.State, &transports, &c.BackupEligible, &c.BackupState, &created, &lastUsed); err != nil {
				return err
			}
			c.ID = base64.RawURLEncoding.EncodeToString(id)
			c.Transports = []string{}
			if transports != "" {
				c.Transports = strings.Split(transports, ",")
			}
			if c.CreatedAt, err = parseTime(created); err != nil {
				return err
			}
			if lastUsed.Valid {
				used, err := parseTime(lastUsed.String)
				if err != nil {
					return err
				}
				c.LastUsedAt = &used
			}
			result = append(result, c)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

// RevokeCredential revokes one passkey and ends the sessions opened with it.
// With keepOne, the last ACTIVE passkey of an ACTIVE account is protected (the
// ordinary self-service path); the local operator may revoke it.
func (s *Store) RevokeCredential(ctx context.Context, actor Actor, userID string, credentialID []byte, keepOne bool) error {
	if !idPattern.MatchString(userID) || len(credentialID) == 0 {
		return ErrInvalid
	}
	return s.transaction(ctx, func(tx *sql.Tx) error {
		user, err := userFrom(ctx, tx, userID)
		if err != nil {
			return err
		}
		var owner, state string
		if err := tx.QueryRowContext(ctx, "SELECT user_id,state FROM webauthn_credentials WHERE id=?", credentialID).Scan(&owner, &state); err != nil {
			return err
		}
		if owner != userID || state != "ACTIVE" {
			return ErrNotFound
		}
		if keepOne && user.State == Active {
			var active int
			if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM webauthn_credentials WHERE user_id=? AND state='ACTIVE'", userID).Scan(&active); err != nil {
				return err
			}
			if active <= 1 {
				return ErrLastCredential
			}
			if active <= AdminMinimumPasskeys && slices.Contains(user.RoleIDs, AdminRoleID) {
				return ErrAdminSecondMeans
			}
		}
		if _, err := tx.ExecContext(ctx, "UPDATE webauthn_credentials SET state='REVOKED',updated_at=? WHERE id=?", timestamp(), credentialID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM sessions WHERE credential_id=?", credentialID); err != nil {
			return err
		}
		return appendAudit(ctx, tx, actor, "credential.revoked", userID)
	})
}

// sessionCeremony consumes a ceremony bound to a session and re-checks that
// the session still exists for an ACTIVE user with an unchanged epoch.
func sessionCeremony(ctx context.Context, tx *sql.Tx, token, sessionHash string, kind CeremonyKind) (User, error) {
	c, err := consumeCeremony(ctx, tx, token, kind)
	if err != nil {
		return User{}, err
	}
	if c.SessionHash == "" || c.SessionHash != sessionHash {
		return User{}, ErrNotFound
	}
	var userID string
	var epoch int64
	if err := tx.QueryRowContext(ctx, "SELECT user_id,auth_epoch FROM sessions WHERE id_hash=?", sessionHash).Scan(&userID, &epoch); err != nil {
		return User{}, err
	}
	user, err := userFrom(ctx, tx, userID)
	if err != nil {
		return User{}, err
	}
	if userID != c.UserID || user.State != Active || int64(user.AuthEpoch) != epoch {
		return User{}, ErrNotFound
	}
	return user, nil
}

// AddCredential stores an additional passkey registered during a fresh
// session-bound ceremony (the portal enforces the freshness window).
func (s *Store) AddCredential(ctx context.Context, token, sessionHash string, credential NewCredential) error {
	if !credential.valid() {
		return ErrInvalid
	}
	return s.transaction(ctx, func(tx *sql.Tx) error {
		user, err := sessionCeremony(ctx, tx, token, sessionHash, CeremonyAddKey)
		if err != nil {
			return err
		}
		if err := insertCredential(ctx, tx, user.ID, credential); err != nil {
			return err
		}
		return appendAudit(ctx, tx, webActor, "credential.added", user.ID)
	})
}

// CompleteReauth records a new WebAuthn proof for an existing session: its
// auth_time moves forward; the session token itself is unchanged.
func (s *Store) CompleteReauth(ctx context.Context, token, sessionHash string, proof LoginProof) error {
	return s.transaction(ctx, func(tx *sql.Tx) error {
		user, err := sessionCeremony(ctx, tx, token, sessionHash, CeremonyReauth)
		if err != nil {
			return err
		}
		var owner, state string
		var stored int64
		if err := tx.QueryRowContext(ctx, "SELECT user_id,state,sign_count FROM webauthn_credentials WHERE id=?", proof.CredentialID).
			Scan(&owner, &state, &stored); err != nil {
			return err
		}
		if owner != user.ID || state != "ACTIVE" || proof.UserID != user.ID {
			return ErrNotFound
		}
		if (stored != 0 || proof.SignCount != 0) && int64(proof.SignCount) <= stored {
			if err := appendAudit(ctx, tx, webActor, "credential.counter_regression", user.ID); err != nil {
				return err
			}
		} else if _, err := tx.ExecContext(ctx, "UPDATE webauthn_credentials SET sign_count=? WHERE id=?", int64(proof.SignCount), proof.CredentialID); err != nil {
			return err
		}
		now := time.Now().UTC()
		if _, err := tx.ExecContext(ctx, "UPDATE webauthn_credentials SET last_used_at=?,updated_at=? WHERE id=?", now.Format(time.RFC3339Nano), now.Format(time.RFC3339Nano), proof.CredentialID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "UPDATE sessions SET auth_time=?,last_seen_at=? WHERE id_hash=?", formatFixed(now), formatFixed(now), sessionHash); err != nil {
			return err
		}
		return appendAudit(ctx, tx, webActor, "session.reauthenticated", user.ID)
	})
}

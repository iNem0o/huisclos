package state

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"
)

var ErrForbidden = errors.New("authenticated principal lacks the required permission")

// SessionPolicy bounds a browser session (defaults: 30 days absolute,
// 7 days of inactivity). Activity is written at most once per touchInterval.
type SessionPolicy struct {
	Absolute time.Duration
	Idle     time.Duration
}

var DefaultSessionPolicy = SessionPolicy{Absolute: 30 * 24 * time.Hour, Idle: 7 * 24 * time.Hour}

const touchInterval = time.Minute

func (p SessionPolicy) valid() bool {
	return p.Absolute > 0 && p.Idle > 0 && p.Idle <= p.Absolute && p.Absolute <= 400*24*time.Hour
}

// ValidPermission exposes the exact-triple rules to configuration code.
func ValidPermission(p Permission) bool { return validPermission(p) }

// Principal is an authenticated browser session. It never contains the token.
type Principal struct {
	User        User
	AuthTime    time.Time
	SessionHash string
	// Lineage identifies the session across token renewals (its first token
	// hash); open flows are re-authorized against it, never a token value.
	Lineage string
}

// A session token older than SessionRenewal is rotated on use: the browser
// receives a new secret, auth_time and the absolute expiry are kept, and the
// old token remains valid for SessionRenewalGrace (parallel requests).
const (
	SessionRenewal      = 24 * time.Hour
	SessionRenewalGrace = time.Minute
)

// StoredCredential is the public part of a passkey, as needed to verify a
// login assertion. Revoked credentials are never returned.
type StoredCredential struct {
	ID              []byte
	PublicKey       []byte
	AttestationType string
	AAGUID          []byte
	SignCount       uint32
	Transports      []string
	BackupEligible  bool
	BackupState     bool
}

// LoginCandidate returns an ACTIVE user and its active credentials for the
// discoverable-login handler. Any other state is reported as ErrNotFound so
// login failures do not reveal whether an account exists or is disabled.
func (s *Store) LoginCandidate(ctx context.Context, userID string) (user User, credentials []StoredCredential, err error) {
	if !idPattern.MatchString(userID) {
		return User{}, nil, ErrNotFound
	}
	err = s.transaction(ctx, func(tx *sql.Tx) error {
		user, err = userFrom(ctx, tx, userID)
		if err != nil {
			return err
		}
		if user.State != Active {
			return ErrNotFound
		}
		credentials, err = activeCredentials(ctx, tx, userID)
		return err
	})
	if err != nil {
		return User{}, nil, err
	}
	return user, credentials, nil
}

func activeCredentials(ctx context.Context, q querier, userID string) ([]StoredCredential, error) {
	rows, err := q.QueryContext(ctx, `SELECT id,public_key,attestation_type,aaguid,sign_count,transports,backup_eligible,backup_state
FROM webauthn_credentials WHERE user_id=? AND state='ACTIVE' ORDER BY created_at`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []StoredCredential
	for rows.Next() {
		var c StoredCredential
		var count int64
		var transports string
		if err := rows.Scan(&c.ID, &c.PublicKey, &c.AttestationType, &c.AAGUID, &count, &transports, &c.BackupEligible, &c.BackupState); err != nil {
			return nil, err
		}
		c.SignCount = uint32(count)
		if transports != "" {
			c.Transports = strings.Split(transports, ",")
		}
		list = append(list, c)
	}
	return list, rows.Err()
}

func currentGeneration(ctx context.Context, q querier) (string, error) {
	var generation string
	if err := q.QueryRowContext(ctx, "SELECT value FROM meta WHERE key='generation'").Scan(&generation); err != nil {
		return "", err
	}
	return generation, nil
}

// LoginProof is what the WebAuthn library verified for a login assertion.
type LoginProof struct {
	UserID       string
	CredentialID []byte
	SignCount    uint32
	BackupState  bool
}

// CompleteLogin consumes the login ceremony and opens a session in one
// transaction, after re-checking that the user is still ACTIVE and the
// credential still ACTIVE and owned by that user. A non-increasing signature
// counter is audited as a risk signal, not blocked (synchronized passkeys).
func (s *Store) CompleteLogin(ctx context.Context, ceremonyToken string, proof LoginProof, policy SessionPolicy) (token string, principal Principal, err error) {
	if !policy.valid() || !idPattern.MatchString(proof.UserID) || len(proof.CredentialID) == 0 {
		return "", Principal{}, ErrInvalid
	}
	token, hash, err := newSecret()
	if err != nil {
		return "", Principal{}, err
	}
	err = s.transaction(ctx, func(tx *sql.Tx) error {
		if _, err := consumeCeremony(ctx, tx, ceremonyToken, CeremonyLogin); err != nil {
			return err
		}
		user, err := userFrom(ctx, tx, proof.UserID)
		if err != nil {
			return err
		}
		if user.State != Active {
			return ErrNotFound
		}
		var stored int64
		var owner, state string
		if err := tx.QueryRowContext(ctx, "SELECT user_id,state,sign_count FROM webauthn_credentials WHERE id=?", proof.CredentialID).
			Scan(&owner, &state, &stored); err != nil {
			return err
		}
		if owner != proof.UserID || state != "ACTIVE" {
			return ErrNotFound
		}
		if (stored != 0 || proof.SignCount != 0) && int64(proof.SignCount) <= stored {
			if err := appendAudit(ctx, tx, webActor, "credential.counter_regression", proof.UserID); err != nil {
				return err
			}
		}
		next := stored
		if int64(proof.SignCount) > stored {
			next = int64(proof.SignCount)
		}
		now := time.Now().UTC()
		stamp := now.Format(time.RFC3339Nano)
		if _, err := tx.ExecContext(ctx, "UPDATE webauthn_credentials SET sign_count=?,backup_state=?,last_used_at=?,updated_at=? WHERE id=? AND backup_eligible>=?",
			next, boolInt(proof.BackupState), stamp, stamp, proof.CredentialID, boolInt(proof.BackupState)); err != nil {
			return err
		}
		generation, err := currentGeneration(ctx, tx)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO sessions(id_hash,user_id,credential_id,auth_epoch,generation,created_at,auth_time,last_seen_at,expires_at)
VALUES (?,?,?,?,?,?,?,?,?)`, hash, user.ID, proof.CredentialID, int64(user.AuthEpoch), generation, formatFixed(now), formatFixed(now), formatFixed(now), formatFixed(now.Add(policy.Absolute))); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO session_lineages(id_hash,lineage) VALUES (?,?)", hash, hash); err != nil {
			return err
		}
		if err := appendAudit(ctx, tx, webActor, "user.login", user.ID); err != nil {
			return err
		}
		principal = Principal{User: user, AuthTime: now, SessionHash: hash}
		return nil
	})
	if err != nil {
		return "", Principal{}, err
	}
	return token, principal, nil
}

// AuthorizeSession resolves a session token and, when permission is non-nil,
// checks that the user's CURRENT roles grant this exact triple. It returns
// ErrNotFound for any unauthenticated state (missing, expired, idle, user no
// longer ACTIVE, epoch or generation changed) and ErrForbidden for a valid
// session without the permission. Expired sessions are deleted.
func (s *Store) AuthorizeSession(ctx context.Context, token string, permission *Permission, policy SessionPolicy) (principal Principal, err error) {
	if !ValidSecret(token) || !policy.valid() || (permission != nil && !validPermission(*permission)) {
		return Principal{}, ErrNotFound
	}
	hash := HashSecret(token)
	var expired bool
	err = s.transaction(ctx, func(tx *sql.Tx) error {
		principal, expired, err = authorizeSessionTx(ctx, tx, hash, permission, policy, time.Now().UTC())
		return err
	})
	if expired {
		return Principal{}, ErrNotFound
	}
	if err != nil {
		return Principal{}, err
	}
	return principal, nil
}

// AuthorizeLineage re-authorizes an open flow: some unexpired token of the
// session lineage must still pass every session check and grant permission.
// Logout, renewal expiry of every token, epoch or generation changes, user
// state and role changes all end it.
func (s *Store) AuthorizeLineage(ctx context.Context, lineage string, permission *Permission, policy SessionPolicy) (principal Principal, err error) {
	if len(lineage) != 64 || !policy.valid() || (permission != nil && !validPermission(*permission)) {
		return Principal{}, ErrNotFound
	}
	err = s.transaction(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, "SELECT id_hash FROM session_lineages WHERE lineage=? UNION SELECT id_hash FROM sessions WHERE id_hash=?", lineage, lineage)
		if err != nil {
			return err
		}
		var hashes []string
		for rows.Next() {
			var hash string
			if err := rows.Scan(&hash); err != nil {
				rows.Close()
				return err
			}
			hashes = append(hashes, hash)
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			return err
		}
		now := time.Now().UTC()
		forbidden := false
		for _, hash := range hashes {
			candidate, expired, err := authorizeSessionTx(ctx, tx, hash, permission, policy, now)
			switch {
			case expired || errors.Is(err, sql.ErrNoRows):
				continue
			case errors.Is(err, ErrForbidden):
				forbidden = true
				continue
			case err != nil:
				return err
			}
			principal = candidate
			return nil
		}
		if forbidden {
			return ErrForbidden
		}
		return ErrNotFound
	})
	if err != nil {
		return Principal{}, err
	}
	return principal, nil
}

func sessionLineage(ctx context.Context, q querier, hash string) (string, error) {
	var lineage string
	err := q.QueryRowContext(ctx, "SELECT lineage FROM session_lineages WHERE id_hash=?", hash).Scan(&lineage)
	if errors.Is(err, sql.ErrNoRows) {
		return hash, nil // session opened before schema v4
	}
	return lineage, err
}

// authorizeSessionTx is the single session check. An expired or invalidated
// session is deleted and reported as expired.
func authorizeSessionTx(ctx context.Context, tx *sql.Tx, hash string, permission *Permission, policy SessionPolicy, now time.Time) (Principal, bool, error) {
	var userID, generation, authTime, lastSeen, expires string
	var epoch int64
	if err := tx.QueryRowContext(ctx, "SELECT user_id,auth_epoch,generation,auth_time,last_seen_at,expires_at FROM sessions WHERE id_hash=?", hash).
		Scan(&userID, &epoch, &generation, &authTime, &lastSeen, &expires); err != nil {
		return Principal{}, false, err
	}
	times := make([]time.Time, 3)
	for i, value := range []string{authTime, lastSeen, expires} {
		parsed, err := time.Parse(fixedTime, value)
		if err != nil {
			return Principal{}, false, ErrSchema
		}
		times[i] = parsed
	}
	user, err := userFrom(ctx, tx, userID)
	if err != nil {
		return Principal{}, false, err
	}
	current, err := currentGeneration(ctx, tx)
	if err != nil {
		return Principal{}, false, err
	}
	if !now.Before(times[2]) || !now.Before(times[1].Add(policy.Idle)) || user.State != Active ||
		int64(user.AuthEpoch) != epoch || generation != current {
		_, err := tx.ExecContext(ctx, "DELETE FROM sessions WHERE id_hash=?", hash)
		return Principal{}, true, err
	}
	if permission != nil {
		var matches int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM user_roles ur
JOIN roles r ON r.id=ur.role_id JOIN role_permissions p ON p.role_id=r.id
WHERE ur.user_id=? AND r.builtin=0 AND p.service=? AND p.action=? AND p.resource=?`,
			userID, permission.Service, permission.Action, permission.Resource).Scan(&matches); err != nil {
			return Principal{}, false, err
		}
		if matches == 0 {
			return Principal{}, false, ErrForbidden
		}
	}
	if now.Sub(times[1]) >= touchInterval {
		if _, err := tx.ExecContext(ctx, "UPDATE sessions SET last_seen_at=? WHERE id_hash=?", formatFixed(now), hash); err != nil {
			return Principal{}, false, err
		}
	}
	lineage, err := sessionLineage(ctx, tx, hash)
	if err != nil {
		return Principal{}, false, err
	}
	return Principal{User: user, AuthTime: times[0], SessionHash: hash, Lineage: lineage}, false, nil
}

// RenewSession rotates a session token older than SessionRenewal. It returns
// an empty token when no renewal is due (young token, or an already retired
// token in its grace period). The caller has just authorized the token.
func (s *Store) RenewSession(ctx context.Context, token string) (renewed string, expires time.Time, err error) {
	if !ValidSecret(token) {
		return "", time.Time{}, ErrNotFound
	}
	hash := HashSecret(token)
	next, nextHash, err := newSecret()
	if err != nil {
		return "", time.Time{}, err
	}
	err = s.transaction(ctx, func(tx *sql.Tx) error {
		var userID, created, expiresAt string
		if err := tx.QueryRowContext(ctx, "SELECT user_id,created_at,expires_at FROM sessions WHERE id_hash=?", hash).
			Scan(&userID, &created, &expiresAt); err != nil {
			return err
		}
		createdAt, err1 := time.Parse(fixedTime, created)
		expiry, err2 := time.Parse(fixedTime, expiresAt)
		if err1 != nil || err2 != nil {
			return ErrSchema
		}
		now := time.Now().UTC()
		retire := now.Add(SessionRenewalGrace)
		if now.Sub(createdAt) < SessionRenewal || !expiry.After(retire.Add(SessionRenewalGrace)) {
			return nil
		}
		lineage, err := sessionLineage(ctx, tx, hash)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO sessions(id_hash,user_id,credential_id,auth_epoch,generation,created_at,auth_time,last_seen_at,expires_at)
SELECT ?,user_id,credential_id,auth_epoch,generation,?,auth_time,?,expires_at FROM sessions WHERE id_hash=?`,
			nextHash, formatFixed(now), formatFixed(now), hash); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO session_lineages(id_hash,lineage) VALUES (?,?)", nextHash, lineage); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "UPDATE sessions SET expires_at=? WHERE id_hash=?", formatFixed(retire), hash); err != nil {
			return err
		}
		renewed, expires = next, expiry
		return appendAudit(ctx, tx, webActor, "session.renewed", userID)
	})
	if err != nil {
		return "", time.Time{}, err
	}
	return renewed, expires, nil
}

func (s *Store) RevokeSession(ctx context.Context, token string) error {
	if !ValidSecret(token) {
		return nil
	}
	return s.transaction(ctx, func(tx *sql.Tx) error {
		var userID string
		err := tx.QueryRowContext(ctx, "SELECT user_id FROM sessions WHERE id_hash=?", HashSecret(token)).Scan(&userID)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		// Logout ends the whole session: every renewed token of its lineage.
		lineage, err := sessionLineage(ctx, tx, HashSecret(token))
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM sessions WHERE id_hash=? OR id_hash=? OR id_hash IN (SELECT id_hash FROM session_lineages WHERE lineage=?)",
			HashSecret(token), lineage, lineage); err != nil {
			return err
		}
		return appendAudit(ctx, tx, webActor, "session.revoked", userID)
	})
}

// sessionLineageSQL is the lineage of the session row aliased s: its first
// token hash, recorded for renewed tokens (schema v4) or the token itself.
const sessionLineageSQL = `COALESCE((SELECT l.lineage FROM session_lineages l WHERE l.id_hash=s.id_hash), s.id_hash)`

// CountOtherSessions counts the user's other unexpired sessions, one per
// lineage, so a renewed session is not counted twice.
func (s *Store) CountOtherSessions(ctx context.Context, userID, lineage string) (count int, err error) {
	if !idPattern.MatchString(userID) || lineage == "" {
		return 0, ErrInvalid
	}
	err = s.transaction(ctx, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `SELECT count(DISTINCT `+sessionLineageSQL+`) FROM sessions s
WHERE s.user_id=? AND s.expires_at>? AND `+sessionLineageSQL+`<>?`, userID, formatFixed(time.Now().UTC()), lineage).Scan(&count)
	})
	return count, err
}

// RevokeOtherSessions ends every session of the user except the lineage of
// the calling session ("sign out my other devices"). Open flows of the ended
// sessions close through the usual re-check after this committed write.
func (s *Store) RevokeOtherSessions(ctx context.Context, userID, lineage string) (closed int, err error) {
	if !idPattern.MatchString(userID) || lineage == "" {
		return 0, ErrInvalid
	}
	err = s.transaction(ctx, func(tx *sql.Tx) error {
		if err := tx.QueryRowContext(ctx, `SELECT count(DISTINCT `+sessionLineageSQL+`) FROM sessions s
WHERE s.user_id=? AND `+sessionLineageSQL+`<>?`, userID, lineage).Scan(&closed); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM sessions AS s WHERE s.user_id=? AND `+sessionLineageSQL+`<>?`, userID, lineage); err != nil {
			return err
		}
		if closed == 0 {
			return nil
		}
		return appendAudit(ctx, tx, webActor, "session.others_revoked", userID)
	})
	return closed, err
}

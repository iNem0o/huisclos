package state

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"errors"
	"strings"
	"time"
)

const (
	tokenPrefix      = "hct_"
	publicIDBytes    = 16 // 22 base64url characters
	DefaultTokenTTL  = 90 * 24 * time.Hour
	MaxTokenTTL      = 365 * 24 * time.Hour
	MaxRotationGrace = time.Hour
	maxTokenScope    = 64
)

// TokenInput describes a token to issue. Its scope is frozen at issuance: a
// later role grant to the owner never widens it.
type TokenInput struct {
	Name     string       `json:"name"`
	Audience string       `json:"audience"`
	Scope    []Permission `json:"scope"`
	TTL      time.Duration
}

// TokenInfo never carries the secret or its hash.
type TokenInfo struct {
	ID         string       `json:"id"`
	UserID     string       `json:"user_id"`
	Name       string       `json:"name"`
	Audience   string       `json:"audience"`
	Scope      []Permission `json:"scope"`
	State      string       `json:"state"`
	CreatedAt  time.Time    `json:"created_at"`
	ExpiresAt  time.Time    `json:"expires_at"`
	LastUsedAt *time.Time   `json:"last_used_at,omitempty"`
	// RotationGraceUntil is set while the previous secret is still accepted.
	RotationGraceUntil *time.Time `json:"rotation_grace_until,omitempty"`
}

// TokenPrincipal is an authenticated machine credential for one request.
type TokenPrincipal struct {
	User    User
	TokenID string
}

func newToken() (token, publicID, hash string, err error) {
	var public [publicIDBytes]byte
	if _, err := rand.Read(public[:]); err != nil {
		return "", "", "", err
	}
	secret, hash, err := newSecret()
	if err != nil {
		return "", "", "", err
	}
	publicID = base64.RawURLEncoding.EncodeToString(public[:])
	return tokenPrefix + publicID + "_" + secret, publicID, hash, nil
}

// parseToken splits "hct_<public id>_<secret>" strictly; the public ID is
// base64url and may itself contain '_', so the secret is the fixed-size tail.
func parseToken(token string) (publicID, secret string, ok bool) {
	secretLength := base64.RawURLEncoding.EncodedLen(secretBytes)
	publicLength := base64.RawURLEncoding.EncodedLen(publicIDBytes)
	if len(token) != len(tokenPrefix)+publicLength+1+secretLength || !strings.HasPrefix(token, tokenPrefix) {
		return "", "", false
	}
	publicID = token[len(tokenPrefix) : len(tokenPrefix)+publicLength]
	if token[len(tokenPrefix)+publicLength] != '_' {
		return "", "", false
	}
	secret = token[len(tokenPrefix)+publicLength+1:]
	raw, err := base64.RawURLEncoding.DecodeString(publicID)
	if err != nil || len(raw) != publicIDBytes || base64.RawURLEncoding.EncodeToString(raw) != publicID || !ValidSecret(secret) {
		return "", "", false
	}
	return publicID, secret, true
}

func validTokenInput(input TokenInput) bool {
	if input.Name == "" || len(input.Name) > 128 || strings.ContainsAny(input.Name, "\x00\r\n") ||
		!namePattern.MatchString(input.Audience) || reservedControl(input.Audience) ||
		len(input.Scope) == 0 || len(input.Scope) > maxTokenScope || input.TTL <= 0 || input.TTL > MaxTokenTTL {
		return false
	}
	if validatePermissions(input.Scope) != nil {
		return false
	}
	for _, p := range input.Scope {
		if p.Service != input.Audience {
			return false
		}
	}
	return true
}

func ownerGrants(ctx context.Context, q querier, userID string, p Permission) (bool, error) {
	var matches int
	err := q.QueryRowContext(ctx, `SELECT count(*) FROM user_roles ur
JOIN roles r ON r.id=ur.role_id JOIN role_permissions rp ON rp.role_id=r.id
WHERE ur.user_id=? AND r.builtin=0 AND rp.service=? AND rp.action=? AND rp.resource=?`,
		userID, p.Service, p.Action, p.Resource).Scan(&matches)
	return matches > 0, err
}

// CreateToken issues a token for an ACTIVE owner. Every scope triple must be
// held by the owner's current roles at issuance and belong to the audience.
// The token string is returned once.
func (s *Store) CreateToken(ctx context.Context, actor Actor, userID string, input TokenInput) (result TokenInfo, token string, err error) {
	if !idPattern.MatchString(userID) || !validTokenInput(input) {
		return TokenInfo{}, "", ErrInvalid
	}
	token, publicID, hash, err := newToken()
	if err != nil {
		return TokenInfo{}, "", err
	}
	id, err := newID()
	if err != nil {
		return TokenInfo{}, "", err
	}
	err = s.transaction(ctx, func(tx *sql.Tx) error {
		owner, err := userFrom(ctx, tx, userID)
		if err != nil {
			return err
		}
		if owner.State != Active {
			return ErrUserState
		}
		for _, p := range input.Scope {
			granted, err := ownerGrants(ctx, tx, userID, p)
			if err != nil {
				return err
			}
			if !granted {
				return ErrForbidden
			}
		}
		now := time.Now().UTC()
		stamp := now.Format(time.RFC3339Nano)
		if _, err := tx.ExecContext(ctx, `INSERT INTO machine_tokens(id,user_id,name,audience,public_id,secret_hash,previous_hash,previous_until,state,created_at,expires_at,last_used_at,updated_at)
VALUES (?,?,?,?,?,?,NULL,NULL,'ACTIVE',?,?,NULL,?)`, id, userID, input.Name, input.Audience, publicID, hash, stamp, formatFixed(now.Add(input.TTL)), stamp); err != nil {
			return err
		}
		for _, p := range input.Scope {
			if _, err := tx.ExecContext(ctx, "INSERT INTO machine_token_scopes(token_id,service,action,resource) VALUES (?,?,?,?)", id, p.Service, p.Action, p.Resource); err != nil {
				return err
			}
		}
		if err := appendAudit(ctx, tx, actor, "token.created", id); err != nil {
			return err
		}
		result, err = tokenFrom(ctx, tx, id)
		return err
	})
	if err != nil {
		return TokenInfo{}, "", err
	}
	return result, token, nil
}

func tokenFrom(ctx context.Context, q querier, id string) (TokenInfo, error) {
	var t TokenInfo
	var created, expires string
	var lastUsed, graceUntil sql.NullString
	if err := q.QueryRowContext(ctx, "SELECT id,user_id,name,audience,state,created_at,expires_at,last_used_at,previous_until FROM machine_tokens WHERE id=?", id).
		Scan(&t.ID, &t.UserID, &t.Name, &t.Audience, &t.State, &created, &expires, &lastUsed, &graceUntil); err != nil {
		return TokenInfo{}, err
	}
	var err error
	if t.CreatedAt, err = parseTime(created); err != nil {
		return TokenInfo{}, err
	}
	if t.ExpiresAt, err = time.Parse(fixedTime, expires); err != nil {
		return TokenInfo{}, ErrSchema
	}
	if lastUsed.Valid {
		used, err := time.Parse(fixedTime, lastUsed.String)
		if err != nil {
			return TokenInfo{}, ErrSchema
		}
		t.LastUsedAt = &used
	}
	if graceUntil.Valid {
		until, err := time.Parse(fixedTime, graceUntil.String)
		if err != nil {
			return TokenInfo{}, ErrSchema
		}
		if time.Now().UTC().Before(until) {
			t.RotationGraceUntil = &until
		}
	}
	rows, err := q.QueryContext(ctx, "SELECT service,action,resource FROM machine_token_scopes WHERE token_id=? ORDER BY service,action,resource", id)
	if err != nil {
		return TokenInfo{}, err
	}
	defer rows.Close()
	t.Scope = []Permission{}
	for rows.Next() {
		var p Permission
		if err := rows.Scan(&p.Service, &p.Action, &p.Resource); err != nil {
			return TokenInfo{}, err
		}
		t.Scope = append(t.Scope, p)
	}
	return t, rows.Err()
}

// ListTokens returns the tokens of a user, newest first, without secrets.
func (s *Store) ListTokens(ctx context.Context, userID string) (result []TokenInfo, err error) {
	if !idPattern.MatchString(userID) {
		return nil, ErrInvalid
	}
	err = s.transaction(ctx, func(tx *sql.Tx) error {
		if _, err := userFrom(ctx, tx, userID); err != nil {
			return err
		}
		rows, err := tx.QueryContext(ctx, "SELECT id FROM machine_tokens WHERE user_id=? ORDER BY created_at DESC, id LIMIT 200", userID)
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
		result = make([]TokenInfo, 0, len(ids))
		for _, id := range ids {
			info, err := tokenFrom(ctx, tx, id)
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

func ownedActiveToken(ctx context.Context, tx *sql.Tx, userID, tokenID string) error {
	var owner, state string
	if err := tx.QueryRowContext(ctx, "SELECT user_id,state FROM machine_tokens WHERE id=?", tokenID).Scan(&owner, &state); err != nil {
		return err
	}
	if owner != userID || state != "ACTIVE" {
		return ErrNotFound
	}
	return nil
}

// RotateToken issues a new secret for an existing token. The previous secret
// stays valid only until now+grace (0 disables it immediately; at most 1 h).
func (s *Store) RotateToken(ctx context.Context, actor Actor, userID, tokenID string, grace time.Duration) (result TokenInfo, token string, err error) {
	if !idPattern.MatchString(userID) || !idPattern.MatchString(tokenID) || grace < 0 || grace > MaxRotationGrace {
		return TokenInfo{}, "", ErrInvalid
	}
	token, publicID, hash, err := newToken()
	if err != nil {
		return TokenInfo{}, "", err
	}
	err = s.transaction(ctx, func(tx *sql.Tx) error {
		if err := ownedActiveToken(ctx, tx, userID, tokenID); err != nil {
			return err
		}
		now := time.Now().UTC()
		var previous, until any
		if grace > 0 {
			var current string
			if err := tx.QueryRowContext(ctx, "SELECT secret_hash FROM machine_tokens WHERE id=?", tokenID).Scan(&current); err != nil {
				return err
			}
			previous, until = current, formatFixed(now.Add(grace))
		}
		// The public ID changes too: the old token string is fully replaced.
		var oldPublic string
		if err := tx.QueryRowContext(ctx, "SELECT public_id FROM machine_tokens WHERE id=?", tokenID).Scan(&oldPublic); err != nil {
			return err
		}
		if grace > 0 {
			publicID = oldPublic // keep lookup stable while both secrets are valid
			token = tokenPrefix + publicID + token[len(tokenPrefix)+len(publicID):]
		}
		if _, err := tx.ExecContext(ctx, "UPDATE machine_tokens SET public_id=?,secret_hash=?,previous_hash=?,previous_until=?,updated_at=? WHERE id=?",
			publicID, hash, previous, until, now.Format(time.RFC3339Nano), tokenID); err != nil {
			return err
		}
		if err := appendAudit(ctx, tx, actor, "token.rotated", tokenID); err != nil {
			return err
		}
		result, err = tokenFrom(ctx, tx, tokenID)
		return err
	})
	if err != nil {
		return TokenInfo{}, "", err
	}
	return result, token, nil
}

// RevokeToken permanently revokes a token of a user.
func (s *Store) RevokeToken(ctx context.Context, actor Actor, userID, tokenID string) error {
	if !idPattern.MatchString(userID) || !idPattern.MatchString(tokenID) {
		return ErrInvalid
	}
	return s.transaction(ctx, func(tx *sql.Tx) error {
		if err := ownedActiveToken(ctx, tx, userID, tokenID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "UPDATE machine_tokens SET state='REVOKED',previous_hash=NULL,previous_until=NULL,updated_at=? WHERE id=?", timestamp(), tokenID); err != nil {
			return err
		}
		return appendAudit(ctx, tx, actor, "token.revoked", tokenID)
	})
}

// AuthorizeToken authenticates a presented token for an exact permission.
// Effective rights are the intersection of the frozen scope, the owner's
// CURRENT roles and the requested route permission; the owner must be ACTIVE
// and the audience must equal the permission's service. Any authentication
// failure is ErrNotFound; a valid token lacking the permission is
// ErrForbidden. There is never a fallback to another credential.
func (s *Store) AuthorizeToken(ctx context.Context, token string, permission Permission) (principal TokenPrincipal, err error) {
	publicID, secret, ok := parseToken(token)
	if !ok || !validPermission(permission) {
		return TokenPrincipal{}, ErrNotFound
	}
	presented := []byte(HashSecret(secret))
	err = s.transaction(ctx, func(tx *sql.Tx) error {
		var id, userID, audience, state, current, expires string
		var previous, until, lastUsed sql.NullString
		if err := tx.QueryRowContext(ctx, `SELECT id,user_id,audience,state,secret_hash,previous_hash,previous_until,expires_at,last_used_at
FROM machine_tokens WHERE public_id=?`, publicID).Scan(&id, &userID, &audience, &state, &current, &previous, &until, &expires, &lastUsed); err != nil {
			return err
		}
		now := time.Now().UTC()
		matched := subtle.ConstantTimeCompare(presented, []byte(current)) == 1
		if !matched && previous.Valid && until.Valid {
			deadline, err := time.Parse(fixedTime, until.String)
			if err != nil {
				return ErrSchema
			}
			matched = subtle.ConstantTimeCompare(presented, []byte(previous.String)) == 1 && now.Before(deadline)
		}
		expiry, err := time.Parse(fixedTime, expires)
		if err != nil {
			return ErrSchema
		}
		if !matched || state != "ACTIVE" || !now.Before(expiry) {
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
		if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM machine_token_scopes WHERE token_id=? AND service=? AND action=? AND resource=?",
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
		touch := true
		if lastUsed.Valid {
			if used, err := time.Parse(fixedTime, lastUsed.String); err == nil && now.Sub(used) < touchInterval {
				touch = false
			}
		}
		if touch {
			if _, err := tx.ExecContext(ctx, "UPDATE machine_tokens SET last_used_at=? WHERE id=?", formatFixed(now), id); err != nil {
				return err
			}
		}
		principal = TokenPrincipal{User: owner, TokenID: id}
		return nil
	})
	if errors.Is(err, ErrNotFound) || errors.Is(err, sql.ErrNoRows) {
		return TokenPrincipal{}, ErrNotFound
	}
	if err != nil {
		return TokenPrincipal{}, err
	}
	return principal, nil
}

package state

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"errors"
	"strings"
	"time"
)

// Webhook providers are explicit adapters; there is no generic
// anonymous webhook path.
const (
	ProviderGitLabToken = "gitlab-token" // X-Gitlab-Token header secret
	ProviderGitHubHMAC  = "github-hmac"  // X-Hub-Signature-256 over the raw body
)

type WebhookInput struct {
	Name     string `json:"name"`
	Audience string `json:"audience"`
	Provider string `json:"provider"`
	Method   string `json:"method"`
	Path     string `json:"path"`
}

type WebhookInfo struct {
	ID         string     `json:"id"`
	UserID     string     `json:"user_id"`
	Name       string     `json:"name"`
	Audience   string     `json:"audience"`
	Provider   string     `json:"provider"`
	Method     string     `json:"method"`
	Path       string     `json:"path"`
	State      string     `json:"state"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
}

// WebhookDelivery is what the proxy observed for one request. Body holds the
// exact received bytes; it is never re-serialized.
type WebhookDelivery struct {
	Method    string
	Path      string
	Token     string // gitlab-token
	Signature string // github-hmac, "sha256=<hex>"
	Body      []byte
}

type WebhookPrincipal struct {
	User      User
	WebhookID string
}

func validWebhookInput(input WebhookInput) bool {
	if input.Name == "" || len(input.Name) > 128 || strings.ContainsAny(input.Name, "\x00\r\n") ||
		!namePattern.MatchString(input.Audience) || reservedControl(input.Audience) ||
		(input.Provider != ProviderGitLabToken && input.Provider != ProviderGitHubHMAC) ||
		(input.Method != "POST" && input.Method != "PUT") || len(input.Path) > 512 || !strings.HasPrefix(input.Path, "/") {
		return false
	}
	for _, c := range input.Path {
		if c <= 0x20 || c >= 0x7f || strings.ContainsRune("?#*%\\", c) {
			return false
		}
	}
	for _, segment := range strings.Split(input.Path, "/") {
		if segment == "." || segment == ".." {
			return false
		}
	}
	return !strings.Contains(input.Path, "//")
}

// CreateWebhook registers a webhook identity for an ACTIVE owner and returns
// the generated secret once. A GitLab token secret is stored as a hash; an
// HMAC secret is sealed with the external key because verification needs it.
func (s *Store) CreateWebhook(ctx context.Context, actor Actor, sealer *Sealer, userID string, input WebhookInput) (result WebhookInfo, secret string, err error) {
	if !idPattern.MatchString(userID) || !validWebhookInput(input) {
		return WebhookInfo{}, "", ErrInvalid
	}
	if input.Provider == ProviderGitHubHMAC && sealer == nil {
		return WebhookInfo{}, "", ErrNoSealer
	}
	secret, hash, err := newSecret()
	if err != nil {
		return WebhookInfo{}, "", err
	}
	id, err := newID()
	if err != nil {
		return WebhookInfo{}, "", err
	}
	var storedHash any = hash
	var sealed any
	if input.Provider == ProviderGitHubHMAC {
		storedHash = nil
		if sealed, err = sealer.seal(id, []byte(secret)); err != nil {
			return WebhookInfo{}, "", err
		}
	}
	err = s.transaction(ctx, func(tx *sql.Tx) error {
		owner, err := userFrom(ctx, tx, userID)
		if err != nil {
			return err
		}
		if owner.State != Active {
			return ErrUserState
		}
		stamp := timestamp()
		if _, err := tx.ExecContext(ctx, `INSERT INTO webhooks(id,user_id,name,audience,provider,method,path,secret_hash,sealed_secret,state,created_at,last_used_at,updated_at)
VALUES (?,?,?,?,?,?,?,?,?,'ACTIVE',?,NULL,?)`, id, userID, input.Name, input.Audience, input.Provider, input.Method, input.Path, storedHash, sealed, stamp, stamp); err != nil {
			return err
		}
		if err := appendAudit(ctx, tx, actor, "webhook.created", id); err != nil {
			return err
		}
		result, err = webhookFrom(ctx, tx, id)
		return err
	})
	if err != nil {
		return WebhookInfo{}, "", err
	}
	return result, secret, nil
}

func webhookFrom(ctx context.Context, q querier, id string) (WebhookInfo, error) {
	var w WebhookInfo
	var created string
	var lastUsed sql.NullString
	if err := q.QueryRowContext(ctx, "SELECT id,user_id,name,audience,provider,method,path,state,created_at,last_used_at FROM webhooks WHERE id=?", id).
		Scan(&w.ID, &w.UserID, &w.Name, &w.Audience, &w.Provider, &w.Method, &w.Path, &w.State, &created, &lastUsed); err != nil {
		return WebhookInfo{}, err
	}
	var err error
	if w.CreatedAt, err = parseTime(created); err != nil {
		return WebhookInfo{}, err
	}
	if lastUsed.Valid {
		used, err := time.Parse(fixedTime, lastUsed.String)
		if err != nil {
			return WebhookInfo{}, ErrSchema
		}
		w.LastUsedAt = &used
	}
	return w, nil
}

// ListWebhooks returns the webhooks of a user without secrets.
func (s *Store) ListWebhooks(ctx context.Context, userID string) (result []WebhookInfo, err error) {
	if !idPattern.MatchString(userID) {
		return nil, ErrInvalid
	}
	err = s.transaction(ctx, func(tx *sql.Tx) error {
		if _, err := userFrom(ctx, tx, userID); err != nil {
			return err
		}
		rows, err := tx.QueryContext(ctx, "SELECT id FROM webhooks WHERE user_id=? ORDER BY created_at DESC, id LIMIT 200", userID)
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
		result = make([]WebhookInfo, 0, len(ids))
		for _, id := range ids {
			info, err := webhookFrom(ctx, tx, id)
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

// RevokeWebhook revokes a webhook identity of a user.
func (s *Store) RevokeWebhook(ctx context.Context, actor Actor, userID, webhookID string) error {
	if !idPattern.MatchString(userID) || !idPattern.MatchString(webhookID) {
		return ErrInvalid
	}
	return s.transaction(ctx, func(tx *sql.Tx) error {
		var owner, state string
		if err := tx.QueryRowContext(ctx, "SELECT user_id,state FROM webhooks WHERE id=?", webhookID).Scan(&owner, &state); err != nil {
			return err
		}
		if owner != userID || state != "ACTIVE" {
			return ErrNotFound
		}
		if _, err := tx.ExecContext(ctx, "UPDATE webhooks SET state='REVOKED',updated_at=? WHERE id=?", timestamp(), webhookID); err != nil {
			return err
		}
		return appendAudit(ctx, tx, actor, "webhook.revoked", webhookID)
	})
}

// AuthorizeWebhook verifies a delivery with its provider's own proof: the
// exact method and path registered, the audience of the route permission, an
// ACTIVE webhook and owner, and the owner's current roles. A bearer secret or
// a body signature authenticates the sender; it is not an anti-replay proof.
func (s *Store) AuthorizeWebhook(ctx context.Context, sealer *Sealer, delivery WebhookDelivery, permission Permission) (principal WebhookPrincipal, err error) {
	if !validPermission(permission) {
		return WebhookPrincipal{}, ErrNotFound
	}
	err = s.transaction(ctx, func(tx *sql.Tx) error {
		var id, userID, provider, method, path, state string
		var sealed []byte
		var lastUsed sql.NullString
		switch {
		case delivery.Token != "" && delivery.Signature == "":
			if !ValidSecret(delivery.Token) {
				return ErrNotFound
			}
			if err := tx.QueryRowContext(ctx, "SELECT id,user_id,provider,method,path,state,last_used_at FROM webhooks WHERE secret_hash=? AND audience=?",
				HashSecret(delivery.Token), permission.Service).Scan(&id, &userID, &provider, &method, &path, &state, &lastUsed); err != nil {
				return err
			}
			if provider != ProviderGitLabToken {
				return ErrNotFound
			}
		case delivery.Signature != "" && delivery.Token == "":
			signature, ok := strings.CutPrefix(delivery.Signature, "sha256=")
			expected, decodeErr := hex.DecodeString(signature)
			if !ok || decodeErr != nil || len(expected) != sha256.Size || sealer == nil {
				return ErrNotFound
			}
			if err := tx.QueryRowContext(ctx, `SELECT id,user_id,provider,method,path,state,last_used_at,sealed_secret FROM webhooks
WHERE provider='github-hmac' AND state='ACTIVE' AND audience=? AND method=? AND path=?`, permission.Service, delivery.Method, delivery.Path).
				Scan(&id, &userID, &provider, &method, &path, &state, &lastUsed, &sealed); err != nil {
				return err
			}
			secret, err := sealer.open(id, sealed)
			if err != nil {
				return ErrNotFound
			}
			mac := hmac.New(sha256.New, secret)
			mac.Write(delivery.Body)
			if subtle.ConstantTimeCompare(mac.Sum(nil), expected) != 1 {
				return ErrNotFound
			}
		default:
			return ErrNotFound
		}
		if state != "ACTIVE" || method != delivery.Method || path != delivery.Path {
			return ErrNotFound
		}
		owner, err := userFrom(ctx, tx, userID)
		if err != nil {
			return err
		}
		if owner.State != Active {
			return ErrNotFound
		}
		granted, err := ownerGrants(ctx, tx, userID, permission)
		if err != nil {
			return err
		}
		if !granted {
			return ErrForbidden
		}
		now := time.Now().UTC()
		if !lastUsed.Valid || func() bool {
			used, err := time.Parse(fixedTime, lastUsed.String)
			return err != nil || now.Sub(used) >= touchInterval
		}() {
			if _, err := tx.ExecContext(ctx, "UPDATE webhooks SET last_used_at=? WHERE id=?", formatFixed(now), id); err != nil {
				return err
			}
		}
		principal = WebhookPrincipal{User: owner, WebhookID: id}
		return nil
	})
	if errors.Is(err, ErrNotFound) || errors.Is(err, sql.ErrNoRows) {
		return WebhookPrincipal{}, ErrNotFound
	}
	if err != nil {
		return WebhookPrincipal{}, err
	}
	return principal, nil
}

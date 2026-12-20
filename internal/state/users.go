package state

import (
	"context"
	"database/sql"
	"math"
	"strings"
	"unicode"
	"unicode/utf8"
)

func validateUser(input UserInput) error {
	if !namePattern.MatchString(input.Username) || !utf8.ValidString(input.DisplayName) || utf8.RuneCountInString(input.DisplayName) > 256 {
		return ErrInvalid
	}
	for _, c := range input.DisplayName {
		if unicode.IsControl(c) {
			return ErrInvalid
		}
	}
	return nil
}

// Bootstrap creates a PRE_AUTH administrator exactly once. It grants no login
// capability and exposes no activation method; WebAuthn is a later milestone.
func (s *Store) Bootstrap(ctx context.Context, actor Actor, input UserInput) (result User, err error) {
	if err := validateUser(input); err != nil {
		return User{}, err
	}
	err = s.transaction(ctx, func(tx *sql.Tx) error {
		updated, err := tx.ExecContext(ctx, "UPDATE meta SET value='1' WHERE key='bootstrapped' AND value='0'")
		if err != nil {
			return err
		}
		count, err := updated.RowsAffected()
		if err != nil || count != 1 {
			return ErrBootstrapped
		}
		result, err = insertUser(ctx, tx, input)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO user_roles(user_id,role_id) VALUES (?,?)", result.ID, AdminRoleID); err != nil {
			return err
		}
		result.RoleIDs = []string{AdminRoleID}
		return appendAudit(ctx, tx, actor, "state.bootstrap", result.ID)
	})
	if err != nil {
		return User{}, err
	}
	return result, nil
}

func insertUser(ctx context.Context, tx *sql.Tx, input UserInput) (User, error) {
	id, err := newID()
	if err != nil {
		return User{}, err
	}
	now := timestamp()
	if _, err := tx.ExecContext(ctx, "INSERT INTO users(id,username,display_name,state,auth_epoch,created_at,updated_at) VALUES (?,?,?,'PRE_AUTH',1,?,?)", id, input.Username, input.DisplayName, now, now); err != nil {
		return User{}, err
	}
	return userFrom(ctx, tx, id)
}

func (s *Store) CreateUser(ctx context.Context, actor Actor, input UserInput) (result User, err error) {
	if err := validateUser(input); err != nil {
		return User{}, err
	}
	err = s.transaction(ctx, func(tx *sql.Tx) error {
		result, err = insertUser(ctx, tx, input)
		if err != nil {
			return err
		}
		return appendAudit(ctx, tx, actor, "user.created", result.ID)
	})
	if err != nil {
		return User{}, err
	}
	return result, nil
}

func userFrom(ctx context.Context, q querier, id string) (User, error) {
	u := User{RoleIDs: []string{}}
	var created, updated string
	if err := q.QueryRowContext(ctx, "SELECT id,username,display_name,state,auth_epoch,created_at,updated_at FROM users WHERE id=?", id).Scan(&u.ID, &u.Username, &u.DisplayName, &u.State, &u.AuthEpoch, &created, &updated); err != nil {
		return User{}, err
	}
	var err error
	if u.CreatedAt, err = parseTime(created); err != nil {
		return User{}, err
	}
	if u.UpdatedAt, err = parseTime(updated); err != nil {
		return User{}, err
	}
	rows, err := q.QueryContext(ctx, "SELECT role_id FROM user_roles WHERE user_id=? ORDER BY role_id", id)
	if err != nil {
		return User{}, err
	}
	defer rows.Close()
	for rows.Next() {
		var role string
		if err := rows.Scan(&role); err != nil {
			return User{}, err
		}
		u.RoleIDs = append(u.RoleIDs, role)
	}
	return u, rows.Err()
}

func (s *Store) GetUser(ctx context.Context, id string) (result User, err error) {
	if !idPattern.MatchString(id) {
		return User{}, ErrInvalid
	}
	err = s.transaction(ctx, func(tx *sql.Tx) error {
		result, err = userFrom(ctx, tx, id)
		return err
	})
	if err != nil {
		return User{}, err
	}
	return result, nil
}

func pageLimit(limit int) (int, error) {
	if limit == 0 {
		return 100, nil
	}
	if limit < 1 || limit > 200 {
		return 0, ErrInvalid
	}
	return limit, nil
}

func (s *Store) ListUsers(ctx context.Context, limit int, afterID string) (result []User, err error) {
	limit, err = pageLimit(limit)
	if err != nil || (afterID != "" && !idPattern.MatchString(afterID)) {
		return nil, ErrInvalid
	}
	result = []User{}
	err = s.transaction(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, "SELECT id FROM users WHERE id>? ORDER BY id LIMIT ?", afterID, limit)
		if err != nil {
			return err
		}
		ids := []string{}
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return err
			}
			ids = append(ids, id)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}
		for _, id := range ids {
			user, err := userFrom(ctx, tx, id)
			if err != nil {
				return err
			}
			result = append(result, user)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

func isAdmin(user User) bool {
	for _, role := range user.RoleIDs {
		if role == AdminRoleID {
			return true
		}
	}
	return false
}

// Losing the last ACTIVE administrator is forbidden even if PRE_AUTH accounts
// exist. Before any admin is active, the last non-disabled enrollment anchor is
// protected. Disabled/deleted identities never count as recovery capacity.
func protectLastAdmin(ctx context.Context, tx *sql.Tx, user User) error {
	if !isAdmin(user) || user.State == Disabled || user.State == Deleted {
		return nil
	}
	var active, eligible int
	if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM users u JOIN user_roles r ON r.user_id=u.id WHERE r.role_id=? AND u.state='ACTIVE'", AdminRoleID).Scan(&active); err != nil {
		return err
	}
	if active > 0 {
		if user.State == Active && active == 1 {
			return ErrLastAdmin
		}
		return nil
	}
	if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM users u JOIN user_roles r ON r.user_id=u.id WHERE r.role_id=? AND u.state NOT IN ('DISABLED','DELETED')", AdminRoleID).Scan(&eligible); err != nil {
		return err
	}
	if eligible <= 1 {
		return ErrLastAdmin
	}
	return nil
}

func (s *Store) DisableUser(ctx context.Context, actor Actor, id string) (result User, err error) {
	if !idPattern.MatchString(id) {
		return User{}, ErrInvalid
	}
	err = s.transaction(ctx, func(tx *sql.Tx) error {
		result, err = userFrom(ctx, tx, id)
		if err != nil {
			return err
		}
		if result.State == Disabled {
			return nil // Idempotent retry does not increment an already revoked epoch.
		}
		if result.State == Deleted {
			return ErrConflict
		}
		if err := protectLastAdmin(ctx, tx, result); err != nil {
			return err
		}
		if result.AuthEpoch >= math.MaxInt64 {
			return ErrConflict
		}
		if _, err := tx.ExecContext(ctx, "UPDATE users SET state='DISABLED',auth_epoch=auth_epoch+1,updated_at=? WHERE id=?", timestamp(), id); err != nil {
			return err
		}
		if err := appendAudit(ctx, tx, actor, "user.disabled", id); err != nil {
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

func (s *Store) SetUserRoles(ctx context.Context, actor Actor, id string, roles []string) (result User, err error) {
	if !idPattern.MatchString(id) || len(roles) > 256 {
		return User{}, ErrInvalid
	}
	seen := map[string]bool{}
	for _, role := range roles {
		if seen[role] || (role != AdminRoleID && !idPattern.MatchString(role)) {
			return User{}, ErrInvalid
		}
		seen[role] = true
	}
	err = s.transaction(ctx, func(tx *sql.Tx) error {
		result, err = userFrom(ctx, tx, id)
		if err != nil {
			return err
		}
		if result.State == Deleted {
			return ErrConflict
		}
		if !seen[AdminRoleID] {
			if err := protectLastAdmin(ctx, tx, result); err != nil {
				return err
			}
		}
		for _, role := range roles {
			var exists string
			if err := tx.QueryRowContext(ctx, "SELECT id FROM roles WHERE id=?", role).Scan(&exists); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM user_roles WHERE user_id=?", id); err != nil {
			return err
		}
		for _, role := range roles {
			if _, err := tx.ExecContext(ctx, "INSERT INTO user_roles(user_id,role_id) VALUES (?,?)", id, role); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, "UPDATE users SET updated_at=? WHERE id=?", timestamp(), id); err != nil {
			return err
		}
		if err := appendAudit(ctx, tx, actor, "user.roles_changed", id); err != nil {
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

func (s *Store) Audit(ctx context.Context, limit int, after uint64) (result []AuditEvent, err error) {
	limit, err = pageLimit(limit)
	if err != nil || after > math.MaxInt64 {
		return nil, ErrInvalid
	}
	result = []AuditEvent{}
	err = s.transaction(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, "SELECT sequence,actor_uid,action,target_id,created_at FROM audit_events WHERE sequence>? ORDER BY sequence LIMIT ?", int64(after), limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var event AuditEvent
			var created string
			if err := rows.Scan(&event.Sequence, &event.ActorUID, &event.Action, &event.TargetID, &created); err != nil {
				return err
			}
			if event.CreatedAt, err = parseTime(created); err != nil {
				return err
			}
			result = append(result, event)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

func reservedControl(value string) bool {
	return value == "control" || strings.HasPrefix(value, "control.")
}

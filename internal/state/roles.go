package state

import (
	"context"
	"database/sql"
	"math"
	"strings"
)

func validPermission(p Permission) bool {
	if !namePattern.MatchString(p.Service) || reservedControl(p.Service) || p.Action == "" || len(p.Action) > 128 || p.Resource == "" || len(p.Resource) > 512 {
		return false
	}
	for _, value := range []string{p.Action, p.Resource} {
		for _, char := range value {
			if char < 0x21 || char > 0x7e || strings.ContainsRune("*?[]{}", char) {
				return false
			}
		}
	}
	return true
}

func validatePermissions(permissions []Permission) error {
	if len(permissions) > 256 {
		return ErrInvalid
	}
	seen := map[Permission]bool{}
	for _, permission := range permissions {
		if !validPermission(permission) || seen[permission] {
			return ErrInvalid
		}
		seen[permission] = true
	}
	return nil
}

func putPermissions(ctx context.Context, tx *sql.Tx, roleID string, permissions []Permission) error {
	for _, p := range permissions {
		if _, err := tx.ExecContext(ctx, "INSERT INTO role_permissions(role_id,service,action,resource) VALUES (?,?,?,?)", roleID, p.Service, p.Action, p.Resource); err != nil {
			return err
		}
	}
	return nil
}

func roleFrom(ctx context.Context, q querier, id string) (Role, error) {
	r := Role{Permissions: []Permission{}}
	var created, updated string
	if err := q.QueryRowContext(ctx, "SELECT id,name,builtin,created_at,updated_at FROM roles WHERE id=?", id).Scan(&r.ID, &r.Name, &r.BuiltIn, &created, &updated); err != nil {
		return Role{}, err
	}
	var err error
	if r.CreatedAt, err = parseTime(created); err != nil {
		return Role{}, err
	}
	if r.UpdatedAt, err = parseTime(updated); err != nil {
		return Role{}, err
	}
	var automatic int
	if err := q.QueryRowContext(ctx, "SELECT count(*) FROM role_activation WHERE role_id=?", id).Scan(&automatic); err != nil {
		return Role{}, err
	}
	r.AutomaticActivation = automatic == 1
	rows, err := q.QueryContext(ctx, "SELECT service,action,resource FROM role_permissions WHERE role_id=? ORDER BY service,action,resource", id)
	if err != nil {
		return Role{}, err
	}
	defer rows.Close()
	for rows.Next() {
		var permission Permission
		if err := rows.Scan(&permission.Service, &permission.Action, &permission.Resource); err != nil {
			return Role{}, err
		}
		r.Permissions = append(r.Permissions, permission)
	}
	return r, rows.Err()
}

func (s *Store) CreateRole(ctx context.Context, actor Actor, input RoleInput) (result Role, err error) {
	if !namePattern.MatchString(input.Name) || reservedControl(input.Name) {
		return Role{}, ErrInvalid
	}
	if err := validatePermissions(input.Permissions); err != nil {
		return Role{}, err
	}
	err = s.transaction(ctx, func(tx *sql.Tx) error {
		id, err := newID()
		if err != nil {
			return err
		}
		now := timestamp()
		if _, err := tx.ExecContext(ctx, "INSERT INTO roles(id,name,builtin,created_at,updated_at) VALUES (?,?,0,?,?)", id, input.Name, now, now); err != nil {
			return err
		}
		if err := putPermissions(ctx, tx, id, input.Permissions); err != nil {
			return err
		}
		if err := appendAudit(ctx, tx, actor, "role.created", id); err != nil {
			return err
		}
		result, err = roleFrom(ctx, tx, id)
		return err
	})
	if err != nil {
		return Role{}, err
	}
	return result, nil
}

func (s *Store) SetRolePermissions(ctx context.Context, actor Actor, id string, permissions []Permission) (result Role, err error) {
	if id == AdminRoleID {
		return Role{}, ErrImmutableRole
	}
	if !idPattern.MatchString(id) {
		return Role{}, ErrInvalid
	}
	if err := validatePermissions(permissions); err != nil {
		return Role{}, err
	}
	err = s.transaction(ctx, func(tx *sql.Tx) error {
		if _, err := roleFrom(ctx, tx, id); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM role_permissions WHERE role_id=?", id); err != nil {
			return err
		}
		if err := putPermissions(ctx, tx, id, permissions); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "UPDATE roles SET updated_at=? WHERE id=?", timestamp(), id); err != nil {
			return err
		}
		if err := appendAudit(ctx, tx, actor, "role.permissions_changed", id); err != nil {
			return err
		}
		result, err = roleFrom(ctx, tx, id)
		return err
	})
	if err != nil {
		return Role{}, err
	}
	return result, nil
}

func (s *Store) ListRoles(ctx context.Context, limit int, afterID string) (result []Role, err error) {
	limit, err = pageLimit(limit)
	if err != nil || (afterID != "" && afterID != AdminRoleID && !idPattern.MatchString(afterID)) {
		return nil, ErrInvalid
	}
	result = []Role{}
	err = s.transaction(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, "SELECT id FROM roles WHERE id>? ORDER BY id LIMIT ?", afterID, limit)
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
			role, err := roleFrom(ctx, tx, id)
			if err != nil {
				return err
			}
			result = append(result, role)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

func inScope(permission Permission, scope []Permission) bool {
	for _, candidate := range scope {
		if candidate == permission {
			return true
		}
	}
	return false
}

// CheckAccess is a diagnostic/business policy operation, not an authenticator.
// The caller must separately verify a credential before using this decision in
// an HTTP handler. Both immutable credential and current service scopes are
// required, even for a user holding the built-in control-plane role.
func (s *Store) CheckAccess(ctx context.Context, check AccessCheck) (Decision, error) {
	denied := Decision{Reason: "invalid_request"}
	if !idPattern.MatchString(check.UserID) || check.AuthEpoch == 0 || check.AuthEpoch > math.MaxInt64 || !validPermission(check.Permission) {
		return denied, ErrInvalid
	}
	if err := validatePermissions(check.CredentialScope); err != nil {
		return denied, err
	}
	if err := validatePermissions(check.PolicyScope); err != nil {
		return denied, err
	}
	decision := Decision{Reason: "unavailable"}
	err := s.transaction(ctx, func(tx *sql.Tx) error {
		user, err := userFrom(ctx, tx, check.UserID)
		if err == sql.ErrNoRows {
			decision.Reason = "unknown_user"
			return nil
		}
		if err != nil {
			return err
		}
		if user.State != Active {
			decision.Reason = "inactive_user"
			return nil
		}
		if user.AuthEpoch != check.AuthEpoch {
			decision.Reason = "epoch_mismatch"
			return nil
		}
		if !inScope(check.Permission, check.CredentialScope) {
			decision.Reason = "credential_scope_denied"
			return nil
		}
		if !inScope(check.Permission, check.PolicyScope) {
			decision.Reason = "policy_scope_denied"
			return nil
		}
		var matches int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM user_roles ur
JOIN roles r ON r.id=ur.role_id JOIN role_permissions p ON p.role_id=r.id
WHERE ur.user_id=? AND r.builtin=0 AND p.service=? AND p.action=? AND p.resource=?`,
			check.UserID, check.Permission.Service, check.Permission.Action, check.Permission.Resource).Scan(&matches); err != nil {
			return err
		}
		if matches == 0 {
			decision.Reason = "role_denied"
			return nil
		}
		decision = Decision{Allowed: true, Reason: "allowed"}
		return nil
	})
	if err != nil {
		return Decision{Reason: "unavailable"}, err
	}
	return decision, nil
}

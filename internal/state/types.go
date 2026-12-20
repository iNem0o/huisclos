// Package state owns the single-instance SQLite security state. It does not
// authenticate HTTP callers or activate users; the local control plane supplies
// its operating-system-authenticated actor and later WebAuthn will own activation.
package state

import (
	"errors"
	"time"
)

const (
	SchemaVersion = 5
	AdminRoleID   = "control.admin"
)

var (
	ErrInvalid       = errors.New("invalid state input")
	ErrConflict      = errors.New("state conflict")
	ErrNotFound      = errors.New("state object not found")
	ErrClosed        = errors.New("state unavailable or closed")
	ErrLocked        = errors.New("state is already owned by another process")
	ErrSchema        = errors.New("unsupported or altered state schema")
	ErrUpgrade       = errors.New("state schema requires an explicit offline migration")
	ErrUserState     = errors.New("operation not allowed in the current user state")
	ErrUnsafePath    = errors.New("state path is not private and safe")
	ErrLastAdmin     = errors.New("operation would remove the last administrator")
	ErrBootstrapped  = errors.New("state has already been bootstrapped")
	ErrImmutableRole = errors.New("built-in control role is immutable")
	ErrExists        = errors.New("destination already exists")
	ErrBusy          = errors.New("state database is busy")
	ErrIntegrity     = errors.New("state integrity check failed")
	ErrAudit         = errors.New("state audit unavailable")
	ErrUnsupported   = errors.New("secure state storage requires Linux")
	ErrFull          = errors.New("state storage is full")
)

// Actor is obtained from trusted local Unix peer credentials, never JSON input.
// Audit events deliberately contain no username, display name or request data.
type Actor struct {
	UID uint32 `json:"uid"`
}

type UserState string

const (
	PreAuth           UserState = "PRE_AUTH"
	PendingActivation UserState = "PENDING_ACTIVATION"
	Active            UserState = "ACTIVE"
	Disabled          UserState = "DISABLED"
	Deleted           UserState = "DELETED"
)

type UserInput struct {
	Username    string `json:"username"`
	DisplayName string `json:"display_name"`
}

type User struct {
	ID          string    `json:"id"`
	Username    string    `json:"username"`
	DisplayName string    `json:"display_name"`
	State       UserState `json:"state"`
	AuthEpoch   uint64    `json:"auth_epoch"`
	RoleIDs     []string  `json:"role_ids"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// Permission is an exact triple. No glob, wildcard, implicit hierarchy or
// control-plane permission is supported by application role permissions.
type Permission struct {
	Service  string `json:"service"`
	Action   string `json:"action"`
	Resource string `json:"resource"`
}

type RoleInput struct {
	Name        string       `json:"name"`
	Permissions []Permission `json:"permissions"`
}

type Role struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	BuiltIn bool   `json:"built_in"`
	// AutomaticActivation lets enrollment activate members directly; false
	// (the default) requires independent activation by an administrator.
	AutomaticActivation bool         `json:"automatic_activation"`
	Permissions         []Permission `json:"permissions"`
	CreatedAt           time.Time    `json:"created_at"`
	UpdatedAt           time.Time    `json:"updated_at"`
}

type AccessCheck struct {
	UserID          string       `json:"user_id"`
	AuthEpoch       uint64       `json:"auth_epoch"`
	Permission      Permission   `json:"permission"`
	CredentialScope []Permission `json:"credential_scope"`
	PolicyScope     []Permission `json:"policy_scope"`
}

type Decision struct {
	Allowed bool   `json:"allowed"`
	Reason  string `json:"reason"`
}

type Info struct {
	SchemaVersion int    `json:"schema_version"`
	Generation    string `json:"generation"`
	SQLiteVersion string `json:"sqlite_version"`
	UserCount     uint64 `json:"user_count"`
	RoleCount     uint64 `json:"role_count"`
	Bootstrapped  bool   `json:"bootstrapped"`
	RPID          string `json:"rp_id,omitempty"`
}

type AuditEvent struct {
	Sequence  uint64    `json:"sequence"`
	ActorUID  uint32    `json:"actor_uid"`
	Action    string    `json:"action"`
	TargetID  string    `json:"target_id"`
	CreatedAt time.Time `json:"created_at"`
}

type BackupInfo struct {
	ID        string    `json:"id"`
	SHA256    string    `json:"sha256"`
	Size      int64     `json:"size"`
	CreatedAt time.Time `json:"created_at"`
}

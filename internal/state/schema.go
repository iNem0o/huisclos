package state

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"fmt"
	"os"
	"strings"
)

const applicationID = 0x43414731 // CAG1; identifies this security database.

type schemaObject struct{ name, ddl string }

// migration is one immutable, ordered schema step. A fresh database applies the
// same sequence as an upgraded one, so both validate against identical DDL.
// Never edit a released migration: append a new one with its own version.
type migration struct {
	version int
	objects []schemaObject
}

var migrations = []migration{{1, schemaV1}, {2, schemaV2}, {3, schemaV3}, {4, schemaV4}, {5, schemaV5}}

// Version 1 is an immutable migration. Any future change must introduce an
// explicitly reviewed migration, not change this DDL/checksum in place.
var schemaV1 = []schemaObject{
	{"meta", `CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL) STRICT`},
	{"schema_migrations", `CREATE TABLE schema_migrations (
version INTEGER PRIMARY KEY, checksum TEXT NOT NULL CHECK(length(checksum)=64),
state TEXT NOT NULL CHECK(state='applied'), applied_at TEXT NOT NULL) STRICT`},
	{"users", `CREATE TABLE users (
id TEXT PRIMARY KEY CHECK(length(id)=36), username TEXT NOT NULL UNIQUE
CHECK(length(username) BETWEEN 1 AND 128 AND username NOT GLOB '*[^a-z0-9._-]*'),
display_name TEXT NOT NULL CHECK(length(display_name)<=256),
state TEXT NOT NULL CHECK(state IN ('PRE_AUTH','PENDING_ACTIVATION','ACTIVE','DISABLED','DELETED')),
auth_epoch INTEGER NOT NULL CHECK(auth_epoch>=1), created_at TEXT NOT NULL, updated_at TEXT NOT NULL) STRICT`},
	{"roles", `CREATE TABLE roles (
id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE CHECK(length(name) BETWEEN 1 AND 128),
builtin INTEGER NOT NULL CHECK(builtin IN (0,1)), created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
CHECK((builtin=1 AND id='control.admin' AND name='control.admin') OR
(builtin=0 AND id!='control.admin' AND name!='control.admin'))) STRICT`},
	{"user_roles", `CREATE TABLE user_roles (
user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
role_id TEXT NOT NULL REFERENCES roles(id) ON DELETE RESTRICT,
PRIMARY KEY(user_id,role_id)) STRICT`},
	{"role_permissions", `CREATE TABLE role_permissions (
role_id TEXT NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
service TEXT NOT NULL CHECK(length(service) BETWEEN 1 AND 128 AND service!='control' AND service NOT LIKE 'control.%'),
action TEXT NOT NULL CHECK(length(action) BETWEEN 1 AND 128),
resource TEXT NOT NULL CHECK(length(resource) BETWEEN 1 AND 512),
PRIMARY KEY(role_id,service,action,resource)) STRICT`},
	{"audit_events", `CREATE TABLE audit_events (
sequence INTEGER PRIMARY KEY AUTOINCREMENT,
actor_uid INTEGER NOT NULL CHECK(actor_uid BETWEEN 0 AND 4294967295),
action TEXT NOT NULL, target_id TEXT NOT NULL, created_at TEXT NOT NULL) STRICT`},
	{"user_roles_by_role", `CREATE INDEX user_roles_by_role ON user_roles(role_id,user_id)`},
	{"immutable_admin_update", `CREATE TRIGGER immutable_admin_update BEFORE UPDATE ON roles
WHEN OLD.builtin=1 BEGIN SELECT RAISE(ABORT,'immutable built-in role'); END`},
	{"immutable_admin_delete", `CREATE TRIGGER immutable_admin_delete BEFORE DELETE ON roles
WHEN OLD.builtin=1 BEGIN SELECT RAISE(ABORT,'immutable built-in role'); END`},
	{"no_admin_permissions_insert", `CREATE TRIGGER no_admin_permissions_insert BEFORE INSERT ON role_permissions
WHEN NEW.role_id='control.admin' BEGIN SELECT RAISE(ABORT,'control role has no application permissions'); END`},
	{"no_admin_permissions_update", `CREATE TRIGGER no_admin_permissions_update BEFORE UPDATE ON role_permissions
WHEN NEW.role_id='control.admin' OR OLD.role_id='control.admin'
BEGIN SELECT RAISE(ABORT,'control role has no application permissions'); END`},
}

// Version 2 adds the identity objects. Secrets are never
// stored: invitations, ceremonies and sessions keep only a SHA-256 hash of a
// 256-bit random value. Absence of a role_activation row means the role
// requires independent activation, the safe default.
var schemaV2 = []schemaObject{
	{"role_activation", `CREATE TABLE role_activation (
role_id TEXT PRIMARY KEY REFERENCES roles(id) ON DELETE CASCADE,
mode TEXT NOT NULL CHECK(mode='automatic'),
CHECK(role_id!='control.admin')) STRICT`},
	{"invitations", `CREATE TABLE invitations (
id TEXT PRIMARY KEY CHECK(length(id)=36),
user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
secret_hash TEXT NOT NULL UNIQUE CHECK(length(secret_hash)=64),
state TEXT NOT NULL CHECK(state IN ('PENDING','CONSUMED','REVOKED','SUPERSEDED')),
created_at TEXT NOT NULL, expires_at TEXT NOT NULL, updated_at TEXT NOT NULL) STRICT`},
	{"invitations_one_pending", `CREATE UNIQUE INDEX invitations_one_pending ON invitations(user_id) WHERE state='PENDING'`},
	{"webauthn_credentials", `CREATE TABLE webauthn_credentials (
id BLOB PRIMARY KEY CHECK(length(id) BETWEEN 1 AND 1023),
user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
name TEXT NOT NULL CHECK(length(name) BETWEEN 1 AND 128),
public_key BLOB NOT NULL CHECK(length(public_key) BETWEEN 1 AND 2048),
attestation_type TEXT NOT NULL CHECK(length(attestation_type)<=64),
aaguid BLOB NOT NULL CHECK(length(aaguid)=16),
sign_count INTEGER NOT NULL CHECK(sign_count BETWEEN 0 AND 4294967295),
transports TEXT NOT NULL CHECK(length(transports)<=256),
backup_eligible INTEGER NOT NULL CHECK(backup_eligible IN (0,1)),
backup_state INTEGER NOT NULL CHECK(backup_state IN (0,1)),
state TEXT NOT NULL CHECK(state IN ('ACTIVE','REVOKED')),
created_at TEXT NOT NULL, last_used_at TEXT, updated_at TEXT NOT NULL) STRICT`},
	{"webauthn_credentials_by_user", `CREATE INDEX webauthn_credentials_by_user ON webauthn_credentials(user_id,state)`},
	{"sessions", `CREATE TABLE sessions (
id_hash TEXT PRIMARY KEY CHECK(length(id_hash)=64),
user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
credential_id BLOB NOT NULL REFERENCES webauthn_credentials(id) ON DELETE CASCADE,
auth_epoch INTEGER NOT NULL CHECK(auth_epoch>=1),
generation TEXT NOT NULL CHECK(length(generation)=36),
created_at TEXT NOT NULL, auth_time TEXT NOT NULL, last_seen_at TEXT NOT NULL,
expires_at TEXT NOT NULL) STRICT`},
	{"sessions_by_user", `CREATE INDEX sessions_by_user ON sessions(user_id)`},
	{"sessions_by_credential", `CREATE INDEX sessions_by_credential ON sessions(credential_id)`},
	{"ceremonies", `CREATE TABLE ceremonies (
id_hash TEXT PRIMARY KEY CHECK(length(id_hash)=64),
kind TEXT NOT NULL CHECK(kind IN ('enroll','login','add_key','reauth')),
user_id TEXT REFERENCES users(id) ON DELETE CASCADE,
invitation_id TEXT REFERENCES invitations(id) ON DELETE CASCADE,
session_hash TEXT REFERENCES sessions(id_hash) ON DELETE CASCADE,
data BLOB NOT NULL CHECK(length(data) BETWEEN 1 AND 65536),
created_at TEXT NOT NULL, expires_at TEXT NOT NULL,
CHECK((kind='enroll' AND user_id IS NOT NULL AND invitation_id IS NOT NULL AND session_hash IS NULL) OR
(kind='login' AND user_id IS NULL AND invitation_id IS NULL AND session_hash IS NULL) OR
(kind IN ('add_key','reauth') AND user_id IS NOT NULL AND invitation_id IS NULL AND session_hash IS NOT NULL))) STRICT`},
}

// Version 3 adds machine credentials. Tokens: a public lookup ID,
// the SHA-256 of a 256-bit secret, an optional previous hash valid until a
// short explicit rotation deadline, and a frozen scope of exact triples
// limited to the token's audience. Client certificates: the SHA-256 of the
// registered leaf (DER), its expiry and a frozen scope; never a private key.
// Webhooks: provider adapter, exact method/path, and either the hash of a
// header secret or an HMAC secret sealed with a key kept outside the database.
var schemaV3 = []schemaObject{
	{"machine_tokens", `CREATE TABLE machine_tokens (
id TEXT PRIMARY KEY CHECK(length(id)=36),
user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
name TEXT NOT NULL CHECK(length(name) BETWEEN 1 AND 128),
audience TEXT NOT NULL CHECK(length(audience) BETWEEN 1 AND 128 AND audience!='control' AND audience NOT LIKE 'control.%'),
public_id TEXT NOT NULL UNIQUE CHECK(length(public_id)=22),
secret_hash TEXT NOT NULL UNIQUE CHECK(length(secret_hash)=64),
previous_hash TEXT UNIQUE CHECK(previous_hash IS NULL OR length(previous_hash)=64),
previous_until TEXT,
state TEXT NOT NULL CHECK(state IN ('ACTIVE','REVOKED')),
created_at TEXT NOT NULL, expires_at TEXT NOT NULL, last_used_at TEXT, updated_at TEXT NOT NULL,
CHECK((previous_hash IS NULL) = (previous_until IS NULL))) STRICT`},
	{"machine_tokens_by_user", `CREATE INDEX machine_tokens_by_user ON machine_tokens(user_id)`},
	{"machine_token_scopes", `CREATE TABLE machine_token_scopes (
token_id TEXT NOT NULL REFERENCES machine_tokens(id) ON DELETE CASCADE,
service TEXT NOT NULL, action TEXT NOT NULL, resource TEXT NOT NULL,
PRIMARY KEY(token_id,service,action,resource)) STRICT`},
	{"client_certificates", `CREATE TABLE client_certificates (
id TEXT PRIMARY KEY CHECK(length(id)=36),
user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
name TEXT NOT NULL CHECK(length(name) BETWEEN 1 AND 128),
audience TEXT NOT NULL CHECK(length(audience) BETWEEN 1 AND 128 AND audience!='control' AND audience NOT LIKE 'control.%'),
fingerprint TEXT NOT NULL UNIQUE CHECK(length(fingerprint)=64),
subject TEXT NOT NULL CHECK(length(subject)<=512),
state TEXT NOT NULL CHECK(state IN ('ACTIVE','REVOKED')),
created_at TEXT NOT NULL, expires_at TEXT NOT NULL, last_used_at TEXT, updated_at TEXT NOT NULL) STRICT`},
	{"client_certificates_by_user", `CREATE INDEX client_certificates_by_user ON client_certificates(user_id)`},
	{"client_certificate_scopes", `CREATE TABLE client_certificate_scopes (
certificate_id TEXT NOT NULL REFERENCES client_certificates(id) ON DELETE CASCADE,
service TEXT NOT NULL, action TEXT NOT NULL, resource TEXT NOT NULL,
PRIMARY KEY(certificate_id,service,action,resource)) STRICT`},
	{"webhooks", `CREATE TABLE webhooks (
id TEXT PRIMARY KEY CHECK(length(id)=36),
user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
name TEXT NOT NULL CHECK(length(name) BETWEEN 1 AND 128),
audience TEXT NOT NULL CHECK(length(audience) BETWEEN 1 AND 128 AND audience!='control' AND audience NOT LIKE 'control.%'),
provider TEXT NOT NULL CHECK(provider IN ('gitlab-token','github-hmac')),
method TEXT NOT NULL CHECK(method IN ('POST','PUT')),
path TEXT NOT NULL CHECK(length(path) BETWEEN 1 AND 512 AND substr(path,1,1)='/'),
secret_hash TEXT UNIQUE CHECK(secret_hash IS NULL OR length(secret_hash)=64),
sealed_secret BLOB CHECK(sealed_secret IS NULL OR length(sealed_secret) BETWEEN 28 AND 512),
state TEXT NOT NULL CHECK(state IN ('ACTIVE','REVOKED')),
created_at TEXT NOT NULL, last_used_at TEXT, updated_at TEXT NOT NULL,
CHECK((provider='gitlab-token' AND secret_hash IS NOT NULL AND sealed_secret IS NULL) OR
(provider='github-hmac' AND secret_hash IS NULL AND sealed_secret IS NOT NULL))) STRICT`},
	{"webhooks_one_hmac_route", `CREATE UNIQUE INDEX webhooks_one_hmac_route ON webhooks(audience,method,path) WHERE provider='github-hmac' AND state='ACTIVE'`},
	{"webhooks_by_user", `CREATE INDEX webhooks_by_user ON webhooks(user_id)`},
}

// schemaV4 links renewed session tokens to their first token: a
// renewal rotates the secret but keeps the lineage, so open flows and logout
// follow the session rather than one token value.
var schemaV4 = []schemaObject{
	{"session_lineages", `CREATE TABLE session_lineages (
id_hash TEXT PRIMARY KEY REFERENCES sessions(id_hash) ON DELETE CASCADE,
lineage TEXT NOT NULL CHECK(length(lineage)=64)) STRICT`},
	{"session_lineages_by_lineage", `CREATE INDEX session_lineages_by_lineage ON session_lineages(lineage)`},
}

// schemaV5 adds native-client enrollment grants: a single-use,
// two-minute authorization code bound to a PKCE S256 challenge and to the
// certificate issued at approval. Only the SHA-256 of the code is stored; the
// certificate and its chain are public material handed out once at redemption.
var schemaV5 = []schemaObject{
	{"connect_grants", `CREATE TABLE connect_grants (
code_hash TEXT PRIMARY KEY CHECK(length(code_hash)=64),
certificate_id TEXT NOT NULL UNIQUE REFERENCES client_certificates(id) ON DELETE CASCADE,
code_challenge TEXT NOT NULL CHECK(length(code_challenge)=43),
certificate_pem TEXT NOT NULL CHECK(length(certificate_pem) BETWEEN 1 AND 32768),
chain_pem TEXT NOT NULL CHECK(length(chain_pem) BETWEEN 1 AND 65536),
created_at TEXT NOT NULL, expires_at TEXT NOT NULL, consumed_at TEXT) STRICT`},
	{"connect_grants_by_expiry", `CREATE INDEX connect_grants_by_expiry ON connect_grants(expires_at)`},
}

func migrationChecksum(m migration) string {
	h := sha256.New()
	for _, object := range m.objects {
		fmt.Fprintf(h, "%s\x00%s\x00", object.name, object.ddl)
	}
	return fmt.Sprintf("%x", h.Sum(nil))
}

type querier interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

type executor interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

// applyMigrations runs every step after `from` inside the caller's transaction
// and records each one; the caller validates the resulting complete DDL.
func applyMigrations(ctx context.Context, tx executor, from int) error {
	now := timestamp()
	for _, m := range migrations[from:] {
		for _, object := range m.objects {
			if _, err := tx.ExecContext(ctx, object.ddl); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO schema_migrations(version,checksum,state,applied_at) VALUES (?,?, 'applied',?)", m.version, migrationChecksum(m), now); err != nil {
			return err
		}
	}
	_, err := tx.ExecContext(ctx, fmt.Sprintf("PRAGMA user_version=%d", SchemaVersion))
	return err
}

func createSchema(ctx context.Context, db *sql.DB) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := applyMigrations(ctx, tx, 0); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, fmt.Sprintf("PRAGMA application_id=%d", applicationID)); err != nil {
		return err
	}
	generation, err := newID()
	if err != nil {
		return err
	}
	now := timestamp()
	if _, err := tx.ExecContext(ctx, "INSERT INTO meta(key,value) VALUES ('generation',?),('bootstrapped','0')", generation); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO roles(id,name,builtin,created_at,updated_at) VALUES (?,?,1,?,?)", AdminRoleID, AdminRoleID, now, now); err != nil {
		return err
	}
	if err := appendAudit(ctx, tx, Actor{UID: uint32(os.Geteuid())}, "state.initialized", generation); err != nil {
		return err
	}
	return tx.Commit()
}

// validateSchema accepts only the current schema version.
func validateSchema(ctx context.Context, q querier) error {
	return validateSchemaAt(ctx, q, SchemaVersion)
}

// knownSchemaVersion returns the version of a database whose complete DDL and
// migration history match a known released version. Unknown, future, partial
// or altered schemas fail with ErrSchema.
func knownSchemaVersion(ctx context.Context, q querier) (int, error) {
	var version int
	if err := q.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil || version < 1 || version > SchemaVersion {
		return 0, ErrSchema
	}
	if err := validateSchemaAt(ctx, q, version); err != nil {
		return 0, err
	}
	return version, nil
}

func validateSchemaAt(ctx context.Context, q querier, version int) error {
	if version < 1 || version > len(migrations) {
		return ErrSchema
	}
	var app, actual int
	if err := q.QueryRowContext(ctx, "PRAGMA application_id").Scan(&app); err != nil || app != applicationID {
		return ErrSchema
	}
	if err := q.QueryRowContext(ctx, "PRAGMA user_version").Scan(&actual); err != nil || actual != version {
		return ErrSchema
	}
	var count int
	if err := q.QueryRowContext(ctx, "SELECT count(*) FROM schema_migrations").Scan(&count); err != nil || count != version {
		return ErrSchema
	}
	history, err := q.QueryContext(ctx, "SELECT version,checksum,state FROM schema_migrations ORDER BY version")
	if err != nil {
		return ErrSchema
	}
	defer history.Close()
	for index := 0; history.Next(); index++ {
		var applied int
		var checksum, state string
		if err := history.Scan(&applied, &checksum, &state); err != nil || index >= version {
			return ErrSchema
		}
		if applied != migrations[index].version || checksum != migrationChecksum(migrations[index]) || state != "applied" {
			return ErrSchema
		}
	}
	if history.Err() != nil {
		return ErrSchema
	}
	// Also detect unknown, missing or changed actual DDL; a matching migration
	// row by itself does not establish that constraints still exist.
	expected := make(map[string]string)
	for _, m := range migrations[:version] {
		for _, object := range m.objects {
			expected[object.name] = strings.Join(strings.Fields(object.ddl), " ")
		}
	}
	rows, err := q.QueryContext(ctx, "SELECT name,sql FROM sqlite_schema WHERE name NOT GLOB 'sqlite_*'")
	if err != nil {
		return ErrSchema
	}
	defer rows.Close()
	for rows.Next() {
		var name, ddl string
		if err := rows.Scan(&name, &ddl); err != nil {
			return ErrSchema
		}
		wanted, exists := expected[name]
		if !exists || wanted != strings.Join(strings.Fields(ddl), " ") {
			return ErrSchema
		}
		delete(expected, name)
	}
	if rows.Err() != nil || len(expected) != 0 {
		return ErrSchema
	}
	return nil
}

func integrityCheck(ctx context.Context, q querier) error {
	var result string
	if err := q.QueryRowContext(ctx, "PRAGMA integrity_check").Scan(&result); err != nil || result != "ok" {
		return ErrIntegrity
	}
	rows, err := q.QueryContext(ctx, "PRAGMA foreign_key_check")
	if err != nil {
		return ErrIntegrity
	}
	defer rows.Close()
	if rows.Next() || rows.Err() != nil {
		return ErrIntegrity
	}
	return nil
}

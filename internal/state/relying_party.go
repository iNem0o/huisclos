package state

import (
	"context"
	"database/sql"
	"errors"
	"os"
)

// ErrRelyingPartyMismatch means the configured WebAuthn RP ID differs from the
// one this state was bound to. Passkeys are cryptographically scoped to the
// RP ID: silently accepting another domain would strand every credential.
var ErrRelyingPartyMismatch = errors.New("configured rp_id differs from the relying party bound to this state")

// BindRelyingParty pins the WebAuthn RP ID on first use and verifies it on
// every later start. The binding travels with backups, so restoring a state
// onto an instance serving another domain is refused at start, not later.
func (s *Store) BindRelyingParty(ctx context.Context, rpID string) error {
	if rpID == "" || len(rpID) > 253 {
		return ErrInvalid
	}
	return s.transaction(ctx, func(tx *sql.Tx) error {
		var bound string
		err := tx.QueryRowContext(ctx, "SELECT value FROM meta WHERE key='rp_id'").Scan(&bound)
		switch {
		case err == nil && bound == rpID:
			return nil
		case err == nil:
			return ErrRelyingPartyMismatch
		case !errors.Is(err, sql.ErrNoRows):
			return err
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO meta(key,value) VALUES ('rp_id',?)", rpID); err != nil {
			return err
		}
		return appendAudit(ctx, tx, Actor{UID: uint32(os.Geteuid())}, "relying_party.bound", rpID)
	})
}

func boundRelyingParty(ctx context.Context, q querier) (string, error) {
	var bound string
	err := q.QueryRowContext(ctx, "SELECT value FROM meta WHERE key='rp_id'").Scan(&bound)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return bound, err
}

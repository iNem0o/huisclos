package state

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const testVerifier = "verifier-0123456789-abcdefghijklmnopqrstuvwxyz-ABCDEFGHIJ"

func approveFixture(t *testing.T, s *Store, userID string) (CertificateInfo, string, []byte) {
	t.Helper()
	certificatePEM, der := testCertificate(t, nil)
	info, code, err := s.ApproveConnect(context.Background(), testActor, userID, ConnectApproval{
		Certificate:   CertificateInput{Name: "laptop", Audience: "demo", Scope: []Permission{readDocs}, PEM: certificatePEM},
		ChainPEM:      certificatePEM, // any non-empty public chain: the store keeps it verbatim
		CodeChallenge: S256Challenge(testVerifier),
	})
	if err != nil || !ValidSecret(code) {
		t.Fatalf("approve: %v", err)
	}
	return info, code, der
}

func TestConnectGrantIsRedeemedOnceWithItsVerifier(t *testing.T) {
	ctx := context.Background()
	s, u := tokenFixture(t)
	info, code, der := approveFixture(t, s, u.ID)
	if _, err := s.AuthorizeCertificate(ctx, der, readDocs); err != nil {
		t.Fatalf("approved certificate is not registered: %v", err)
	}
	redeemed, err := s.RedeemConnect(ctx, testActor, code, testVerifier)
	if err != nil || redeemed.Certificate.ID != info.ID || !strings.Contains(redeemed.LeafPEM, "BEGIN CERTIFICATE") || redeemed.ChainPEM == "" {
		t.Fatalf("redeem: %+v %v", redeemed, err)
	}
	if _, err := s.RedeemConnect(ctx, testActor, code, testVerifier); !errors.Is(err, ErrGrantInvalid) {
		t.Fatalf("replayed grant: %v", err)
	}
	identity, err := s.IdentifyCertificate(ctx, der)
	if err != nil || identity.CertificateID != info.ID || identity.UserID != u.ID || identity.Username != u.Username || identity.Name != "laptop" {
		t.Fatalf("identify: %+v %v", identity, err)
	}
	if err := s.RevokeCertificate(ctx, testActor, u.ID, info.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.IdentifyCertificate(ctx, der); !errors.Is(err, ErrNotFound) {
		t.Fatalf("revoked certificate identified: %v", err)
	}
}

func TestConnectGrantRefusals(t *testing.T) {
	ctx := context.Background()
	s, u := tokenFixture(t)

	// Wrong verifier: refused, and the grant is burned for the right one too.
	_, code, _ := approveFixture(t, s, u.ID)
	if _, err := s.RedeemConnect(ctx, testActor, code, strings.Repeat("x", 43)); !errors.Is(err, ErrGrantInvalid) {
		t.Fatalf("wrong verifier: %v", err)
	}
	if _, err := s.RedeemConnect(ctx, testActor, code, testVerifier); !errors.Is(err, ErrGrantInvalid) {
		t.Fatalf("grant survived a wrong verifier: %v", err)
	}

	// Expired grant.
	_, code, _ = approveFixture(t, s, u.ID)
	if _, err := s.db.Exec("UPDATE connect_grants SET expires_at=? WHERE code_hash=?", formatFixed(time.Now().Add(-time.Second)), HashSecret(code)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RedeemConnect(ctx, testActor, code, testVerifier); !errors.Is(err, ErrGrantInvalid) {
		t.Fatalf("expired grant: %v", err)
	}

	// Certificate revoked before redemption.
	info, code, _ := approveFixture(t, s, u.ID)
	if err := s.RevokeCertificate(ctx, testActor, u.ID, info.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RedeemConnect(ctx, testActor, code, testVerifier); !errors.Is(err, ErrGrantInvalid) {
		t.Fatalf("grant of a revoked certificate: %v", err)
	}

	// Malformed inputs never reach SQL.
	for _, c := range [][2]string{{"short", testVerifier}, {code, "short"}, {code, strings.Repeat("a", 129)}, {code, strings.Repeat("é", 43)}} {
		if _, err := s.RedeemConnect(ctx, testActor, c[0], c[1]); !errors.Is(err, ErrGrantInvalid) {
			t.Fatalf("malformed input %q accepted: %v", c, err)
		}
	}

	// Scope beyond the owner's rights: nothing registered, no grant.
	certificatePEM, der := testCertificate(t, nil)
	if _, _, err := s.ApproveConnect(ctx, testActor, u.ID, ConnectApproval{
		Certificate: CertificateInput{Name: "x", Audience: "demo", Scope: []Permission{{Service: "demo", Action: "delete", Resource: "/documents"}}, PEM: certificatePEM},
		ChainPEM:    certificatePEM, CodeChallenge: S256Challenge(testVerifier),
	}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("approval beyond rights: %v", err)
	}
	if _, err := s.AuthorizeCertificate(ctx, der, readDocs); !errors.Is(err, ErrNotFound) {
		t.Fatalf("refused approval registered a certificate: %v", err)
	}
	if _, _, err := s.ApproveConnect(ctx, testActor, u.ID, ConnectApproval{
		Certificate: CertificateInput{Name: "x", Audience: "demo", Scope: []Permission{readDocs}, PEM: certificatePEM},
		ChainPEM:    certificatePEM, CodeChallenge: "not-a-challenge",
	}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("invalid challenge: %v", err)
	}
}

func TestConcurrentRedemptionsHaveOneWinner(t *testing.T) {
	ctx := context.Background()
	s, u := tokenFixture(t)
	_, code, _ := approveFixture(t, s, u.ID)
	const attempts = 16
	var wg sync.WaitGroup
	results := make(chan error, attempts)
	for range attempts {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := s.RedeemConnect(ctx, testActor, code, testVerifier)
			results <- err
		}()
	}
	wg.Wait()
	close(results)
	won := 0
	for err := range results {
		switch {
		case err == nil:
			won++
		case !errors.Is(err, ErrGrantInvalid):
			t.Fatalf("unexpected redemption error: %v", err)
		}
	}
	if won != 1 {
		t.Fatalf("%d redemptions succeeded, want exactly 1", won)
	}
}

// The code and the verifier are never stored, in a row, the audit trail or
// the database files.
func TestConnectSecretsNeverReachTheDatabase(t *testing.T) {
	ctx := context.Background()
	s, u := tokenFixture(t)
	_, code, _ := approveFixture(t, s, u.ID)
	if _, err := s.RedeemConnect(ctx, testActor, code, testVerifier); err != nil {
		t.Fatal(err)
	}
	events, err := s.Audit(ctx, 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	var approved, redeemed bool
	for _, e := range events {
		approved = approved || e.Action == "connect.approved"
		redeemed = redeemed || e.Action == "connect.redeemed"
		if strings.Contains(e.TargetID, code) || strings.Contains(e.TargetID, testVerifier) {
			t.Fatalf("audit event %s carries a secret", e.Action)
		}
	}
	if !approved || !redeemed {
		t.Fatalf("missing connect audit events: %+v", events)
	}
	if _, err := s.db.Exec("PRAGMA wal_checkpoint(TRUNCATE)"); err != nil {
		t.Fatal(err)
	}
	for _, suffix := range []string{"", "-wal"} {
		data, err := os.ReadFile(s.path + suffix)
		if err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		if strings.Contains(string(data), code) || strings.Contains(string(data), testVerifier) {
			t.Fatalf("database file%s contains a connect secret", suffix)
		}
	}
}

func TestRestoreDropsPendingConnectGrants(t *testing.T) {
	ctx := context.Background()
	s, u := tokenFixture(t)
	approveFixture(t, s, u.ID)
	backup, err := s.Backup(ctx, testActor)
	if err != nil {
		t.Fatal(err)
	}
	source := filepath.Join(filepath.Dir(s.path), "backups", backup.ID+".sqlite")
	s.Close()
	destination := filepath.Join(privateTempDir(t), "state", "restored.sqlite")
	if err := Restore(ctx, source, destination); err != nil {
		t.Fatal(err)
	}
	restored, err := Open(destination)
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	var grants int
	if err := restored.db.QueryRow("SELECT count(*) FROM connect_grants").Scan(&grants); err != nil || grants != 0 {
		t.Fatalf("connect grants survived a restore: %d %v", grants, err)
	}
}

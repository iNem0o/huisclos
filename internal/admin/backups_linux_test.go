package admin

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestUnixAPIBackupInventoryReconcileAndVerifiedExport(t *testing.T) {
	f := startFixture(t)
	ctx := context.Background()
	status, body := request(t, f, http.MethodPost, "/v1/admin/backups", "{}", nil)
	requireStatus(t, status, http.StatusCreated, body)
	created := object[struct {
		ID     string `json:"id"`
		SHA256 string `json:"sha256"`
	}](t, body)
	status, body = request(t, f, http.MethodGet, "/v1/admin/backups", "", nil)
	requireStatus(t, status, http.StatusOK, body)
	if !strings.Contains(string(body), `"state":"complete"`) || !strings.Contains(string(body), created.ID) {
		t.Fatalf("inventory: %s", body)
	}
	status, body = request(t, f, http.MethodPost, "/v1/admin/backups/reconcile", `{"apply":false}`, nil)
	requireStatus(t, status, http.StatusOK, body)
	status, body = request(t, f, http.MethodPost, "/v1/admin/backups/prune", `{"keep":0,"older_than_days":30}`, nil)
	requireStatus(t, status, http.StatusBadRequest, body)

	client, err := NewClient(f.socket)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	destination := filepath.Join(t.TempDir(), "export.sqlite")
	sum, size, err := client.Download(ctx, "/v1/admin/backups/"+created.ID+"/content", destination)
	if err != nil || sum != created.SHA256 || size == 0 {
		t.Fatalf("export: %s %d %v", sum, size, err)
	}
	data, err := os.ReadFile(destination)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(data)
	if hex.EncodeToString(digest[:]) != created.SHA256 {
		t.Fatal("exported bytes differ from the backup")
	}
	if info, _ := os.Stat(destination); info.Mode().Perm() != 0o600 {
		t.Fatalf("export mode %v", info.Mode().Perm())
	}
	if _, _, err := client.Download(ctx, "/v1/admin/backups/"+created.ID+"/content", destination); err == nil {
		t.Fatal("an existing export was overwritten")
	}
	var remote *RemoteError
	if _, _, err := client.Download(ctx, "/v1/admin/backups/00000000-0000-4000-8000-000000000000/content", destination+".2"); !errors.As(err, &remote) || remote.Status != http.StatusNotFound {
		t.Fatalf("unknown backup: %v", err)
	}
	if _, err := os.Stat(destination + ".2"); !os.IsNotExist(err) {
		t.Fatal("a failed export left a file")
	}
}

//go:build browser

package browser

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/webauthn"
	"github.com/chromedp/chromedp"
)

// Recovery journeys played end to end in the real portal with
// virtual authenticators: E2 (lost phone, self-service then operator reset)
// and E3 (recovery of the last administrator). What stays human is the
// out-of-band identity check of the operator and real devices (E1).

// accessctlFails runs the CLI, expects a refusal and returns its error code.
func (h *harness) accessctlFails(args ...string) string {
	h.t.Helper()
	output, err := exec.Command(h.ctl[0], append(h.ctl[1:], args...)...).Output()
	var exit *exec.ExitError
	if err == nil || !errors.As(err, &exit) {
		h.t.Fatalf("accessctl %v succeeded or did not run: %v %.200s", args, err, output)
	}
	var refusal struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if json.Unmarshal(exit.Stderr, &refusal) != nil || refusal.Error.Code == "" {
		h.t.Fatalf("accessctl %v: refusal without an error code", args)
	}
	return refusal.Error.Code
}

// credentialStates maps passkey names to their state, as the operator sees them.
func (h *harness) credentialStates(userID string) map[string]string {
	h.t.Helper()
	states := map[string]string{}
	for _, item := range h.accessctl("users", "credentials", "--id", userID)["items"].([]any) {
		credential := item.(map[string]any)
		states[credential["name"].(string)] = credential["state"].(string)
	}
	return states
}

func (h *harness) waitState(userID, want string) {
	h.t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for {
		got := h.accessctl("users", "get", "--id", userID)["state"]
		if got == want {
			return
		}
		if time.Now().After(deadline) {
			h.t.Fatalf("account state %v, want %s", got, want)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// auditOf returns the audit actions about one target, oldest first, with the
// actor of each one.
func (h *harness) auditOf(target string) (actions, actors []string) {
	h.t.Helper()
	after := ""
	for {
		args := []string{"audit", "list", "--limit", "200"}
		if after != "" {
			args = append(args, "--after", after)
		}
		page := h.accessctl(args...)
		for _, item := range page["items"].([]any) {
			event := item.(map[string]any)
			if event["target_id"] == target {
				actions = append(actions, event["action"].(string))
				actors = append(actors, event["actor"].(string))
			}
		}
		next, ok := page["next_after"].(float64)
		if !ok || next == 0 {
			return actions, actors
		}
		after = strconv.FormatUint(uint64(next), 10)
	}
}

// inOrder reports whether want appears in got as an ordered subsequence.
func inOrder(got, want []string) bool {
	for _, action := range got {
		if len(want) > 0 && action == want[0] {
			want = want[1:]
		}
	}
	return len(want) == 0
}

func enroll(t *testing.T, ctx context.Context, link string) {
	t.Helper()
	navigate(t, ctx, link)
	waitFor(t, ctx, `document.readyState === "complete" && location.hash === ""`, "the secret to leave the address bar")
	click(t, ctx, "#enroll")
	waitFor(t, ctx, `location.pathname === "/_huisclos/login" || document.getElementById("status").textContent.startsWith("Passkey enregistrée")`, "enrollment to finish")
}

func signIn(t *testing.T, ctx context.Context, origin string) {
	t.Helper()
	navigate(t, ctx, origin+"/_huisclos/login")
	click(t, ctx, "#login")
	waitFor(t, ctx, `location.pathname === "/"`, "sign-in to complete")
	navigate(t, ctx, origin+"/_huisclos/account")
	waitFor(t, ctx, `document.getElementById("who").textContent !== ""`, "the account page of the signed-in user")
}

func signedIn(t *testing.T, ctx context.Context, origin string) {
	t.Helper()
	navigate(t, ctx, origin+"/documents")
	waitFor(t, ctx, `document.body.innerText.includes("X-Huisclos-User-Id")`, "the protected page to answer")
}

func signInRefused(t *testing.T, ctx context.Context, origin string) {
	t.Helper()
	navigate(t, ctx, origin+"/_huisclos/login")
	click(t, ctx, "#login")
	waitFor(t, ctx, `document.getElementById("status").classList.contains("error") && location.pathname === "/_huisclos/login"`, "the sign-in to be refused")
}

func signInRequired(t *testing.T, ctx context.Context, origin string) {
	t.Helper()
	navigate(t, ctx, origin+"/documents")
	waitFor(t, ctx, `location.pathname === "/_huisclos/login"`, "the protected page to require a new sign-in")
}

// addDevice shows the add-a-phone link on from's account page and creates a
// passkey named name with device's authenticator.
func addDevice(t *testing.T, origin string, from, device context.Context, name string) {
	t.Helper()
	navigate(t, from, origin+"/_huisclos/account")
	waitFor(t, from, `document.querySelectorAll("#keys li").length > 0`, "the account page")
	click(t, from, "#device-begin")
	waitFor(t, from, `!document.getElementById("device").hidden`, "the add-a-phone link")
	link := eval[string](t, from, `document.getElementById("device-link").href`)
	sentinel(link[strings.Index(link, "#")+1:])
	navigate(t, device, link)
	waitFor(t, device, `document.readyState === "complete" && location.hash === ""`, "the device link to leave the address bar")
	if _, err := chromedp.Run(device, chromedp.Evaluate[bool](fmt.Sprintf(`(document.getElementById("name").value = %q) !== ""`, name))); err != nil {
		t.Fatal(err)
	}
	click(t, device, "#add")
	waitFor(t, device, `document.getElementById("status").textContent.startsWith("Passkey ajoutée")`, "the phone passkey to be added")
}

// copyCredentials puts the passkeys of one virtual authenticator into another:
// the same security key used on a second device.
func copyCredentials(t *testing.T, from context.Context, fromID webauthn.AuthenticatorID, to context.Context, toID webauthn.AuthenticatorID) {
	t.Helper()
	stored, err := chromedp.Call(from, webauthn.GetCredentials, webauthn.GetCredentialsParams{AuthenticatorID: fromID})
	if err != nil || len(stored.Credentials) != 1 {
		t.Fatalf("security key credentials: %v", err)
	}
	key := stored.Credentials[0]
	if _, err := chromedp.Call(to, addCredential, addCredentialParams{AuthenticatorID: toID, Credential: copiedCredential{
		CredentialID: key.CredentialID, IsResidentCredential: key.IsResidentCredential, RpID: key.RpID,
		PrivateKey: key.PrivateKey, UserHandle: key.UserHandle, SignCount: key.SignCount,
	}}); err != nil {
		t.Fatalf("security key on a second device: %v", err)
	}
}

// addCredential is WebAuthn.addCredential without the CMTG fields that the
// generated parameters always send and that a CTAP2 authenticator refuses.
var addCredential = cdp.Command[addCredentialParams, struct{}]{Method: webauthn.CommandAddCredential}

type addCredentialParams struct {
	AuthenticatorID webauthn.AuthenticatorID `json:"authenticatorId"`
	Credential      copiedCredential         `json:"credential"`
}

type copiedCredential struct {
	CredentialID         []byte  `json:"credentialId"`
	IsResidentCredential bool    `json:"isResidentCredential"`
	RpID                 string  `json:"rpId"`
	PrivateKey           []byte  `json:"privateKey"`
	UserHandle           []byte  `json:"userHandle,omitempty"`
	SignCount            float64 `json:"signCount"`
}

func readerRole(t *testing.T, h *harness, name string) string {
	t.Helper()
	permissions := tempFile(t, `[{"service":"demo","action":"read","resource":"/documents"}]`)
	role := h.accessctl("roles", "create", "--name", name, "--permissions", permissions)
	h.accessctl("roles", "activation", "--id", role["id"].(string), "--automatic")
	return role["id"].(string)
}

func recoveryHarness(t *testing.T) (*harness, context.Context) {
	t.Helper()
	h := &harness{t: t, origin: env(t, "HUISCLOS_E2E_ORIGIN"),
		ctl: []string{env(t, "HUISCLOS_E2E_ACCESSCTL"), "--socket", env(t, "HUISCLOS_E2E_SOCKET")}}
	parent, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	t.Cleanup(cancel)
	return h, devtools(t, parent)
}

// E2: a user loses the phone holding passkey P and still has a security key S.
func TestLostPhoneRecoveryInARealBrowser(t *testing.T) {
	h, allocator := recoveryHarness(t)
	role := readerRole(t, h, "e2-readers")
	user := h.accessctl("users", "create", "--username", "e2-alice", "--display-name", "Alice Perte")
	userID := user["id"].(string)
	h.accessctl("users", "roles", "--id", userID, "--role", role)
	link := h.accessctl("users", "invite", "--id", userID)["link"].(string)
	sentinel(link[strings.Index(link, "#")+1:])

	// The laptop enrolls the security key S; the phone adds P and signs in.
	laptop, laptopKey := browserWithAuthenticator(t, allocator)
	enroll(t, laptop, link)
	h.waitState(userID, "ACTIVE")
	signIn(t, laptop, h.origin)
	phone := browser(t, allocator)
	addDevice(t, h.origin, laptop, phone, "telephone-perdu")
	signIn(t, phone, h.origin)
	// The same key S, used in NFC on the phone, opens a second phone session.
	phoneWithKey, phoneKey := browserWithAuthenticator(t, allocator)
	copyCredentials(t, laptop, laptopKey, phoneWithKey, phoneKey)
	signIn(t, phoneWithKey, h.origin)

	// A1-A2: from the laptop, the lost phone's passkey is removed.
	navigate(t, laptop, h.origin+"/_huisclos/account")
	waitFor(t, laptop, `document.querySelectorAll("#keys li").length === 2 && !document.getElementById("sessions-close").hidden`, "two passkeys and other sessions")
	accessible(t, laptop, "account-other-sessions")
	click(t, laptop, `button[aria-label="Retirer la passkey telephone-perdu"]`)
	waitFor(t, laptop, `document.getElementById("status").textContent === "Passkey retirée." && document.querySelectorAll("#keys li").length === 1`, "the phone passkey to be removed")
	// A3-A4: the session opened with P is gone and P no longer signs in, but
	// the session opened on the phone with S survives the removal of P.
	signInRequired(t, phone, h.origin)
	signInRefused(t, phone, h.origin)
	signedIn(t, phoneWithKey, h.origin)
	// A6: "sign out my other devices" ends it and keeps the laptop session.
	navigate(t, laptop, h.origin+"/_huisclos/account")
	click(t, laptop, "#sessions-close")
	waitFor(t, laptop, `document.getElementById("sessions-summary").textContent === "Aucune autre session ouverte." && document.getElementById("sessions-close").hidden`, "the other sessions to be closed")
	signInRequired(t, phoneWithKey, h.origin)
	signedIn(t, laptop, h.origin)
	// A5: the operator sees P revoked and the actions audited.
	if states := h.credentialStates(userID); states["telephone-perdu"] != "REVOKED" || len(states) != 2 {
		t.Fatalf("passkeys after the loss: %v", states)
	}

	// Variant B: every means is lost; after an out-of-band identity check
	// (human, not automated), the operator resets the account.
	if reset := h.accessctl("users", "reset", "--id", userID); reset["state"] != "PRE_AUTH" {
		t.Fatalf("reset: %v", reset["state"])
	}
	signInRequired(t, laptop, h.origin)
	signInRefused(t, laptop, h.origin)
	for name, state := range h.credentialStates(userID) {
		if state != "REVOKED" {
			t.Fatalf("passkey %s survived the reset: %s", name, state)
		}
	}
	link = h.accessctl("users", "invite", "--id", userID)["link"].(string)
	sentinel(link[strings.Index(link, "#")+1:])
	replacement := browser(t, allocator)
	enroll(t, replacement, link)
	h.waitState(userID, "ACTIVE")
	signIn(t, replacement, h.origin)
	signInRefused(t, phoneWithKey, h.origin)

	actions, _ := h.auditOf(userID)
	if want := []string{"credential.revoked", "session.others_revoked", "user.reset", "user.enrolled"}; !inOrder(actions, want) {
		t.Fatalf("audit of the lost phone: %v, want in order %v", actions, want)
	}
}

// E3: the only administrator loses both passkeys; the Unix operator resets
// the account, which must again be activated independently.
func TestLastAdministratorRecoveryInARealBrowser(t *testing.T) {
	h, allocator := recoveryHarness(t)
	admin := h.accessctl("bootstrap", "--username", "e3-admin", "--display-name", "Admin Secours")
	adminID := admin["id"].(string)
	link := h.accessctl("users", "invite", "--id", adminID)["link"].(string)
	sentinel(link[strings.Index(link, "#")+1:])

	first := browser(t, allocator)
	enroll(t, first, link)
	h.waitState(adminID, "PENDING_ACTIVATION")
	h.accessctl("users", "activate", "--id", adminID)
	h.waitState(adminID, "ACTIVE")
	signIn(t, first, h.origin)
	navigate(t, first, h.origin+"/_huisclos/account")
	waitFor(t, first, `!document.getElementById("second-means").hidden`, "the one-means alert")
	accessible(t, first, "account-admin-alert")
	second := browser(t, allocator)
	addDevice(t, h.origin, first, second, "cle-secours")
	navigate(t, first, h.origin+"/_huisclos/account")
	waitFor(t, first, `document.querySelectorAll("#keys li").length === 2 && document.getElementById("second-means").hidden`, "two passkeys and no alert")

	// C1: an administrator cannot go below two passkeys in self-service.
	click(t, first, `#keys li button`)
	waitFor(t, first, `document.getElementById("status").classList.contains("error")`, "the removal to be refused")
	if states := h.credentialStates(adminID); len(states) != 2 || slices.ContainsFunc(mapValues(states), func(s string) bool { return s != "ACTIVE" }) {
		t.Fatalf("administrator passkeys after a refused removal: %v", states)
	}
	// While active, the only administrator cannot be disabled.
	if code := h.accessctlFails("users", "disable", "--id", adminID); code != "last_administrator" {
		t.Fatalf("disable the last administrator: %s", code)
	}

	// C3: both passkeys are lost; the Unix operator resets the account,
	// which keeps its role and loses every access.
	reset := h.accessctl("users", "reset", "--id", adminID)
	if reset["state"] != "PRE_AUTH" || !slices.Contains(anyStrings(reset["role_ids"]), "control.admin") {
		t.Fatalf("reset administrator: %v %v", reset["state"], reset["role_ids"])
	}
	signInRequired(t, first, h.origin)
	signInRefused(t, first, h.origin)
	signInRefused(t, second, h.origin)
	// C4-C6: a new enrollment waits for an independent activation.
	link = h.accessctl("users", "invite", "--id", adminID)["link"].(string)
	sentinel(link[strings.Index(link, "#")+1:])
	recovered := browser(t, allocator)
	enroll(t, recovered, link)
	h.waitState(adminID, "PENDING_ACTIVATION")
	h.accessctl("users", "activate", "--id", adminID)
	h.waitState(adminID, "ACTIVE")
	// C7: the alert asks for a second means until one is added.
	signIn(t, recovered, h.origin)
	navigate(t, recovered, h.origin+"/_huisclos/account")
	waitFor(t, recovered, `!document.getElementById("second-means").hidden`, "the one-means alert after recovery")
	addDevice(t, h.origin, recovered, browser(t, allocator), "cle-secours-2")
	navigate(t, recovered, h.origin+"/_huisclos/account")
	waitFor(t, recovered, `document.querySelectorAll("#keys li").length === 2 && document.getElementById("second-means").hidden`, "two passkeys after recovery")
	// C8: still the last administrator.
	if code := h.accessctlFails("users", "disable", "--id", adminID); code != "last_administrator" {
		t.Fatalf("disable the recovered last administrator: %s", code)
	}

	// C9: the whole sequence is audited, operator actions by Unix UID.
	actions, actors := h.auditOf(adminID)
	// Invitations are audited under their own ID, not the account's.
	want := []string{"state.bootstrap", "user.enrolled", "user.activated", "credential.added",
		"user.reset", "user.enrolled", "user.activated", "credential.added"}
	if !inOrder(actions, want) {
		t.Fatalf("audit of the administrator recovery: %v, want in order %v", actions, want)
	}
	operator, web := map[string]bool{}, map[string]bool{}
	for i, action := range actions {
		switch action {
		case "state.bootstrap", "user.reset", "user.activated":
			operator[actors[i]] = true
		case "credential.added":
			web[actors[i]] = true
		}
	}
	if len(operator) != 1 || len(web) != 1 {
		t.Fatalf("operator actors %v, portal actors %v", operator, web)
	}
	for actor := range operator {
		if web[actor] || !strings.HasPrefix(actor, "local:uid:") {
			t.Fatalf("operator actions by %q, want a Unix UID distinct from the portal", actor)
		}
	}
}

func mapValues(m map[string]string) []string {
	values := make([]string, 0, len(m))
	for _, value := range m {
		values = append(values, value)
	}
	return values
}

func anyStrings(value any) []string {
	items, _ := value.([]any)
	result := make([]string, 0, len(items))
	for _, item := range items {
		if text, ok := item.(string); ok {
			result = append(result, text)
		}
	}
	return result
}

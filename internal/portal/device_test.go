package portal

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/iNem0o/huisclos/internal/identity"
	"github.com/iNem0o/huisclos/internal/testauthn"
)

func TestDeviceLinkAddsAPasskeyFromAnotherDevice(t *testing.T) {
	e := newEnv(t)
	u, laptop := e.enrolled("erin")
	session := e.session(laptop)
	begin := e.sessionCall("device/begin", session, "", []byte("{}"))
	if begin.status != http.StatusOK {
		t.Fatalf("device link: %d %s", begin.status, begin.body)
	}
	for _, c := range begin.cookies {
		if c.Name == CeremonyCookie {
			t.Fatal("a device link must not rely on the issuing browser's cookies")
		}
	}
	var link struct {
		Link string   `json:"link"`
		QR   qrMatrix `json:"qr"`
	}
	if err := json.Unmarshal(begin.body, &link); err != nil || !strings.HasPrefix(link.Link, origin+identity.DevicePath+"#") ||
		link.QR.Size < 21 || len(link.QR.Rows) != link.QR.Size || len(link.QR.Rows[0]) != link.QR.Size {
		t.Fatalf("device link payload: %v %s", err, begin.body)
	}
	token := strings.SplitN(link.Link, "#", 2)[1]
	body := func(fields string) []byte { return []byte(`{"token":"` + token + `"` + fields + `}`) }

	// The phone has no session: the link token alone drives the ceremony.
	options := e.do(http.MethodPost, identity.PortalPrefix+"api/device/options", body(""), nil)
	if options.status != http.StatusOK || !strings.Contains(string(options.body), "publicKey") {
		t.Fatalf("options on the phone: %d %s", options.status, options.body)
	}
	phone := testauthn.New(origin)
	response, err := phone.Register(options.body, testauthn.NoFault)
	if err != nil {
		t.Fatal(err)
	}
	finish := e.do(http.MethodPost, identity.PortalPrefix+"api/device/finish", body(`,"name":"téléphone","credential":`+string(response)), nil)
	if finish.status != http.StatusOK {
		t.Fatalf("finish on the phone: %d %s", finish.status, finish.body)
	}
	if status, view := e.accountView(session); status != http.StatusOK || len(view.Credentials) != 2 {
		t.Fatalf("passkey not added to the account: %d %+v", status, view)
	}
	// The new passkey signs in on the phone; the link is spent.
	if token := e.session(phone); token == "" {
		t.Fatal("the phone passkey cannot sign in")
	}
	if r := e.do(http.MethodPost, identity.PortalPrefix+"api/device/options", body(""), nil); r.status != http.StatusNotFound {
		t.Fatalf("a used link was accepted again: %d", r.status)
	}
	_ = u
}

func TestDeviceLinkRequiresFreshAuthAndALiveSession(t *testing.T) {
	e := newEnv(t)
	_, laptop := e.enrolled("frank")
	session := e.session(laptop)
	for name, payload := range map[string]string{"forged": `{"token":"` + strings.Repeat("A", 43) + `"}`, "empty": `{"token":""}`} {
		if r := e.do(http.MethodPost, identity.PortalPrefix+"api/device/options", []byte(payload), nil); r.status != http.StatusNotFound {
			t.Errorf("%s token: %d", name, r.status)
		}
	}
	begin := e.sessionCall("device/begin", session, "", []byte("{}"))
	var link struct {
		Link string `json:"link"`
	}
	_ = json.Unmarshal(begin.body, &link)
	token := strings.SplitN(link.Link, "#", 2)[1]
	options := e.do(http.MethodPost, identity.PortalPrefix+"api/device/options", []byte(`{"token":"`+token+`"}`), nil)
	phone := testauthn.New(origin)
	response, _ := phone.Register(options.body, testauthn.NoFault)
	// Logging out on the laptop voids the pending link.
	if r := e.sessionCall("logout", session, "", []byte("{}")); r.status != http.StatusOK {
		t.Fatalf("logout: %d", r.status)
	}
	finish := e.do(http.MethodPost, identity.PortalPrefix+"api/device/finish", []byte(`{"token":"`+token+`","name":"x","credential":`+string(response)+`}`), nil)
	if finish.status == http.StatusOK {
		t.Fatal("a passkey was added after the issuing session ended")
	}
	// Without a fresh authentication no link is issued.
	stale := e.session(laptop)
	e.svc.freshness = 1
	if r := e.sessionCall("device/begin", stale, "", []byte("{}")); r.status != http.StatusForbidden || errorCode(t, r) != "reauthentication_required" {
		t.Fatalf("link issued without fresh authentication: %d %s", r.status, r.body)
	}
	// Cross-site requests are refused like every portal mutation.
	r := e.do(http.MethodPost, identity.PortalPrefix+"api/device/options", []byte(`{"token":"`+token+`"}`), func(r *http.Request) { r.Header.Set("Origin", "https://evil.invalid") })
	if r.status != http.StatusForbidden {
		t.Fatalf("cross-origin device request: %d", r.status)
	}
}

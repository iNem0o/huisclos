package portal

import (
	"encoding/base64"
	"encoding/json"
	"math/rand/v2"
	"strings"
	"testing"
)

// Every request the portal pages send goes through the same CRS profile as the
// connect flow: WebAuthn ceremonies, tokens, certificates, webhooks and the
// pages themselves, with the session and ceremony cookies. A CRS update that
// blocks one of them locks people out, so each flow is replayed with random
// material of the real sizes.
func TestExampleCRSProfileAcceptsPortalRequests(t *testing.T) {
	t.Parallel()
	inspect := exampleWAF(t)
	random := rand.New(rand.NewChaCha8([32]byte{'p', 'o', 'r', 't', 'a', 'i', 'l'}))
	raw := func(n int) []byte {
		value := make([]byte, n)
		for i := range value {
			value[i] = byte(random.UintN(256))
		}
		return value
	}
	encoded := func(n int) string { return base64.RawURLEncoding.EncodeToString(raw(n)) }
	names := []string{"Clé de sécurité d'Erin", "iPhone (Léa)", "laptop-01", "PC bureau — étage 2", "Erin's \"work\" laptop", "公司笔记本"}
	permission := func(i int) map[string]string {
		return []map[string]string{
			{"service": "demo", "action": "read", "resource": "/documents"},
			{"service": "files", "action": "write", "resource": "/documents/reports/*"},
			{"service": "control", "action": "admin", "resource": "*"},
		}[i%3]
	}
	for i := range 12 {
		name := names[i%len(names)]
		clientData := func(kind string) string {
			data, _ := json.Marshal(map[string]any{"type": kind, "challenge": encoded(32),
				"origin": "https://auth.example.test", "crossOrigin": false})
			return base64.RawURLEncoding.EncodeToString(data)
		}
		id := encoded([]int{16, 32, 64}[i%3])
		credential := func(response map[string]any) map[string]any {
			return map[string]any{"id": id, "rawId": id, "type": "public-key", "authenticatorAttachment": "platform",
				"clientExtensionResults": map[string]any{"credProps": map[string]bool{"rk": true}}, "response": response}
		}
		created := credential(map[string]any{"clientDataJSON": clientData("webauthn.create"),
			"attestationObject": encoded([]int{180, 400, 1200}[i%3]), "authenticatorData": encoded(164), "publicKey": encoded(91),
			"publicKeyAlgorithm": -7, "transports": []string{"internal", "hybrid", "usb"}})
		asserted := credential(map[string]any{"clientDataJSON": clientData("webauthn.get"),
			"authenticatorData": encoded(37), "signature": encoded(71), "userHandle": encoded(16)})
		cookies := map[string]string{"Origin": "https://auth.example.test", "Huisclos-Request": "1", "Sec-Fetch-Site": "same-origin",
			"User-Agent": "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0", "Accept-Language": "fr,en;q=0.5",
			"Cookie": SessionCookie + "=" + encoded(32) + "; " + CeremonyCookie + "=" + encoded(32)}
		for path, value := range map[string]any{
			"enroll/begin": map[string]string{"secret": encoded(32)}, "enroll/finish": map[string]any{"credential": created, "name": name},
			"login/begin": map[string]string{}, "login/finish": map[string]any{"credential": asserted},
			"reauth/finish": map[string]any{"credential": asserted}, "keys/finish": map[string]any{"credential": created, "name": name},
			"keys/revoke": map[string]string{"credential_id": id}, "device/options": map[string]string{"token": encoded(32)},
			"device/finish": map[string]any{"token": encoded(32), "credential": created, "name": name},
			"tokens/create": map[string]any{"name": name, "audience": "demo", "scope": []any{permission(i)}, "ttl_days": 30},
			"tokens/rotate": map[string]any{"id": encoded(16), "grace_seconds": 3600},
			"machines/certificate": map[string]any{"name": name, "audience": "demo", "scope": []any{permission(i)},
				"csr": encoded([]int{250, 420, 700, 1100}[i%4]), "ttl_days": 90},
			"machines/webhook": map[string]string{"name": name, "audience": "demo", "provider": "github", "method": "POST", "path": "/hooks/github"},
			"machines/revoke":  map[string]string{"kind": "certificate", "id": encoded(16)},
		} {
			body, err := json.Marshal(value)
			if err != nil {
				t.Fatal(err)
			}
			if rule := inspect("POST", "/_huisclos/api/"+path, body, cookies); rule != 0 {
				t.Fatalf("CRS rule %d blocked %s: %s", rule, path, body)
			}
		}
		for _, path := range []string{"login", "enroll", "account", "device", "connect", "api/account", "api/machines",
			"assets/webauthn.js", "assets/portal.css", "brand/" + strings.ToLower(encoded(9)) + "/logo.svg"} {
			if rule := inspect("GET", "/_huisclos/"+path, nil, cookies); rule != 0 {
				t.Fatalf("CRS rule %d blocked GET %s", rule, path)
			}
		}
	}
	// The same fields stay protected, the display name included.
	for _, attack := range []string{"<script>alert(1)</script>", "1' UNION SELECT password FROM users--", "; cat /etc/passwd"} {
		body, _ := json.Marshal(map[string]any{"credential": map[string]string{}, "name": attack})
		if inspect("POST", "/_huisclos/api/keys/finish", body, nil) == 0 {
			t.Fatalf("the CRS profile accepted %q as a passkey name", attack)
		}
	}
}

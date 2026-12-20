package identity

import (
	"errors"
	"testing"
	"time"
)

func valid() RelyingParty {
	return RelyingParty{ID: "example.test", DisplayName: "Example", Origins: []string{"https://auth.example.test", "https://example.test:8443"}}
}

func TestRelyingPartyNormalizationAppliesSafeDefaults(t *testing.T) {
	rp, err := valid().Normalized()
	if err != nil {
		t.Fatal(err)
	}
	if rp.InvitationTTL != DefaultInvitationTTL {
		t.Fatalf("default invitation TTL not applied: %s", rp.InvitationTTL)
	}
	if !rp.AllowsOrigin("https://auth.example.test") || rp.AllowsOrigin("https://AUTH.example.test") ||
		rp.AllowsOrigin("https://auth.example.test/") || rp.AllowsOrigin("https://evil.test") {
		t.Fatal("origin comparison is not exact")
	}
	if got := rp.EnrollmentLink("secret"); got != "https://auth.example.test/_huisclos/enroll#secret" {
		t.Fatalf("unexpected enrollment link %q", got)
	}
	local, err := RelyingParty{ID: "localhost", DisplayName: "Local", Origins: []string{"http://localhost:8080"}}.Normalized()
	if err != nil || local.ID != "localhost" {
		t.Fatalf("http://localhost must be accepted for tests: %v", err)
	}
}

func TestRelyingPartyRejectsAmbiguousOrForeignConfiguration(t *testing.T) {
	cases := map[string]func(*RelyingParty){
		"empty id":            func(rp *RelyingParty) { rp.ID = "" },
		"uppercase id":        func(rp *RelyingParty) { rp.ID = "Example.test" },
		"ip id":               func(rp *RelyingParty) { rp.ID = "192.0.2.1" },
		"id with port":        func(rp *RelyingParty) { rp.ID = "example.test:443" },
		"empty display":       func(rp *RelyingParty) { rp.DisplayName = "" },
		"control display":     func(rp *RelyingParty) { rp.DisplayName = "Ex\nample" },
		"no origins":          func(rp *RelyingParty) { rp.Origins = nil },
		"foreign origin":      func(rp *RelyingParty) { rp.Origins = []string{"https://example.test.evil.test"} },
		"suffix trick":        func(rp *RelyingParty) { rp.Origins = []string{"https://notexample.test"} },
		"plain http":          func(rp *RelyingParty) { rp.Origins = []string{"http://example.test"} },
		"origin with path":    func(rp *RelyingParty) { rp.Origins = []string{"https://example.test/"} },
		"origin with query":   func(rp *RelyingParty) { rp.Origins = []string{"https://example.test?x=1"} },
		"origin with user":    func(rp *RelyingParty) { rp.Origins = []string{"https://u@example.test"} },
		"uppercase origin":    func(rp *RelyingParty) { rp.Origins = []string{"https://EXAMPLE.test"} },
		"duplicate origin":    func(rp *RelyingParty) { rp.Origins = []string{"https://example.test", "https://example.test"} },
		"zero padded port":    func(rp *RelyingParty) { rp.Origins = []string{"https://example.test:0443"} },
		"ws scheme":           func(rp *RelyingParty) { rp.Origins = []string{"wss://example.test"} },
		"ttl too short":       func(rp *RelyingParty) { rp.InvitationTTL = time.Minute },
		"ttl too long":        func(rp *RelyingParty) { rp.InvitationTTL = 8 * 24 * time.Hour },
		"localhost on https?": func(rp *RelyingParty) { rp.Origins = []string{"http://localhost"} },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			rp := valid()
			mutate(&rp)
			if _, err := rp.Normalized(); !errors.Is(err, ErrConfig) {
				t.Fatalf("accepted: %+v", rp)
			}
		})
	}
}

func TestEmptyRelyingPartyIsUnconfiguredNotPermissive(t *testing.T) {
	if (RelyingParty{}).Configured() {
		t.Fatal("empty configuration reported as configured")
	}
	if !(RelyingParty{ID: "example.test"}).Configured() {
		t.Fatal("partial configuration must be validated, not ignored")
	}
}

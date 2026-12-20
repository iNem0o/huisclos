// Package portal serves the reserved /_huisclos/ endpoints: embedded pages and
// the JSON API of WebAuthn ceremonies. It is transport code only;
// state transitions live in internal/state and every cryptographic check is
// delegated to go-webauthn. Nothing here trusts a client-supplied identity.
package portal

import (
	"context"
	"crypto/x509"
	"errors"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/iNem0o/huisclos/internal/brand"
	"github.com/iNem0o/huisclos/internal/clientca"
	"github.com/iNem0o/huisclos/internal/identity"
	"github.com/iNem0o/huisclos/internal/state"
)

const (
	CeremonyCookie = "__Host-huisclos-ceremony"
	SessionCookie  = "__Host-huisclos-session"
	CeremonyTTL    = 2 * time.Minute
	// DeviceLinkTTL bounds a "add this phone" QR link: long enough to pick up
	// a phone and scan, short enough to stay a single sitting.
	DeviceLinkTTL = 5 * time.Minute
	maxBodyBytes  = 64 << 10
)

// Service is safe for concurrent use. It borrows the shared Store.
type Service struct {
	rp        identity.RelyingParty
	wa        *webauthn.WebAuthn
	device    *webauthn.WebAuthn // registrations started from a QR link (DeviceLinkTTL)
	store     *state.Store
	freshness time.Duration     // state.FreshAuthentication; shortened only in tests
	sealer    *state.Sealer     // nil: HMAC webhooks cannot be created here
	issuer    CertificateIssuer // nil: certificates cannot be issued here

	clientAddress   func(*http.Request) string  // rate-limit key source (SetClientAddress)
	previewLimiter  *rateLimiter                // POST api/connect/preview
	tokenLimiter    *rateLimiter                // POST api/connect/token
	ceremonyLimiter *rateLimiter                // POST api/login/begin, api/enroll/begin
	active          atomic.Pointer[brand.Brand] // nil: the embedded huisclos brand
}

// SetBrand replaces the visual identity of the pages; nil restores
// the embedded brand. A reload may call it while requests are served.
func (s *Service) SetBrand(b *brand.Brand) { s.active.Store(b) }

// Brand returns the active visual identity.
func (s *Service) Brand() *brand.Brand {
	if b := s.active.Load(); b != nil {
		return b
	}
	return brand.Default()
}

// CertificateIssuer signs a client certificate for a verified CSR (the
// Caddy pki authority in production).
type CertificateIssuer interface {
	Issue(request *x509.CertificateRequest, name string, ttl time.Duration) (clientca.Issued, error)
}

// EnableMachines lets signed-in users create their own HMAC webhooks and
// request client certificates. Call before serving requests.
func (s *Service) EnableMachines(sealer *state.Sealer, issuer CertificateIssuer) {
	s.sealer, s.issuer = sealer, issuer
}

// New builds the relying party with server-enforced user verification,
// discoverable credentials, no attestation and enforced ceremony timeouts.
func New(rp identity.RelyingParty, store *state.Store) (*Service, error) {
	if store == nil || len(rp.Origins) == 0 {
		return nil, errors.New("portal requires a validated relying party and a store")
	}
	wa, err := newRelyingParty(rp, CeremonyTTL)
	if err != nil {
		return nil, err
	}
	device, err := newRelyingParty(rp, DeviceLinkTTL)
	if err != nil {
		return nil, err
	}
	return &Service{rp: rp, wa: wa, device: device, store: store, freshness: state.FreshAuthentication,
		clientAddress:   remoteAddress,
		previewLimiter:  newRateLimiter(connectRateLimit, connectRateWindow, connectRateEntries),
		tokenLimiter:    newRateLimiter(connectRateLimit, connectRateWindow, connectRateEntries),
		ceremonyLimiter: newOverflowRateLimiter(ceremonyRateLimit, ceremonyRateWindow, ceremonyRateEntries, ceremonyRateOverflow)}, nil
}

func newRelyingParty(rp identity.RelyingParty, ttl time.Duration) (*webauthn.WebAuthn, error) {
	timeout := webauthn.TimeoutConfig{Enforce: true, Timeout: ttl, TimeoutUVD: ttl}
	return webauthn.New(&webauthn.Config{
		RPID:                  rp.ID,
		RPDisplayName:         rp.DisplayName,
		RPOrigins:             append([]string(nil), rp.Origins...),
		AttestationPreference: protocol.PreferNoAttestation,
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			ResidentKey:        protocol.ResidentKeyRequirementRequired,
			RequireResidentKey: protocol.ResidentKeyRequired(),
			UserVerification:   protocol.VerificationRequired,
		},
		Timeouts: webauthn.TimeoutsConfig{Login: timeout, Registration: timeout},
	})
}

// waUser adapts a stored account to go-webauthn. The user handle is the
// stable internal ID: never a username, email or other personal data.
type waUser struct {
	user        state.User
	credentials []webauthn.Credential
}

func (u waUser) WebAuthnID() []byte                         { return []byte(u.user.ID) }
func (u waUser) WebAuthnName() string                       { return u.user.Username }
func (u waUser) WebAuthnDisplayName() string                { return displayName(u.user) }
func (u waUser) WebAuthnCredentials() []webauthn.Credential { return u.credentials }

func displayName(u state.User) string {
	if u.DisplayName != "" {
		return u.DisplayName
	}
	return u.Username
}

func descriptors(ids [][]byte) []protocol.CredentialDescriptor {
	list := make([]protocol.CredentialDescriptor, 0, len(ids))
	for _, id := range ids {
		list = append(list, protocol.CredentialDescriptor{Type: protocol.PublicKeyCredentialType, CredentialID: id})
	}
	return list
}

// verifiedCredential converts a library-verified credential, re-checking the
// signed UP and UV flags instead of trusting the requested policy alone.
func verifiedCredential(c *webauthn.Credential, name string) (state.NewCredential, error) {
	if c == nil || !c.Flags.UserPresent || !c.Flags.UserVerified {
		return state.NewCredential{}, errVerification
	}
	transports := make([]string, 0, len(c.Transport))
	for _, transport := range c.Transport {
		transports = append(transports, string(transport))
	}
	return state.NewCredential{
		ID: c.ID, Name: name, PublicKey: c.PublicKey, AttestationType: c.AttestationType,
		AAGUID: c.Authenticator.AAGUID, SignCount: c.Authenticator.SignCount, Transports: transports,
		BackupEligible: c.Flags.BackupEligible, BackupState: c.Flags.BackupState,
	}, nil
}

var errVerification = errors.New("webauthn verification failed")

func operationContext(parent context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(parent, 10*time.Second)
}

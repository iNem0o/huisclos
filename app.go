package accessguard

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/caddyserver/caddy/v2/modules/caddypki"
	"github.com/iNem0o/huisclos/internal/admin"
	"github.com/iNem0o/huisclos/internal/brand"
	"github.com/iNem0o/huisclos/internal/clientca"
	"github.com/iNem0o/huisclos/internal/identity"
	"github.com/iNem0o/huisclos/internal/portal"
	"github.com/iNem0o/huisclos/internal/state"
)

// clientAddress is the client IP Caddy resolved for the request, which honours
// the server's trusted_proxies (and the TCP peer otherwise). It keys the rate
// limit of the public connect endpoints.
func clientAddress(r *http.Request) string {
	if ip, ok := caddyhttp.GetVar(r.Context(), caddyhttp.ClientIPVarKey).(string); ok && ip != "" {
		return ip
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func init() {
	caddy.RegisterModule(new(App))
	httpcaddyfile.RegisterGlobalOption("access_control", parseAccessControl)
}

// App owns the local security state and its Unix administration API. It does
// not authenticate proxy traffic. Initialize/migrate the database explicitly
// with accessctl while the server is stopped before starting this app.
type App struct {
	Database    string `json:"database"`
	AdminSocket string `json:"admin_socket"`

	// WebAuthn relying party. All or nothing: an empty block keeps
	// every authentication endpoint closed; a partial block is rejected.
	RPID          string         `json:"rp_id,omitempty"`
	RPDisplayName string         `json:"rp_display_name,omitempty"`
	RPOrigins     []string       `json:"rp_origins,omitempty"`
	InvitationTTL caddy.Duration `json:"invitation_ttl,omitempty"`

	// WebhookKeyFile holds the 32-byte key sealing webhook HMAC secrets. It is
	// read at Start only; without it, HMAC webhooks cannot be created or used.
	WebhookKeyFile string `json:"webhook_key_file,omitempty"`

	// ClientCA names a Caddy `pki` authority that signs client certificates
	// requested through the administration API. Empty refuses
	// issuance; registering certificates from another PKI keeps working.
	ClientCA string `json:"client_ca,omitempty"`

	// BrandDir holds an operator brand (brand.json), compiled and
	// validated at Provision. Empty serves the embedded huisclos brand.
	BrandDir string `json:"brand_dir,omitempty"`

	mu       sync.Mutex
	runtime  *controlRuntime
	clientCA *caddypki.CA
	brand    *brand.Brand // nil: embedded brand
}

func (*App) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "access_control", New: func() caddy.Module { return new(App) }}
}

// Provision and Validate intentionally perform no state I/O. In particular,
// `caddy validate` cannot initialize, migrate, lock or change a live database.
// Resolving client_ca only fetches the pki app Caddy provisions anyway, and
// brand_dir is a read-only configuration directory: an invalid brand fails
// here, so `caddy validate` reports it before any deployment.
func (a *App) Provision(ctx caddy.Context) error {
	if err := a.Validate(); err != nil {
		return err
	}
	if a.BrandDir != "" {
		compiled, err := brand.LoadDir(a.BrandDir, a.RPDisplayName)
		if err != nil {
			return fmt.Errorf("access_control brand_dir %q: %w", a.BrandDir, err)
		}
		a.brand = compiled
	}
	if a.ClientCA == "" {
		return nil
	}
	app, err := ctx.App("pki")
	if err != nil {
		return fmt.Errorf("access_control client_ca requires the pki app: %w", err)
	}
	pki, ok := app.(*caddypki.PKI)
	if !ok || pki.CAs[a.ClientCA] == nil {
		return fmt.Errorf("access_control client_ca %q is not a configured pki authority", a.ClientCA)
	}
	a.clientCA = pki.CAs[a.ClientCA]
	return nil
}

var authorityID = regexp.MustCompile(`^[a-z0-9_-]{1,64}$`)

func (a *App) Validate() error {
	for _, path := range []string{a.Database, a.AdminSocket} {
		if path == "" || !filepath.IsAbs(path) || filepath.Clean(path) != path ||
			strings.ContainsAny(path, "\x00\r\n") || path == string(filepath.Separator) {
			return errors.New("access_control paths must be absolute, clean file paths")
		}
	}
	if len(a.AdminSocket) > 107 {
		return errors.New("access_control admin_socket exceeds the Linux Unix socket path limit")
	}
	if a.Database == a.AdminSocket || strings.HasPrefix(a.AdminSocket, a.Database+"-") ||
		a.AdminSocket == a.Database+".lock" {
		return errors.New("access_control socket must not overlap database files")
	}
	if a.WebhookKeyFile != "" && (!filepath.IsAbs(a.WebhookKeyFile) || filepath.Clean(a.WebhookKeyFile) != a.WebhookKeyFile ||
		strings.ContainsAny(a.WebhookKeyFile, "\x00\r\n") || a.WebhookKeyFile == a.Database) {
		return errors.New("access_control webhook_key_file must be an absolute, clean file path distinct from the database")
	}
	if a.ClientCA != "" && !authorityID.MatchString(a.ClientCA) {
		return errors.New("access_control client_ca must name a pki authority ([a-z0-9_-], at most 64 characters)")
	}
	rp, err := a.relyingParty()
	if err != nil {
		return err
	}
	if a.BrandDir != "" {
		if !filepath.IsAbs(a.BrandDir) || filepath.Clean(a.BrandDir) != a.BrandDir ||
			strings.ContainsAny(a.BrandDir, "\x00\r\n") || a.BrandDir == string(filepath.Separator) {
			return errors.New("access_control brand_dir must be an absolute, clean directory path")
		}
		if rp == nil {
			return errors.New("access_control brand_dir requires the relying party that enables the portal")
		}
	}
	return nil
}

// relyingParty returns nil when no relying party is declared.
func (a *App) relyingParty() (*identity.RelyingParty, error) {
	declared := identity.RelyingParty{ID: a.RPID, DisplayName: a.RPDisplayName,
		Origins: a.RPOrigins, InvitationTTL: time.Duration(a.InvitationTTL)}
	if !declared.Configured() {
		return nil, nil
	}
	rp, err := declared.Normalized()
	if err != nil {
		return nil, errors.New("access_control relying party is invalid: rp_id must be a lowercase DNS name, rp_origins exact https://host[:port] origins under rp_id, invitation_ttl between 5m and 168h")
	}
	return &rp, nil
}

// Start acquires an already initialized store. Overlapping Caddy generations
// with identical configuration share one owner and listener. Changing either
// path requires a complete stop, which makes restore/state switching explicit.
func (a *App) Start() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.runtime != nil {
		return nil
	}
	if err := a.Validate(); err != nil {
		return err
	}
	rp, _ := a.relyingParty()
	config := controlConfig{database: a.Database, socket: a.AdminSocket, keyFile: a.WebhookKeyFile, clientCA: a.ClientCA}
	if a.ClientCA != "" && a.clientCA == nil {
		return errors.New("access_control client_ca was not provisioned")
	}
	if rp != nil {
		config.portal = rp.Key()
	}
	if a.BrandDir != "" && a.brand == nil {
		return errors.New("access_control brand_dir was not provisioned")
	}
	runtime, err := localControl.acquire(config, rp, a.clientCA, a.brand)
	if err != nil {
		return err
	}
	a.runtime = runtime
	return nil
}

// Stop is idempotent because Caddy may call both Stop and Cleanup on rollback.
// The last generation drains the API before releasing SQLite and its OS lock.
func (a *App) Stop() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.runtime == nil {
		return nil
	}
	runtime := a.runtime
	a.runtime = nil
	return localControl.release(runtime)
}

func (a *App) Cleanup() error { return a.Stop() }

// controlConfig is compared on reload: paths and relying party are fixed for
// the lifetime of the shared runtime (credentials are bound to the RP ID).
type controlConfig struct {
	database string
	socket   string
	portal   string
	keyFile  string
	clientCA string
}

type controlRuntime struct {
	config controlConfig
	store  *state.Store
	server *admin.Server
	portal *portal.Service // nil without a relying party
	sealer *state.Sealer   // nil without a webhook key file
	issuer *caddyIssuer    // nil without client_ca
	flows  *flowRegistry
	refs   uint64
}

// flowRegistry returns the registry of open authenticated requests, or nil
// when the app is stopped.
func (a *App) flowRegistry() *flowRegistry {
	if a == nil {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.runtime == nil {
		return nil
	}
	return a.runtime.flows
}

// caddyIssuer signs with the authority of the most recently started Caddy
// generation: the shared runtime outlives generations, while each reload
// provisions a new pki app whose maintenance renews the intermediate.
type caddyIssuer struct{ ca atomic.Pointer[caddypki.CA] }

func (i *caddyIssuer) Issue(request *x509.CertificateRequest, name string, ttl time.Duration) (clientca.Issued, error) {
	ca := i.ca.Load()
	if ca == nil {
		return clientca.Issued{}, clientca.ErrIssuerUnavailable
	}
	return clientca.Issue(request, name, ttl, ca.IntermediateCertificateChain(), ca.IntermediateKey(), time.Now())
}

// webhookSealer returns the key sealing HMAC webhook secrets, or nil.
func (a *App) webhookSealer() *state.Sealer {
	if a == nil {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.runtime == nil {
		return nil
	}
	return a.runtime.sealer
}

// stateStore returns the running store for machine-token authorization, or
// nil when the app is stopped. Tokens do not depend on a relying party.
func (a *App) stateStore() *state.Store {
	if a == nil {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.runtime == nil {
		return nil
	}
	return a.runtime.store
}

// portalService returns the running portal, or nil when the app is stopped or
// has no relying party. Handlers call it per request, never caching it.
func (a *App) portalService() *portal.Service {
	if a == nil {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.runtime == nil {
		return nil
	}
	return a.runtime.portal
}

// A single app exists in a Caddy configuration. Holding this mutex across both
// acquisition and destruction prevents a new generation from racing the final
// owner's socket unlink or flock release. All I/O has bounded server/DB waits.
type controlPool struct {
	mu   sync.Mutex
	live *controlRuntime
}

var localControl controlPool

// The brand is not part of controlConfig: a reload may change it, and the
// shared portal switches to the new generation's brand.
func (p *controlPool) acquire(config controlConfig, rp *identity.RelyingParty, ca *caddypki.CA, look *brand.Brand) (*controlRuntime, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.live != nil {
		if p.live.config != config {
			return nil, errors.New("access_control state paths, relying party, webhook key and client_ca cannot change during reload; stop the server first")
		}
		if p.live.issuer != nil {
			p.live.issuer.ca.Store(ca)
		}
		if p.live.portal != nil {
			p.live.portal.SetBrand(look)
		}
		p.live.refs++
		return p.live, nil
	}
	store, err := state.Open(config.database)
	if err != nil {
		return nil, fmt.Errorf("open access_control state: %w", err)
	}
	if rp != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		err := store.BindRelyingParty(ctx, rp.ID)
		cancel()
		if err != nil {
			return nil, errors.Join(fmt.Errorf("bind access_control relying party: %w", err), store.Close())
		}
	}
	var sealer *state.Sealer
	if config.keyFile != "" {
		sealer, err = state.LoadSealerFile(config.keyFile)
		if err != nil {
			return nil, errors.Join(fmt.Errorf("load access_control webhook_key_file: %w", err), store.Close())
		}
	}
	var service *portal.Service
	if rp != nil {
		service, err = portal.New(*rp, store)
		if err != nil {
			return nil, errors.Join(err, store.Close())
		}
		service.SetClientAddress(clientAddress)
		service.SetBrand(look)
	}
	adminConfig := admin.Config{SocketPath: config.socket, Portal: rp, Sealer: sealer}
	var issuer *caddyIssuer
	if ca != nil {
		issuer = &caddyIssuer{}
		issuer.ca.Store(ca)
		adminConfig.Issuer = issuer
	}
	if service != nil {
		var portalIssuer portal.CertificateIssuer
		if issuer != nil {
			portalIssuer = issuer
		}
		service.EnableMachines(sealer, portalIssuer)
	}
	server, err := admin.New(adminConfig, store)
	if err != nil {
		return nil, errors.Join(err, store.Close())
	}
	if err := server.Start(); err != nil {
		return nil, errors.Join(err, store.Close())
	}
	p.live = &controlRuntime{config: config, store: store, server: server, portal: service, sealer: sealer, issuer: issuer,
		flows: newFlowRegistry(store, flowTick, flowSweep), refs: 1}
	return p.live, nil
}

func (p *controlPool) release(runtime *controlRuntime) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.live != runtime || runtime.refs == 0 {
		return errors.New("access_control lifecycle ownership mismatch")
	}
	runtime.refs--
	if runtime.refs > 0 {
		return nil
	}
	runtime.flows.shutdown()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err := runtime.server.Close(ctx)
	err = errors.Join(err, runtime.store.Close())
	p.live = nil
	return err
}

var (
	_ caddy.Module       = (*App)(nil)
	_ caddy.App          = (*App)(nil)
	_ caddy.Provisioner  = (*App)(nil)
	_ caddy.Validator    = (*App)(nil)
	_ caddy.CleanerUpper = (*App)(nil)
)

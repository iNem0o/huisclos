// Package admin exposes the local operating-system administration plane.
// It never authenticates browser users or accepts an identity from HTTP headers.
package admin

import (
	"context"
	"crypto/x509"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/iNem0o/huisclos/internal/clientca"
	"github.com/iNem0o/huisclos/internal/identity"
	"github.com/iNem0o/huisclos/internal/state"
)

const (
	Host             = "access.local"
	MaxBodyBytes     = 64 << 10
	MaxResponseBytes = 2 << 20
)

var (
	ErrUnsupported      = errors.New("local administration requires Linux")
	ErrInvalidConfig    = errors.New("invalid local administration configuration")
	ErrUnsafeDirectory  = errors.New("admin socket directory must be private and owned by the service user")
	ErrSocketExists     = errors.New("admin socket path already exists")
	ErrSocket           = errors.New("admin socket could not be opened securely")
	ErrStarted          = errors.New("admin server has already started or closed")
	ErrStateUnavailable = errors.New("security state is unavailable")
)

type Config struct {
	SocketPath string
	// Portal is the validated relying party; nil keeps invitation issuance
	// unavailable rather than producing a link to an undeclared origin.
	Portal *identity.RelyingParty
	// Sealer protects HMAC webhook secrets; nil refuses HMAC webhooks.
	Sealer *state.Sealer
	// Issuer signs client certificates from CSRs; nil refuses issuance.
	Issuer CertificateIssuer
}

// CertificateIssuer signs a client-authentication certificate for a verified
// request (a Caddy pki authority in production). Issuance alone grants
// nothing: access requires the registration made in the same API call.
type CertificateIssuer interface {
	Issue(request *x509.CertificateRequest, name string, ttl time.Duration) (clientca.Issued, error)
}

type socketIdentity struct {
	device uint64
	inode  uint64
}

type peerKey struct{}

type peerIdentity struct {
	uid   uint32
	valid bool
}

// Server borrows Store. Close never closes the shared state service.
type Server struct {
	cfg       Config
	store     *state.Store
	euid      uint32
	mu        sync.Mutex
	listener  *net.UnixListener
	http      *http.Server
	identity  socketIdentity
	done      chan struct{}
	closed    bool
	closeDone chan struct{}
	closeErr  error
	requests  atomic.Uint64
}

// New validates the configuration without creating a directory or listener.
func New(cfg Config, store *state.Store) (*Server, error) {
	if runtime.GOOS != "linux" {
		return nil, ErrUnsupported
	}
	if store == nil || !filepath.IsAbs(cfg.SocketPath) ||
		filepath.Clean(cfg.SocketPath) != cfg.SocketPath ||
		strings.ContainsRune(cfg.SocketPath, '\x00') ||
		len(cfg.SocketPath) > 107 || filepath.Base(cfg.SocketPath) == "." ||
		filepath.Base(cfg.SocketPath) == string(filepath.Separator) {
		return nil, ErrInvalidConfig
	}
	return &Server{cfg: cfg, store: store, euid: uint32(os.Geteuid())}, nil
}

// Start requires an existing mode-0700 directory owned by the service user.
// A verified orphan owned by the same service user may be recovered only after
// a refused local connection. Files, symlinks and live sockets are never removed.
func (s *Server) Start() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.listener != nil {
		return ErrStarted
	}
	if err := privateDirectory(filepath.Dir(s.cfg.SocketPath), s.euid); err != nil {
		return err
	}
	// The Store has already acquired the exclusive database owner lock.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	_, stateErr := s.store.Info(ctx)
	cancel()
	if stateErr != nil {
		return ErrStateUnavailable
	}
	if info, err := os.Lstat(s.cfg.SocketPath); err == nil {
		if err := recoverOrphanSocket(s.cfg.SocketPath, info, s.euid); err != nil {
			return err
		}
	} else if !os.IsNotExist(err) {
		return ErrSocket
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: s.cfg.SocketPath, Net: "unix"})
	if err != nil {
		return ErrSocket
	}
	listener.SetUnlinkOnClose(false)
	info, err := os.Lstat(s.cfg.SocketPath)
	identity, identityOK := fileIdentity(info)
	if err != nil || !identityOK || info.Mode()&os.ModeSocket == 0 {
		_ = listener.Close()
		return ErrSocket
	}
	cleanup := func() {
		_ = listener.Close()
		removeOwnedSocket(s.cfg.SocketPath, identity)
	}
	if err := os.Chmod(s.cfg.SocketPath, 0o600); err != nil {
		cleanup()
		return ErrSocket
	}
	info, err = os.Lstat(s.cfg.SocketPath)
	actual, ok := fileIdentity(info)
	uid, ownerOK := fileOwner(info)
	if err != nil || !ok || actual != identity || !ownerOK || uid != s.euid ||
		info.Mode().Perm() != 0o600 || info.Mode()&os.ModeSocket == 0 {
		cleanup()
		return ErrSocket
	}
	s.listener, s.identity, s.done = listener, identity, make(chan struct{})
	s.http = &http.Server{
		Handler:           http.HandlerFunc(s.serveHTTP),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    8 << 10,
		ErrorLog:          log.New(io.Discard, "", 0),
		ConnContext: func(ctx context.Context, connection net.Conn) context.Context {
			uid, err := peerUID(connection)
			return context.WithValue(ctx, peerKey{}, peerIdentity{uid: uid, valid: err == nil})
		},
	}
	server := s.http
	done := s.done
	go func() {
		defer close(done)
		// Transport errors cannot become access grants. No raw request or
		// runtime stack is emitted to an application log.
		_ = server.Serve(listener)
	}()
	return nil
}

// Close is idempotent. A context timeout force-closes active local connections.
// The socket is removed only if it is still the inode created by this server.
func (s *Server) Close(ctx context.Context) error {
	s.mu.Lock()
	if s.closed {
		done := s.closeDone
		s.mu.Unlock()
		select {
		case <-done:
			s.mu.Lock()
			err := s.closeErr
			s.mu.Unlock()
			return err
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	s.closed = true
	s.closeDone = make(chan struct{})
	server, listener, done, identity := s.http, s.listener, s.done, s.identity
	s.mu.Unlock()
	if server == nil {
		s.mu.Lock()
		close(s.closeDone)
		s.mu.Unlock()
		return nil
	}
	err := server.Shutdown(ctx)
	if err != nil {
		_ = server.Close()
	}
	_ = listener.Close()
	<-done
	removeOwnedSocket(s.cfg.SocketPath, identity)
	s.mu.Lock()
	s.closeErr = err
	close(s.closeDone)
	s.mu.Unlock()
	return err
}

func recoverOrphanSocket(path string, info os.FileInfo, euid uint32) error {
	identity, ok := fileIdentity(info)
	owner, ownerOK := fileOwner(info)
	if !ok || !ownerOK || owner != euid || info.Mode()&os.ModeSocket == 0 ||
		info.Mode().Perm() != 0o600 {
		return ErrSocketExists
	}
	connection, err := net.DialTimeout("unix", path, 200*time.Millisecond)
	if err == nil {
		_ = connection.Close()
		return ErrSocketExists
	}
	if !connectionRefused(err) {
		return ErrSocketExists
	}
	current, err := os.Lstat(path)
	actual, ok := fileIdentity(current)
	owner, ownerOK = fileOwner(current)
	if err != nil || !ok || actual != identity || !ownerOK || owner != euid ||
		current.Mode()&os.ModeSocket == 0 || current.Mode().Perm() != 0o600 {
		return ErrSocketExists
	}
	if err := os.Remove(path); err != nil {
		return ErrSocket
	}
	return nil
}

func removeOwnedSocket(path string, expected socketIdentity) {
	info, err := os.Lstat(path)
	actual, ok := fileIdentity(info)
	if err == nil && ok && actual == expected && info.Mode()&os.ModeSocket != 0 {
		_ = os.Remove(path)
	}
}

func privateDirectory(path string, euid uint32) error {
	info, err := os.Lstat(path)
	uid, ok := fileOwner(info)
	if err != nil || !ok || !info.IsDir() || info.Mode().Perm() != 0o700 || uid != euid ||
		info.Mode()&(os.ModeSymlink|os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return ErrUnsafeDirectory
	}
	// Ancestors may be root-owned or service-owned. A shared writable ancestor
	// needs the sticky bit, as /tmp does, to prevent renaming another owner's
	// private directory. No chmod or mkdir is hidden in Start.
	for parent := filepath.Dir(path); ; parent = filepath.Dir(parent) {
		info, err := os.Lstat(parent)
		owner, ownerOK := fileOwner(info)
		if err != nil || !ownerOK || (owner != 0 && owner != euid) ||
			!info.IsDir() || info.Mode()&os.ModeSymlink != 0 ||
			(info.Mode().Perm()&0o022 != 0 && info.Mode()&os.ModeSticky == 0) {
			return ErrUnsafeDirectory
		}
		if parent == filepath.Dir(parent) {
			break
		}
	}
	return nil
}

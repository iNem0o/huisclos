package admin

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

var (
	ErrTransport = errors.New("local administration API is unavailable")
	ErrResponse  = errors.New("local administration API returned an invalid response")
	ErrRequest   = errors.New("invalid local administration request")
)

type RemoteError struct {
	Status int
	Detail ErrorDetail
}

func (e *RemoteError) Error() string { return e.Detail.Code + ": " + e.Detail.Message }

// Client only dials its explicit Unix socket. It uses no HTTP proxy or redirect.
type Client struct {
	http *http.Client
}

func NewClient(socketPath string) (*Client, error) {
	if runtime.GOOS != "linux" {
		return nil, ErrUnsupported
	}
	if !filepath.IsAbs(socketPath) || filepath.Clean(socketPath) != socketPath ||
		len(socketPath) > 107 || strings.ContainsRune(socketPath, '\x00') {
		return nil, ErrInvalidConfig
	}
	dialer := &net.Dialer{Timeout: 3 * time.Second}
	transport := &http.Transport{
		Proxy:                  nil,
		DisableKeepAlives:      true,
		ResponseHeaderTimeout:  20 * time.Second,
		MaxResponseHeaderBytes: 16 << 10,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			expected, owner, err := checkedSocket(socketPath)
			if err != nil {
				return nil, ErrTransport
			}
			connection, err := dialer.DialContext(ctx, "unix", socketPath)
			if err != nil {
				return nil, ErrTransport
			}
			peer, err := peerUID(connection)
			actual, currentOwner, checkErr := checkedSocket(socketPath)
			if err != nil || checkErr != nil || peer != owner || currentOwner != owner || actual != expected {
				_ = connection.Close()
				return nil, ErrTransport
			}
			return connection, nil
		},
	}
	return &Client{http: &http.Client{
		Transport: transport,
		Timeout:   30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}}, nil
}

func checkedSocket(path string) (socketIdentity, uint32, error) {
	info, err := os.Lstat(path)
	identity, identityOK := fileIdentity(info)
	owner, ownerOK := fileOwner(info)
	if err != nil || !identityOK || !ownerOK || info.Mode()&os.ModeSocket == 0 ||
		info.Mode().Perm() != 0o600 ||
		info.Mode()&(os.ModeSymlink|os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 ||
		(os.Geteuid() != 0 && owner != uint32(os.Geteuid())) {
		return socketIdentity{}, 0, ErrTransport
	}
	if privateDirectory(filepath.Dir(path), owner) != nil {
		return socketIdentity{}, 0, ErrTransport
	}
	return identity, owner, nil
}

func (c *Client) Close() { c.http.CloseIdleConnections() }

// Call returns a sanitized API error; transport errors contain no socket path.
func (c *Client) Call(ctx context.Context, method, path string, input, output any) error {
	if !strings.HasPrefix(path, "/v1/admin/") || strings.ContainsAny(path, "\r\n#") {
		return ErrRequest
	}
	var body []byte
	if input != nil {
		var err error
		body, err = json.Marshal(input)
		if err != nil || len(body) > MaxBodyBytes {
			return ErrRequest
		}
	}
	request, err := http.NewRequestWithContext(ctx, method, "http://"+Host+path, bytes.NewReader(body))
	if err != nil {
		return ErrRequest
	}
	if input != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := c.http.Do(request)
	if err != nil {
		return ErrTransport
	}
	defer response.Body.Close()
	media, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || media != "application/json" {
		return ErrResponse
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, MaxResponseBytes+1))
	if err != nil || len(data) > MaxResponseBytes {
		return ErrResponse
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		var remote ErrorResponse
		if err := decodeObject(data, &remote); err != nil || remote.Error.Code == "" {
			return ErrResponse
		}
		return &RemoteError{Status: response.StatusCode, Detail: remote.Error}
	}
	if output == nil {
		output = new(json.RawMessage)
	}
	if err := decodeObject(data, output); err != nil {
		return ErrResponse
	}
	return nil
}

// Download streams a backup export to a new local file, then checks it
// against the SHA-256 announced by the server; a mismatch removes the file.
// The destination must not exist (never overwritten).
func (c *Client) Download(ctx context.Context, path, destination string) (string, int64, error) {
	if !strings.HasPrefix(path, "/v1/admin/backups/") || strings.ContainsAny(path, "\r\n#?") ||
		!filepath.IsAbs(destination) || filepath.Clean(destination) != destination {
		return "", 0, ErrRequest
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+Host+path, nil)
	if err != nil {
		return "", 0, ErrRequest
	}
	transport := c.http.Transport
	client := &http.Client{Transport: transport, CheckRedirect: c.http.CheckRedirect} // no total timeout: large files
	response, err := client.Do(request)
	if err != nil {
		return "", 0, ErrTransport
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		data, _ := io.ReadAll(io.LimitReader(response.Body, MaxResponseBytes))
		var remote ErrorResponse
		if decodeObject(data, &remote) == nil && remote.Error.Code != "" {
			return "", 0, &RemoteError{Status: response.StatusCode, Detail: remote.Error}
		}
		return "", 0, ErrResponse
	}
	announced := response.Header.Get("Huisclos-Backup-Sha256")
	if len(announced) != 64 {
		return "", 0, ErrResponse
	}
	file, err := os.OpenFile(destination, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", 0, err
	}
	hash := sha256.New()
	size, err := io.Copy(io.MultiWriter(file, hash), response.Body)
	err = errors.Join(err, file.Sync(), file.Close())
	sum := hex.EncodeToString(hash.Sum(nil))
	if err == nil && sum != announced {
		err = errors.New("exported backup does not match its announced SHA-256")
	}
	if err != nil {
		_ = os.Remove(destination)
		return "", 0, err
	}
	return sum, size, nil
}

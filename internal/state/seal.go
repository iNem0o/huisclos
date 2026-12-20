package state

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"os"
	"strings"
	"syscall"
)

// Sealer encrypts the few secrets that must be read back (webhook HMAC keys)
// with a 256-bit key kept OUTSIDE the database. A database copy
// alone does not reveal them; losing the key makes them unrecoverable.
type Sealer struct {
	aead cipher.AEAD
}

var ErrNoSealer = errors.New("a webhook key file is required for HMAC webhooks")

// NewSealer builds an AES-256-GCM sealer from exactly 32 key bytes.
func NewSealer(key []byte) (*Sealer, error) {
	if len(key) != 32 {
		return nil, ErrInvalid
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Sealer{aead: aead}, nil
}

// seal binds the ciphertext to its record ID (additional data), so a sealed
// value cannot be moved to another webhook row.
func (s *Sealer) seal(id string, plaintext []byte) ([]byte, error) {
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return s.aead.Seal(nonce, nonce, plaintext, []byte(id)), nil
}

func (s *Sealer) open(id string, sealed []byte) ([]byte, error) {
	size := s.aead.NonceSize()
	if len(sealed) < size+s.aead.Overhead() {
		return nil, ErrIntegrity
	}
	plaintext, err := s.aead.Open(nil, sealed[:size], sealed[size:], []byte(id))
	if err != nil {
		return nil, ErrIntegrity
	}
	return plaintext, nil
}

// LoadSealerFile reads a webhook key from a private regular file owned by the
// service user (mode 0600 or stricter, no symlink). It accepts 32 raw bytes
// or their standard base64 encoding.
func LoadSealerFile(path string) (*Sealer, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 || info.Size() > 128 {
		return nil, ErrUnsafePath
	}
	if stat, ok := info.Sys().(*syscall.Stat_t); !ok || stat.Uid != uint32(os.Geteuid()) {
		return nil, ErrUnsafePath
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	key := data
	if len(data) != 32 {
		decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(data)))
		if err != nil {
			return nil, ErrInvalid
		}
		key = decoded
	}
	return NewSealer(key)
}

// CreateSealerFile writes a new random 32-byte key to a file that must not
// exist, inside a private directory owned by the service user.
func CreateSealerFile(path string) error {
	path, err := privatePath(path, false)
	if err != nil {
		return err
	}
	file, err := reserve(path)
	if err != nil {
		return err
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		file.Close()
		os.Remove(path)
		return err
	}
	_, err = file.Write(key)
	if err = errors.Join(err, file.Sync(), file.Close()); err != nil {
		os.Remove(path)
		return err
	}
	return nil
}

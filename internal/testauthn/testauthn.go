// Package testauthn is a software WebAuthn authenticator for TESTS ONLY. It
// is imported exclusively by _test.go files and never linked into a binary.
// It produces genuinely signed ES256 "none" attestations and assertions with
// the go-webauthn CBOR/COSE types, plus explicit faults for negative tests.
package testauthn

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
)

// Fault deliberately corrupts one property of a response.
type Fault int

const (
	NoFault Fault = iota
	WrongOrigin
	WrongRPID
	WrongChallenge
	WrongType
	NoUserVerification
	NoUserPresence
	BadSignature
	CrossOrigin
)

type credential struct {
	id         []byte
	key        *ecdsa.PrivateKey
	userHandle []byte
	rpID       string
	signCount  uint32
}

// Authenticator holds discoverable credentials in memory.
type Authenticator struct {
	Origin      string
	credentials []*credential
}

func New(origin string) *Authenticator { return &Authenticator{Origin: origin} }

var b64 = base64.RawURLEncoding

type creationOptions struct {
	PublicKey struct {
		Challenge string `json:"challenge"`
		RP        struct {
			ID string `json:"id"`
		} `json:"rp"`
		User struct {
			ID string `json:"id"`
		} `json:"user"`
	} `json:"publicKey"`
}

type requestOptions struct {
	PublicKey struct {
		Challenge string `json:"challenge"`
		RPID      string `json:"rpId"`
	} `json:"publicKey"`
}

func clientData(kind, challenge, origin string, fault Fault) []byte {
	if fault == WrongChallenge {
		challenge = b64.EncodeToString([]byte("not-the-server-challenge-value!!"))
	}
	if fault == WrongOrigin {
		origin = "https://evil.example.invalid"
	}
	if fault == WrongType {
		if kind == "webauthn.create" {
			kind = "webauthn.get"
		} else {
			kind = "webauthn.create"
		}
	}
	data, _ := json.Marshal(map[string]any{"type": kind, "challenge": challenge, "origin": origin, "crossOrigin": fault == CrossOrigin})
	return data
}

func flags(fault Fault, attested bool) byte {
	var value byte = 0x01 | 0x04 // UP | UV
	if fault == NoUserPresence {
		value &^= 0x01
	}
	if fault == NoUserVerification {
		value &^= 0x04
	}
	if attested {
		value |= 0x40 // AT
	}
	return value
}

func authenticatorData(rpID string, fault Fault, attested bool, signCount uint32, attestedData []byte) []byte {
	if fault == WrongRPID {
		rpID = "evil.example.invalid"
	}
	hash := sha256.Sum256([]byte(rpID))
	data := append([]byte{}, hash[:]...)
	data = append(data, flags(fault, attested))
	data = binary.BigEndian.AppendUint32(data, signCount)
	return append(data, attestedData...)
}

// Register answers a creation-options JSON document (as returned by the server)
// with the JSON body a browser would POST.
func (a *Authenticator) Register(optionsJSON []byte, fault Fault) ([]byte, error) {
	var options creationOptions
	if err := json.Unmarshal(optionsJSON, &options); err != nil {
		return nil, err
	}
	userHandle, err := b64.DecodeString(options.PublicKey.User.ID)
	if err != nil {
		return nil, fmt.Errorf("user handle: %w", err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	id := make([]byte, 32)
	if _, err := rand.Read(id); err != nil {
		return nil, err
	}
	cose := webauthncose.EC2PublicKeyData{
		PublicKeyData: webauthncose.PublicKeyData{KeyType: int64(webauthncose.EllipticKey), Algorithm: int64(webauthncose.AlgES256)},
		Curve:         int64(webauthncose.P256),
		XCoord:        key.PublicKey.X.FillBytes(make([]byte, 32)),
		YCoord:        key.PublicKey.Y.FillBytes(make([]byte, 32)),
	}
	coseBytes, err := webauthncbor.Marshal(cose)
	if err != nil {
		return nil, err
	}
	attested := make([]byte, 16) // zero AAGUID
	attested = binary.BigEndian.AppendUint16(attested, uint16(len(id)))
	attested = append(attested, id...)
	attested = append(attested, coseBytes...)
	authData := authenticatorData(options.PublicKey.RP.ID, fault, true, 0, attested)
	attestation, err := webauthncbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": authData})
	if err != nil {
		return nil, err
	}
	a.credentials = append(a.credentials, &credential{id: id, key: key, userHandle: userHandle, rpID: options.PublicKey.RP.ID})
	return json.Marshal(map[string]any{
		"id": b64.EncodeToString(id), "rawId": b64.EncodeToString(id), "type": "public-key",
		"authenticatorAttachment": "platform", "clientExtensionResults": map[string]any{},
		"response": map[string]any{
			"clientDataJSON":    b64.EncodeToString(clientData("webauthn.create", options.PublicKey.Challenge, a.Origin, fault)),
			"attestationObject": b64.EncodeToString(attestation),
			"transports":        []string{"internal"},
		},
	})
}

// Login answers request-options JSON with the first matching discoverable
// credential, as a browser would POST it.
func (a *Authenticator) Login(optionsJSON []byte, fault Fault) ([]byte, error) {
	var options requestOptions
	if err := json.Unmarshal(optionsJSON, &options); err != nil {
		return nil, err
	}
	for _, c := range a.credentials {
		if c.rpID != options.PublicKey.RPID {
			continue
		}
		c.signCount++
		authData := authenticatorData(c.rpID, fault, false, c.signCount, nil)
		client := clientData("webauthn.get", options.PublicKey.Challenge, a.Origin, fault)
		digest := sha256.Sum256(client)
		signed := sha256.Sum256(append(append([]byte{}, authData...), digest[:]...))
		signature, err := ecdsa.SignASN1(rand.Reader, c.key, signed[:])
		if err != nil {
			return nil, err
		}
		if fault == BadSignature {
			signature[len(signature)-1] ^= 0xff
		}
		return json.Marshal(map[string]any{
			"id": b64.EncodeToString(c.id), "rawId": b64.EncodeToString(c.id), "type": "public-key",
			"authenticatorAttachment": "platform", "clientExtensionResults": map[string]any{},
			"response": map[string]any{
				"clientDataJSON":    b64.EncodeToString(client),
				"authenticatorData": b64.EncodeToString(authData),
				"signature":         b64.EncodeToString(signature),
				"userHandle":        b64.EncodeToString(c.userHandle),
			},
		})
	}
	return nil, errors.New("no credential for this relying party")
}

// CredentialIDs returns the raw IDs of the stored credentials.
func (a *Authenticator) CredentialIDs() [][]byte {
	ids := make([][]byte, 0, len(a.credentials))
	for _, c := range a.credentials {
		ids = append(ids, c.id)
	}
	return ids
}

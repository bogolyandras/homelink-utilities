package acme

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
)

// jwsHeader is a JWS protected header (RFC 7515 §4.1) for the ES256
// requests DirectoryClient signs. Exactly one of Jwk/Kid is set per RFC
// 8555 §6.2: Jwk for a not-yet-registered account (RegisterAccount only,
// since there's no account URL yet to use as a kid), Kid for every request
// after that.
type jwsHeader struct {
	Alg   string      `json:"alg"`
	Jwk   *jsonWebKey `json:"jwk,omitempty"`
	Kid   string      `json:"kid,omitempty"`
	Nonce string      `json:"nonce"`
	URL   string      `json:"url"`
}

// jwsMessage is a JWS in the flattened JSON serialization (RFC 7515
// §7.2.2), which is what every ACME request body is (RFC 8555 §6.2).
type jwsMessage struct {
	Protected string `json:"protected"`
	Payload   string `json:"payload"`
	Signature string `json:"signature"`
}

// signJWS builds a flattened-JSON-serialization JWS over payload (nil
// encodes as the empty payload — ACME's POST-as-GET, RFC 8555 §6.3),
// signed with key using ES256 (ECDSA P-256 / SHA-256, RFC 7518 §3.4): the
// signature is the raw 64-byte r||s concatenation, not ASN.1 DER, per
// RFC 7518 §3.4's JWS ES256 format.
func signJWS(key *ecdsa.PrivateKey, header jwsHeader, payload []byte) (*jwsMessage, error) {
	headerBytes, err := json.Marshal(header)
	if err != nil {
		return nil, fmt.Errorf("marshal jws header: %w", err)
	}
	protected := base64.RawURLEncoding.EncodeToString(headerBytes)
	encodedPayload := base64.RawURLEncoding.EncodeToString(payload)

	signingInput := protected + "." + encodedPayload
	digest := sha256.Sum256([]byte(signingInput))

	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		return nil, fmt.Errorf("sign jws: %w", err)
	}

	const coordSize = 32 // P-256 field element size in bytes
	sig := make([]byte, 2*coordSize)
	r.FillBytes(sig[:coordSize])
	s.FillBytes(sig[coordSize:])

	return &jwsMessage{
		Protected: protected,
		Payload:   encodedPayload,
		Signature: base64.RawURLEncoding.EncodeToString(sig),
	}, nil
}

package acme

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
)

// KeyAuthorization computes the key authorization for a challenge token
// (RFC 8555 §8.1): token + "." + base64url(SHA-256(JWK thumbprint of the
// account's public key)). The server recomputes the same value to check
// what the client publishes/serves during validation.
func KeyAuthorization(token string, accountKey *ecdsa.PublicKey) (string, error) {
	thumbprint, err := jwkThumbprint(accountKey)
	if err != nil {
		return "", err
	}
	return token + "." + thumbprint, nil
}

// DNS01RecordValue derives the value to publish in the "_acme-challenge"
// TXT record from a key authorization (RFC 8555 §8.4):
// base64url(SHA-256(keyAuthorization)), unpadded.
func DNS01RecordValue(keyAuthorization string) string {
	sum := sha256.Sum256([]byte(keyAuthorization))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// jsonWebKey is the JSON Web Key (RFC 7517) representation of a P-256 EC
// public key, with members in the order RFC 7638 thumbprint canonicalization
// requires — lexicographic: crv, kty, x, y — which happens to match Go's
// struct-field declaration order below, so encoding/json's default output
// is already canonical for jwkThumbprint's purposes. Shared with
// DirectoryClient (directory_client.go), which embeds the same shape as a
// JWS protected header's "jwk" member (RFC 8555 §6.2) and as the payload of
// an externalAccountBinding JWS (RFC 8555 §7.3.4).
type jsonWebKey struct {
	Crv string `json:"crv"`
	Kty string `json:"kty"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

// ecdsaJWK builds the jsonWebKey representation of pub, a P-256 EC public
// key.
func ecdsaJWK(pub *ecdsa.PublicKey) (jsonWebKey, error) {
	if pub.Curve != elliptic.P256() {
		return jsonWebKey{}, fmt.Errorf("unsupported curve %s, only P-256 is supported", pub.Curve.Params().Name)
	}

	// Uncompressed SEC1 point: 0x04 || X (32 bytes) || Y (32 bytes).
	point, err := pub.Bytes()
	if err != nil {
		return jsonWebKey{}, fmt.Errorf("encode public key: %w", err)
	}
	coordSize := 32 // P-256 field element size in bytes
	x, y := point[1:1+coordSize], point[1+coordSize:1+2*coordSize]

	return jsonWebKey{
		Crv: "P-256",
		Kty: "EC",
		X:   base64.RawURLEncoding.EncodeToString(x),
		Y:   base64.RawURLEncoding.EncodeToString(y),
	}, nil
}

// jwkThumbprint computes the RFC 7638 JWK thumbprint of a P-256 EC public
// key: base64url(SHA-256(UTF8(canonical JWK))).
func jwkThumbprint(pub *ecdsa.PublicKey) (string, error) {
	key, err := ecdsaJWK(pub)
	if err != nil {
		return "", fmt.Errorf("jwk thumbprint: %w", err)
	}

	canonical, err := json.Marshal(key)
	if err != nil {
		return "", fmt.Errorf("marshal jwk: %w", err)
	}

	sum := sha256.Sum256(canonical)
	return base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

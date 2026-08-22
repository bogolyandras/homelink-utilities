package acme

// ExternalAccountBinding holds the credentials some CAs require to link a
// new ACME account to an existing account on their own (non-ACME) side —
// RFC 8555 §7.3.4. Let's Encrypt doesn't require this; ZeroSSL does.
//
// For ZeroSSL, generate these once via the dashboard (Developer → EAB
// Credentials for ACME Clients) or POST https://api.zerossl.com/acme/eab-credentials
// with your API access_key; the response's "eab_kid"/"eab_hmac_key" map to
// KeyID/HMACKey below (HMACKey needs base64url-decoding first — ZeroSSL
// returns it base64url-encoded).
type ExternalAccountBinding struct {
	KeyID string
	// HMACKey is the raw (already base64url-decoded) MAC key used to sign
	// the externalAccountBinding JWS in the newAccount request.
	HMACKey []byte
}

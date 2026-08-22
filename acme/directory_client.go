package acme

import "fmt"

// DirectoryClient is a Client that will speak RFC 8555 (JWS-signed HTTPS
// requests, nonce handling, account/order/authorization/finalize/download
// endpoints discovered from DirectoryURL) to a real ACME server.
type DirectoryClient struct {
	// DirectoryURL is the ACME server's directory endpoint —
	// LetsEncryptProductionDirectory, LetsEncryptStagingDirectory,
	// ZeroSSLDirectory, or a third party's equivalent.
	DirectoryURL string

	// ExternalAccountBinding is required by some CAs (ZeroSSL; not Let's
	// Encrypt) to tie a new ACME account to an existing account on their
	// side. Leave nil for a CA that doesn't require it — RegisterAccount
	// then omits the field entirely, which Let's Encrypt requires (sending
	// it unsolicited is a request error, not silently ignored).
	ExternalAccountBinding *ExternalAccountBinding
}

func (c *DirectoryClient) RegisterAccount(account *Account) error {
	// TODO: POST DirectoryURL's "newAccount" endpoint with a JWS-signed
	// {"termsOfServiceAgreed": true} body, signed with account.PrivateKey
	// and (since no kid exists yet) an embedded "jwk". If
	// c.ExternalAccountBinding is set, add an "externalAccountBinding"
	// member: a JWS whose payload is account's public JWK, protected header
	// {"alg":"HS256","kid":eab.KeyID,"url":<newAccount URL>}, signed with
	// eab.HMACKey (RFC 8555 §7.3.4) — required by ZeroSSL, rejected by
	// Let's Encrypt if sent. Either a 201 (created) or a 200 (this key is
	// already registered — RFC 8555 §7.3.1) response carries the account
	// URL in the Location header; set account.URL to it either way.
	return fmt.Errorf("not implemented yet")
}

func (c *DirectoryClient) NewOrder(account *Account, domains []string) (*Order, error) {
	// TODO: POST DirectoryURL's "newOrder" endpoint with a
	// JWS-signed {"identifiers": [{"type":"dns","value":domain}, ...]}
	// body, signed with account.PrivateKey and account.URL as the kid.
	// Parse the order URL from the response's Location header and its
	// authorizations/finalize URLs from the body.
	return nil, fmt.Errorf("not implemented yet")
}

func (c *DirectoryClient) GetAuthorization(account *Account, authzURL string) (*Authorization, error) {
	// TODO: POST-as-GET authzURL (JWS-signed with account.URL as kid, empty
	// payload), parse status and challenges from the response body.
	return nil, fmt.Errorf("not implemented yet")
}

func (c *DirectoryClient) AcceptChallenge(account *Account, challenge *Challenge) error {
	// TODO: POST challenge.URL with a JWS-signed (kid: account.URL) "{}"
	// body, telling the server the prerequisite (the TXT record) is in
	// place.
	return fmt.Errorf("not implemented yet")
}

func (c *DirectoryClient) WaitAuthorizationValid(account *Account, authzURL string) (*Authorization, error) {
	// TODO: poll GetAuthorization(account, authzURL) with backoff
	// (honoring any Retry-After header) until Status is "valid" or
	// "invalid".
	return nil, fmt.Errorf("not implemented yet")
}

func (c *DirectoryClient) FinalizeOrder(account *Account, order *Order, csr []byte) error {
	// TODO: POST order.FinalizeURL with a JWS-signed {"csr": base64url(csr)}
	// body, then poll the order URL until Status is "valid" (or
	// "processing"/"invalid").
	return fmt.Errorf("not implemented yet")
}

func (c *DirectoryClient) DownloadCertificate(account *Account, order *Order) ([]byte, error) {
	// TODO: POST-as-GET the order's Certificate URL (present once
	// Status is "valid") and return the PEM chain body.
	return nil, fmt.Errorf("not implemented yet")
}

var _ Client = (*DirectoryClient)(nil)

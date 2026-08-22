// Package acme obtains certificates from an ACME server (RFC 8555), such as
// Let's Encrypt, using DNS-01 validation. solver.go owns the
// "_acme-challenge" TXT record naming convention and drives a dns.Provider
// (see the dns/ package, which has no ACME-specific knowledge of its own)
// to publish and remove that record to prove domain control; issue.go
// sequences a full order end-to-end against the Client interface below.
package acme

import "crypto/ecdsa"

// ACME directory endpoints for supported CAs. Staging has much higher rate
// limits and issues certificates untrusted by browsers — use it while
// developing against this package. ZeroSSL additionally requires an
// ExternalAccountBinding on DirectoryClient for registration; Let's Encrypt
// does not.
const (
	LetsEncryptProductionDirectory = "https://acme-v02.api.letsencrypt.org/directory"
	LetsEncryptStagingDirectory    = "https://acme-staging-v02.api.letsencrypt.org/directory"
	ZeroSSLDirectory               = "https://acme.zerossl.com/v2/DV90"
)

// Account is the ACME account key pair: it signs every request to the ACME
// server (RFC 8555 §6.2) and, via its public half, is hashed into every
// challenge's key authorization (see KeyAuthorization). An account is
// registered once (Client.RegisterAccount) and then reused indefinitely —
// see LoadOrCreateAccount, which persists both fields below so that doesn't
// happen on every run.
type Account struct {
	PrivateKey *ecdsa.PrivateKey
	// URL is the account resource URL the server returned from
	// RegisterAccount (RFC 8555's "kid"). Every request after registration
	// is signed with this kid rather than an embedded JWK, as the spec
	// requires; it's also what lets a later run recognize "this key already
	// has an account" without asking the server.
	URL string
}

// Order is an in-progress or completed certificate order (RFC 8555 §7.1.3)
// for one or more domain names.
type Order struct {
	URL         string
	Domains     []string
	AuthzURLs   []string
	FinalizeURL string
	Status      string // "pending", "ready", "processing", "valid", "invalid"
	// CertificateURL is where the issued certificate chain can be
	// downloaded (RFC 8555 §7.1.3's "certificate" field) — populated by
	// FinalizeOrder once the order reaches "valid", empty before then.
	// DownloadCertificate uses this rather than deriving it itself.
	CertificateURL string
}

// Authorization is the server's record of proving control over a single
// domain within an order (RFC 8555 §7.1.4), offering one or more ways
// (Challenges) to do so.
type Authorization struct {
	URL        string
	Domain     string
	Status     string // "pending", "valid", "invalid"
	Challenges []Challenge
}

// Challenge is one proposed way to satisfy an Authorization (RFC 8555
// §8). This package only ever acts on the "dns-01" type.
type Challenge struct {
	URL    string
	Type   string // "dns-01" for the challenge this package drives
	Token  string
	Status string // "pending", "processing", "valid", "invalid"
	// Error describes why the challenge validation failed, when Status is
	// "invalid" — the ACME server's problem document (RFC 8555 §8, §6.7),
	// formatted as "<type>: <detail>". Empty otherwise. This is the actual
	// reason a DNS-01 check failed (e.g. "urn:ietf:params:acme:error:dns:
	// DNS problem: NXDOMAIN looking up TXT for _acme-challenge.example.com"),
	// as opposed to just the terminal status.
	Error string
}

// DNS01Challenge returns auth's dns-01 challenge, if it offers one.
func DNS01Challenge(auth *Authorization) (Challenge, bool) {
	for _, c := range auth.Challenges {
		if c.Type == "dns-01" {
			return c, true
		}
	}
	return Challenge{}, false
}

// Client is the subset of ACME server operations needed to obtain a
// certificate via DNS-01 validation. A concrete implementation (see
// DirectoryClient) speaks RFC 8555 JWS-signed HTTPS to a real ACME
// directory; this interface is the seam that lets issue.go be exercised
// against a fake in tests.
type Client interface {
	// RegisterAccount ensures account.PrivateKey has an account on the
	// server and populates account.URL with it (RFC 8555 §7.3). Per spec,
	// registering an already-known key returns the existing account rather
	// than erroring or creating a duplicate, so this is safe to call again
	// for a key that's already registered — callers just shouldn't need to,
	// which is what LoadOrCreateAccount's persistence is for.
	RegisterAccount(account *Account) error

	// NewOrder starts an order for the given identifiers (domain names).
	NewOrder(account *Account, domains []string) (*Order, error)

	// GetAuthorization fetches the current state of one of order's
	// authorizations.
	GetAuthorization(account *Account, authzURL string) (*Authorization, error)

	// AcceptChallenge tells the server that challenge's prerequisite (for
	// dns-01, the TXT record) is in place, and validation may proceed. The
	// caller must have published the record first.
	AcceptChallenge(account *Account, challenge *Challenge) error

	// WaitAuthorizationValid polls authzURL until the authorization reaches
	// a terminal status (valid or invalid), and returns it. An "invalid"
	// terminal status is returned, not an error — the caller decides
	// whether that fails the whole order.
	WaitAuthorizationValid(account *Account, authzURL string) (*Authorization, error)

	// FinalizeOrder submits a DER-encoded CSR for a "ready" order.
	FinalizeOrder(account *Account, order *Order, csr []byte) error

	// DownloadCertificate returns the issued certificate chain (PEM) for an
	// order that has reached "valid" status after FinalizeOrder.
	DownloadCertificate(account *Account, order *Order) ([]byte, error)
}

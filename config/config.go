package config

import "slices"

type Config struct {
	Subjects   map[string]SubjectConfig    `toml:"subjects"`
	Identities map[string]IdentitiesConfig `toml:"identities"`
	// DNSAuthenticators names the ways this config can authenticate to a
	// DNS backend to satisfy an ACME DNS-01 challenge (which backend +
	// zone), analogous to Subjects — a reusable named entry an identity
	// opts into via IdentitiesConfig.DNSAuthenticator, rather than
	// repeating the DNS backend config on every identity that wants a
	// certificate from the same zone. This is deliberately a separate
	// concept from which ACME CA issues the certificate (see
	// IdentitiesConfig.AcmeProviders): a DNS authenticator only proves
	// domain control, it has no opinion on who signs the resulting
	// certificate, and the same one can be reused across identities that
	// pick different ACME providers.
	DNSAuthenticators map[string]DNSAuthenticatorConfig `toml:"dns_authenticators"`
	// AcmeProviders configures each ACME certificate authority this config
	// requests certificates from — currently just where its registered
	// account is persisted. Keyed by the CA identities reference via
	// IdentitiesConfig.AcmeProviders. An entry here is mandatory for every
	// CA any identity actually uses — see AcmeProviderConfig and
	// ensureAcmeProvidersValid/ensureAcmeReferencesValid (loader.go).
	AcmeProviders map[AcmeProvider]AcmeProviderConfig `toml:"acme_providers"`
}

// AcmeProvider identifies one ACME certificate authority this tool knows
// how to talk to. It's a defined string type rather than a bare string so
// that Go itself catches a typo'd/misspelled provider name in source code
// (an unknown *string* compiles fine; an unknown AcmeProvider constant
// doesn't exist to typo into). This does not replace config validation —
// config.toml's acme_providers entries still arrive as plain text from
// TOML and must be checked against Valid() at load time — it only makes
// the Go code that switches on/compares/maps by provider immune to a
// literal-string mismatch between files.
type AcmeProvider string

// The ACME certificate authorities this tool supports. See
// acme.LetsEncryptProductionDirectory/LetsEncryptStagingDirectory/
// ZeroSSLDirectory (acme/acme.go) for what each one resolves to.
const (
	LetsEncryptProduction AcmeProvider = "letsencrypt"
	LetsEncryptStaging    AcmeProvider = "letsencrypt_staging"
	ZeroSSL               AcmeProvider = "zerossl"
)

// AllAcmeProviders lists every AcmeProvider constant above, in display
// order. It's the single place that list exists — Valid() and every
// "supported: ..." validation error message (loader.go) both derive from
// it, rather than each keeping its own hand-typed copy that could drift
// out of sync with the constants (which is exactly the kind of mismatch
// this whole named-type exercise was meant to rule out). Adding, removing,
// or renaming a supported CA means editing this slice and nowhere else.
var AllAcmeProviders = []AcmeProvider{LetsEncryptProduction, LetsEncryptStaging, ZeroSSL}

// Valid reports whether p is one of AllAcmeProviders.
func (p AcmeProvider) Valid() bool {
	return slices.Contains(AllAcmeProviders, p)
}

// AcmeProviderConfig configures one ACME certificate authority: where its
// registered account (private key + account URL) is persisted. There is
// deliberately no default path — unlike a DNS authenticator's credential,
// which is only ever read, an ACME account is registered and then reused
// across every future run, so guessing wrong here risks two providers
// silently colliding on the same account state, or registering a fresh
// account nobody asked for. See acme.LoadOrCreateAccount.
type AcmeProviderConfig struct {
	// AccountPath is the base path (no extension), relative to the
	// storage.Storage root, where this provider's account is persisted:
	// "<AccountPath>.pem" (the account private key) and
	// "<AccountPath>.account_url" (the registered account URL). Required.
	AccountPath string `toml:"account_path"`
}

// DNSProviderType identifies which DNS backend a [dns_authenticators.<name>]
// entry authenticates to. Same rationale as AcmeProvider: a defined string
// type so Go itself catches a typo'd/misspelled backend name in source
// code — config.toml's "type" field still arrives as plain text and must
// be checked against Valid() at load time; this only protects the Go code
// that switches on/compares it afterward.
type DNSProviderType string

// The DNS backends this tool supports authenticating to.
const (
	Bunny   DNSProviderType = "bunny"
	Route53 DNSProviderType = "route53"
)

// AllDNSProviderTypes lists every DNSProviderType constant above, in
// display order — see AllAcmeProviders for why this exists instead of a
// hand-typed string list.
var AllDNSProviderTypes = []DNSProviderType{Bunny, Route53}

// Valid reports whether t is one of AllDNSProviderTypes.
func (t DNSProviderType) Valid() bool {
	return slices.Contains(AllDNSProviderTypes, t)
}

// DNSAuthenticatorConfig describes one way to satisfy an ACME DNS-01
// challenge: which DNS backend publishes the "_acme-challenge" TXT record,
// and which zone it's authorized to manage. Credentials are deliberately
// not stored here — they come from the environment (bunny.net's API key is
// always read from the BUNNYNET_API_KEY environment variable, see
// buildDNSProvider) or, for Route53, the standard AWS credential chain —
// since config.toml is plausibly checked into version control alongside
// everything else in this repo.
type DNSAuthenticatorConfig struct {
	// Type selects the DNS backend.
	Type DNSProviderType `toml:"type"`
	// Domain is the DNS zone (or subdomain) this authenticator is
	// authorized to manage records under. Every identity referencing it
	// must have a common_name/SAN within Domain — checked at config load
	// time, so a typo'd dns_authenticator reference or a domain outside
	// the zone a credential actually covers fails fast rather than at ACME
	// order time.
	Domain string `toml:"domain"`
	// Route53HostedZoneID is the AWS Route53 hosted zone ID that owns
	// Domain (Type == Route53 only). AWS credentials themselves come from
	// the environment/standard AWS config, not from this file.
	Route53HostedZoneID string `toml:"route53_hosted_zone_id"`
}

// SubjectConfig carries the X.501 Distinguished Name attributes applied to
// every certificate's Subject, beyond the per-identity CommonName. It maps
// directly onto the fields of crypto/x509/pkix.Name (excluding CommonName,
// which is per-identity, and Names/ExtraNames, which are raw ASN.1
// attribute overrides not exposed here).
type SubjectConfig struct {
	Organization       string `toml:"organization"`
	OrganizationalUnit string `toml:"organizational_unit"`
	Country            string `toml:"country"`
	Province           string `toml:"province"`
	Locality           string `toml:"locality"`
	StreetAddress      string `toml:"street_address"`
	PostalCode         string `toml:"postal_code"`
	// SerialNumber is the pkix.Name "serialNumber" Subject attribute (e.g. a
	// device/hardware serial) — distinct from the certificate's own
	// SerialNumber field, which is randomly generated per certificate (see
	// crypto.generateSerialNumber), not derived from this at all.
	SerialNumber string `toml:"serial_number"`
}

type IdentitiesConfig struct {
	CommonName              string   `toml:"common_name"`
	SubjectAlternativeNames []string `toml:"subject_alternative_names"`
	// IPAddresses becomes the certificate's IP SANs (x509.Certificate.IPAddresses),
	// alongside SubjectAlternativeNames' DNS SANs. Each entry must parse as
	// an IP address (e.g. "192.168.1.10").
	IPAddresses []string `toml:"ip_addresses"`
	OutputDir   string   `toml:"output_dir"`
	SignedBy    string   `toml:"signed_by"`
	IsCA        bool     `toml:"is_ca"`
	// SubjectReference names the [subjects.<name>] entry this identity's
	// certificate takes its Organization/Country/etc. from. Empty means
	// "default" — the entry named "default", if any (missing is tolerated
	// for that implicit fallback only; an explicit reference to a
	// non-existent subject is a config error).
	SubjectReference string `toml:"subject_reference"`
	// ValidityDays is how many days the certificate is valid for, starting
	// from generation time. Defaults to 365 if zero/unset.
	ValidityDays int `toml:"validity_days"`
	// ExtendedKeyUsages selects the certificate's Extended Key Usage by
	// name — supported values: server_auth, client_auth, code_signing,
	// email_protection, time_stamping, ocsp_signing. If left empty, a
	// non-CA identity defaults to ["server_auth"]; a CA identity defaults
	// to none (unrestricted), the normal case for a CA.
	ExtendedKeyUsages []string `toml:"extended_key_usages"`
	// MaxPathLen constrains how many intermediate CAs may appear below this
	// one in a chain. Only meaningful when IsCA is true. nil (the default)
	// means unconstrained; 0 means this CA may only sign leaf/end-entity
	// certificates, not further CAs.
	MaxPathLen *int `toml:"max_path_len"`
	// DNSAuthenticator names a [dns_authenticators.<name>] entry this
	// identity should use to prove domain control for one or more
	// additional, publicly-trusted ACME certificates — alongside, not
	// instead of, the certificate SignedBy (or self-signing) produces.
	// Empty (the default) means no ACME certificate is requested for this
	// identity. This is independent of SignedBy: an identity can be both
	// locally CA-signed and separately ACME-issued, each producing its own
	// output file. DNSAuthenticator only says how domain control is
	// proven — which CA(s) actually issue the certificate is
	// AcmeProviders, a separate choice.
	DNSAuthenticator string `toml:"dns_authenticator"`
	// AcmeProviders lists which ACME certificate authorities to request a
	// certificate from, using DNSAuthenticator to prove domain control for
	// each: any of AcmeProvider's defined constants, no duplicates, each
	// with a matching [acme_providers.<name>] entry in Config.AcmeProviders
	// — a name without one is a config error, not a default. Required
	// (non-empty) whenever DNSAuthenticator is set — deliberately no
	// default CA, so a config always says explicitly which one(s) it wants
	// rather than silently landing on a particular choice. One certificate
	// is requested and written per entry (see
	// createOrRetrieveAcmeCertificate), so an identity can hold both a
	// LetsEncryptProduction and a ZeroSSL certificate side by side.
	// Consider listing LetsEncryptStaging while proving out a new
	// dns_authenticator — much higher rate limits and certificates
	// browsers don't trust — before adding LetsEncryptProduction once it's
	// known-good.
	AcmeProviders []AcmeProvider `toml:"acme_providers"`
}

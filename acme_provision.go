package main

import (
	"encoding/base64"
	"fmt"
	"os"

	"homelink-utilities/acme"
	"homelink-utilities/config"
	"homelink-utilities/crypto"
	"homelink-utilities/dns"
	"homelink-utilities/storage"
)

// bunnyAPIKeyEnv is the environment variable the bunny.net account API key
// is always read from — never from config.toml, which is plausibly
// version-controlled.
const bunnyAPIKeyEnv = "BUNNYNET_API_KEY"

// buildDNSProvider turns authenticator's config into the dns.Provider it
// describes. Credentials are read from the environment (bunny) or come
// from the standard AWS credential chain (route53) at this point, never
// from config.toml itself.
func buildDNSProvider(authenticator config.DNSAuthenticatorConfig) (dns.Provider, error) {
	switch authenticator.Type {
	case config.Bunny:
		apiKey := os.Getenv(bunnyAPIKeyEnv)
		if apiKey == "" {
			return nil, fmt.Errorf("bunny dns authenticator: environment variable %q is not set", bunnyAPIKeyEnv)
		}
		return &dns.BunnyDNS{APIKey: apiKey}, nil
	case config.Route53:
		return &dns.Route53DNS{HostedZoneID: authenticator.Route53HostedZoneID}, nil
	default:
		// Unreachable: ensureDNSAuthenticatorsValid already rejects
		// unknown types at config load time.
		return nil, fmt.Errorf("unknown dns authenticator type %q", authenticator.Type)
	}
}

// acmeDirectoryURL resolves an AcmeProvider to its ACME directory endpoint.
// The account storage path, unlike the directory URL, isn't derived here:
// it's a mandatory config (config.AcmeProviderConfig.AccountPath), not a
// convention this package picks for you — see acmeCAs.get.
func acmeDirectoryURL(acmeProvider config.AcmeProvider) string {
	switch acmeProvider {
	case config.LetsEncryptProduction:
		return acme.LetsEncryptProductionDirectory
	case config.ZeroSSL:
		return acme.ZeroSSLDirectory
	default: // config.LetsEncryptStaging; ensureAcmeProvidersValid already
		// rejects anything else at config load time.
		return acme.LetsEncryptStagingDirectory
	}
}

// ZeroSSL External Account Binding credentials, read from the environment
// for the same reason bunny.net's API key is: these are secrets, not
// configuration that belongs in config.toml.
const (
	zeroSSLEABKeyIDEnv   = "ZEROSSL_EAB_KID"
	zeroSSLEABHMACKeyEnv = "ZEROSSL_EAB_HMAC_KEY"
)

// loadZeroSSLEAB reads ZeroSSL's External Account Binding credentials (see
// acme.ExternalAccountBinding) from the environment. ZEROSSL_EAB_HMAC_KEY
// is expected base64url-encoded, matching what ZeroSSL's dashboard/API
// hands out.
func loadZeroSSLEAB() (*acme.ExternalAccountBinding, error) {
	keyID := os.Getenv(zeroSSLEABKeyIDEnv)
	encodedHMACKey := os.Getenv(zeroSSLEABHMACKeyEnv)
	if keyID == "" || encodedHMACKey == "" {
		return nil, fmt.Errorf("zerossl acme provider requires %s and %s to be set", zeroSSLEABKeyIDEnv, zeroSSLEABHMACKeyEnv)
	}

	hmacKey, err := base64.RawURLEncoding.DecodeString(encodedHMACKey)
	if err != nil {
		return nil, fmt.Errorf("decode %s: %w", zeroSSLEABHMACKeyEnv, err)
	}

	return &acme.ExternalAccountBinding{KeyID: keyID, HMACKey: hmacKey}, nil
}

// acmeCA bundles the ACME Client and registered Account for one ACME
// provider (letsencrypt/letsencrypt_staging/zerossl).
type acmeCA struct {
	client  acme.Client
	account *acme.Account
}

// acmeCAs lazily builds and caches an acmeCA per ACME provider name for the
// lifetime of one run — an ACME account isn't scoped to a domain (see
// acme.LoadOrCreateAccount's doc), so every identity requesting a
// certificate from the same ACME provider shares one registration rather
// than each loading/registering its own.
type acmeCAs struct {
	store     storage.Storage
	providers map[config.AcmeProvider]config.AcmeProviderConfig
	byName    map[config.AcmeProvider]*acmeCA
}

func newAcmeCAs(store storage.Storage, providers map[config.AcmeProvider]config.AcmeProviderConfig) *acmeCAs {
	return &acmeCAs{store: store, providers: providers, byName: make(map[config.AcmeProvider]*acmeCA)}
}

func (c *acmeCAs) get(acmeProvider config.AcmeProvider) (*acmeCA, error) {
	if ca, ok := c.byName[acmeProvider]; ok {
		return ca, nil
	}

	providerConfig, ok := c.providers[acmeProvider]
	if !ok {
		// Unreachable: ensureAcmeReferencesValid already checked every
		// identity's acme_providers entries have a matching
		// [acme_providers.<name>] entry at config load time.
		return nil, fmt.Errorf("no [acme_providers.%s] entry configured (account_path is required)", acmeProvider)
	}

	client := &acme.DirectoryClient{DirectoryURL: acmeDirectoryURL(acmeProvider)}

	if acmeProvider == config.ZeroSSL {
		eab, err := loadZeroSSLEAB()
		if err != nil {
			return nil, err
		}
		client.ExternalAccountBinding = eab
	}

	account, err := acme.LoadOrCreateAccount(c.store, providerConfig.AccountPath, client)
	if err != nil {
		return nil, fmt.Errorf("load or create acme account for provider %q: %w", acmeProvider, err)
	}

	ca := &acmeCA{client: client, account: account}
	c.byName[acmeProvider] = ca
	return ca, nil
}

// createOrRetrieveAcmeCertificate obtains one additional ACME-issued
// certificate for identity per entry in its acme_providers (required,
// non-empty whenever DNSAuthenticator is set — see
// ensureAcmeReferencesValid), each written to
// "<output_dir>.acme.<provider>.crt". This is independent of, and
// alongside, whatever createOrRetrieveCertificate
// produces from the local CA — an identity can have both, and can hold
// certificates from more than one ACME provider side by side.
// DNSAuthenticator says how domain control is proven, shared across every
// provider in the list; each acme_providers entry says which CA actually
// issues that particular certificate.
//
// Like the local-CA flow, an existing "<output_dir>.acme.<provider>.crt"
// is left on-disk and not re-requested — this tool does not renew ACME
// certificates automatically (yet); delete the file to force reissuance
// for that provider.
func createOrRetrieveAcmeCertificate(
	cfg *config.Config, identityKey string, identity config.IdentitiesConfig,
	store storage.Storage, identities *IdentityStore, cas *acmeCAs) error {

	if identity.DNSAuthenticator == "" {
		return nil
	}

	authenticatorConfig, ok := cfg.DNSAuthenticators[identity.DNSAuthenticator]
	if !ok {
		// Unreachable: ensureAcmeReferencesValid already checked this
		// reference at config load time.
		return fmt.Errorf("identity %q references unknown dns authenticator %q", identityKey, identity.DNSAuthenticator)
	}

	// identity.AcmeProviders is guaranteed non-empty here: ensureAcmeReferencesValid
	// requires at least one entry whenever DNSAuthenticator is set, rather
	// than silently defaulting to any particular CA.
	for _, acmeProvider := range identity.AcmeProviders {
		if err := createOrRetrieveAcmeCertificateFor(identityKey, identity, authenticatorConfig, acmeProvider, store, identities, cas); err != nil {
			return err
		}
	}

	return nil
}

// createOrRetrieveAcmeCertificateFor obtains identity's certificate from
// one specific acmeProvider, see createOrRetrieveAcmeCertificate.
func createOrRetrieveAcmeCertificateFor(identityKey string, identity config.IdentitiesConfig,
	authenticatorConfig config.DNSAuthenticatorConfig, acmeProvider config.AcmeProvider,
	store storage.Storage, identities *IdentityStore, cas *acmeCAs) error {

	certFile := identity.OutputDir + ".acme." + string(acmeProvider) + ".crt"

	exists, err := store.Exists(certFile)
	if err != nil {
		return err
	}
	if exists {
		fmt.Printf("ACME certificate for %s (%s) already exists, skipping\n", identityKey, acmeProvider)
		return nil
	}

	dnsProvider, err := buildDNSProvider(authenticatorConfig)
	if err != nil {
		return fmt.Errorf("identity %q: build dns authenticator %q: %w", identityKey, identity.DNSAuthenticator, err)
	}

	ca, err := cas.get(acmeProvider)
	if err != nil {
		return fmt.Errorf("identity %q: %w", identityKey, err)
	}

	key, ok := identities.GetPrivateKey(identityKey)
	if !ok {
		return fmt.Errorf("identity %q: private key not found", identityKey)
	}

	csr, err := crypto.CreateCertificateSigningRequest(key, identity)
	if err != nil {
		return fmt.Errorf("identity %q: %w", identityKey, err)
	}

	domains := config.IdentityDomains(identity)
	fmt.Printf("Requesting ACME certificate for %s (domains=%v, acme_provider=%q, dns_authenticator=%q)\n",
		identityKey, domains, acmeProvider, identity.DNSAuthenticator)

	solver := &acme.DNS01Solver{Provider: dnsProvider}
	certPEM, err := acme.ObtainCertificate(ca.client, solver, ca.account, domains, csr)
	if err != nil {
		return fmt.Errorf("identity %q: obtain acme certificate from %q: %w", identityKey, acmeProvider, err)
	}

	if err := store.WriteFile(certFile, certPEM); err != nil {
		return err
	}

	return nil
}

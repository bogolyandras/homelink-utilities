package config

import (
	"fmt"
	"os"
	"strings"

	"github.com/pelletier/go-toml/v2"
)

const configFile = "config.toml"

// ReadConfig loads and validates config.toml from the current working
// directory.
func ReadConfig() (*Config, error) {
	return LoadConfig(configFile)
}

// LoadConfig reads and validates the TOML config at path.
func LoadConfig(path string) (*Config, error) {
	configFileBytes, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read config %s: %w", path, err)
	}

	var cfg Config
	if err := toml.Unmarshal(configFileBytes, &cfg); err != nil {
		return nil, fmt.Errorf("failed to parse config %s: %w", path, err)
	}

	if err := ensureNoClashWithOutputDirectories(&cfg); err != nil {
		return nil, fmt.Errorf("invalid config %s: %w", path, err)
	}

	if err := ensureSubjectReferencesExist(&cfg); err != nil {
		return nil, fmt.Errorf("invalid config %s: %w", path, err)
	}

	if err := ensureDNSAuthenticatorsValid(&cfg); err != nil {
		return nil, fmt.Errorf("invalid config %s: %w", path, err)
	}

	if err := ensureAcmeProvidersValid(&cfg); err != nil {
		return nil, fmt.Errorf("invalid config %s: %w", path, err)
	}

	if err := ensureAcmeReferencesValid(&cfg); err != nil {
		return nil, fmt.Errorf("invalid config %s: %w", path, err)
	}

	return &cfg, nil
}

func ensureNoClashWithOutputDirectories(c *Config) error {
	outputDirs := make(map[string]string, len(c.Identities))

	for key, identity := range c.Identities {
		if identity.OutputDir == "" {
			return fmt.Errorf("identity %q has an empty output_dir", key)
		}

		if owner, clash := outputDirs[identity.OutputDir]; clash {
			return fmt.Errorf("identities %q and %q both use output_dir %q", owner, key, identity.OutputDir)
		}
		outputDirs[identity.OutputDir] = key
	}

	return nil
}

// ensureSubjectReferencesExist checks that every identity's explicit
// subject_reference names a [subjects.<name>] entry that actually exists.
// The implicit "default" fallback (used when subject_reference is empty) is
// not checked here — a missing "default" is tolerated elsewhere, since it
// just yields an empty Subject rather than an error.
func ensureSubjectReferencesExist(c *Config) error {
	for key, identity := range c.Identities {
		if identity.SubjectReference == "" {
			continue
		}
		if _, ok := c.Subjects[identity.SubjectReference]; !ok {
			return fmt.Errorf("identity %q references unknown subject %q", key, identity.SubjectReference)
		}
	}

	return nil
}

// quotedNames formats items — AllAcmeProviders/AllDNSProviderTypes, or any
// ~string-typed slice — as a comma-separated, individually-quoted list for
// "supported: ..." validation error messages, e.g. `"a", "b", "c"`. Always
// derived from the actual constants (see AllAcmeProviders' doc) rather
// than a hand-typed copy, so the two can't drift apart.
func quotedNames[T ~string](items []T) string {
	quoted := make([]string, len(items))
	for i, item := range items {
		quoted[i] = fmt.Sprintf("%q", item)
	}
	return strings.Join(quoted, ", ")
}

// ensureDNSAuthenticatorsValid checks that every [dns_authenticators.<name>]
// entry is internally consistent: a known Type, a non-empty Domain, and
// whatever extra field its Type requires (Route53HostedZoneID for Route53;
// Bunny needs nothing else here since its credential comes from the
// environment at use time, not from config).
func ensureDNSAuthenticatorsValid(c *Config) error {
	for name, authenticator := range c.DNSAuthenticators {
		if authenticator.Domain == "" {
			return fmt.Errorf("dns authenticator %q has an empty domain", name)
		}
		if !authenticator.Type.Valid() {
			return fmt.Errorf("dns authenticator %q has unknown type %q (supported: %s)", name, authenticator.Type, quotedNames(AllDNSProviderTypes))
		}
		if authenticator.Type == Route53 && authenticator.Route53HostedZoneID == "" {
			return fmt.Errorf("dns authenticator %q has type \"route53\" but no route53_hosted_zone_id", name)
		}
	}

	return nil
}

// ensureAcmeProvidersValid checks that every [acme_providers.<name>] entry
// names one of the CAs this tool knows how to talk to, and sets a
// non-empty account_path — there is no default path (see
// AcmeProviderConfig's doc for why), so a present-but-incomplete entry is
// as much a config error as a missing one.
func ensureAcmeProvidersValid(c *Config) error {
	for name, provider := range c.AcmeProviders {
		if !name.Valid() {
			return fmt.Errorf("acme provider %q is not a supported CA (supported: %s)", name, quotedNames(AllAcmeProviders))
		}
		if provider.AccountPath == "" {
			return fmt.Errorf("acme provider %q has an empty account_path", name)
		}
	}

	return nil
}

// ensureAcmeReferencesValid checks that every identity's dns_authenticator
// (if set) names an existing [dns_authenticators.<name>] entry, that it
// lists at least one acme_providers entry — no silent default CA, callers
// say explicitly which they want — each one naming an existing
// [acme_providers.<name>] entry (configuring where that CA's account is
// persisted is mandatory, not defaulted — see AcmeProviderConfig) with no
// duplicates, and that the identity's own domain names actually fall
// within the DNS authenticator's authorized zone — a credential scoped to
// one zone should not silently be asked to manage records in another.
func ensureAcmeReferencesValid(c *Config) error {
	for key, identity := range c.Identities {
		if identity.DNSAuthenticator == "" {
			continue
		}

		authenticator, ok := c.DNSAuthenticators[identity.DNSAuthenticator]
		if !ok {
			return fmt.Errorf("identity %q references unknown dns authenticator %q", key, identity.DNSAuthenticator)
		}

		if len(identity.AcmeProviders) == 0 {
			return fmt.Errorf("identity %q sets dns_authenticator but has no acme_providers (supported: %s)", key, quotedNames(AllAcmeProviders))
		}

		seenAcmeProviders := make(map[AcmeProvider]bool, len(identity.AcmeProviders))
		for _, acmeProvider := range identity.AcmeProviders {
			if !acmeProvider.Valid() {
				return fmt.Errorf("identity %q has unknown acme_providers entry %q (supported: %s)", key, acmeProvider, quotedNames(AllAcmeProviders))
			}
			if _, ok := c.AcmeProviders[acmeProvider]; !ok {
				return fmt.Errorf("identity %q references acme provider %q, which has no [acme_providers.%s] entry (account_path is required — see AGENTS.md/README.md)", key, acmeProvider, acmeProvider)
			}
			if seenAcmeProviders[acmeProvider] {
				return fmt.Errorf("identity %q lists acme_providers entry %q more than once", key, acmeProvider)
			}
			seenAcmeProviders[acmeProvider] = true
		}

		for _, domain := range IdentityDomains(identity) {
			if !withinDomain(domain, authenticator.Domain) {
				return fmt.Errorf("identity %q has domain %q outside dns authenticator %q's domain %q", key, domain, identity.DNSAuthenticator, authenticator.Domain)
			}
		}
	}

	return nil
}

// withinDomain reports whether name is apex itself or a subdomain of it.
func withinDomain(name, apex string) bool {
	return name == apex || strings.HasSuffix(name, "."+apex)
}

// IdentityDomains returns identity's CommonName followed by its
// SubjectAlternativeNames, deduplicated — the set of DNS identifiers an
// ACME order is requested for (see acme_provision.go in the main package).
// IPAddresses are excluded: ACME DNS-01 identifies domains, not IPs.
func IdentityDomains(identity IdentitiesConfig) []string {
	domains := make([]string, 0, len(identity.SubjectAlternativeNames)+1)
	seen := make(map[string]bool, cap(domains))
	add := func(name string) {
		if name == "" || seen[name] {
			return
		}
		seen[name] = true
		domains = append(domains, name)
	}

	add(identity.CommonName)
	for _, san := range identity.SubjectAlternativeNames {
		add(san)
	}

	return domains
}

// ResolveSubject returns the SubjectConfig identity should use: the one
// named by its subject_reference, or "default" if that's empty.
func ResolveSubject(cfg *Config, identity IdentitiesConfig) SubjectConfig {
	subjectName := identity.SubjectReference
	if subjectName == "" {
		subjectName = "default"
	}
	return cfg.Subjects[subjectName]
}

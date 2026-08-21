package config

type Config struct {
	Subjects   map[string]SubjectConfig    `toml:"subjects"`
	Identities map[string]IdentitiesConfig `toml:"identities"`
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
	// SerialNumber field, which this tool always sets to 1.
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
}

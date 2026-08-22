// Package dns abstracts publishing and removing a TXT record at a given
// fully-qualified name within whatever DNS zone(s) a credential has access
// to. It carries no ACME-specific knowledge itself — acme.DNS01Solver
// (acme/solver.go) is the caller that decides what name (the
// "_acme-challenge" label, RFC 8555 §8.4) and value to publish in order to
// complete a DNS-01 challenge; concrete providers (bunny, aws) live
// alongside this file.
package dns

// Provider manages TXT records within whatever DNS zone(s) its credential
// (an account API key, an IAM role scoped to a hosted zone, etc.) has
// access to.
type Provider interface {
	// CreateTXTRecord publishes a TXT record at the fully-qualified name
	// (e.g. "_acme-challenge.example.com" or
	// "_acme-challenge.sub.example.com") with the given value, and returns
	// an opaque identifier for later removal via DeleteTXTRecord.
	//
	// Implementations resolve which zone owns name (e.g. by suffix match
	// against the zones the credential can see) and construct whatever
	// zone-relative record name their API expects from that — e.g.
	// "_acme-challenge" if name's zone-relative part is just the apex,
	// "_acme-challenge.sub" if name is "_acme-challenge.sub.<apex>", and
	// so on.
	//
	// The returned identifier's shape is up to the implementation —
	// bunny.net returns a real record ID, while a provider without one
	// (e.g. Route53, which addresses a record set by name+type+value
	// rather than by ID) may encode whatever it needs into the string
	// instead.
	//
	// Implementations must allow multiple records to coexist at this name:
	// ACME's DNS-01 wildcard order shares "_acme-challenge.<domain>" with
	// its apex counterpart, and both need their own TXT value present at
	// once.
	CreateTXTRecord(name, value string) (recordID string, err error)

	// DeleteTXTRecord removes the record previously returned by
	// CreateTXTRecord for name. ACME cleanup runs best-effort, so
	// implementations should treat an already-deleted record as success
	// rather than an error.
	DeleteTXTRecord(name, recordID string) error
}

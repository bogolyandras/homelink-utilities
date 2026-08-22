package acme

import (
	"crypto/ecdsa"
	"strings"

	"homelink-utilities/dns"
)

// dns01ChallengeLabel is the record label RFC 8555 §8.4 mandates for
// DNS-01 validation, prepended to the domain being validated. This package
// owns that naming convention — dns.Provider implementations only ever see
// the already-assembled fully-qualified name, never domain/label
// separately.
const dns01ChallengeLabel = "_acme-challenge"

// DNS01Solver satisfies dns-01 challenges by publishing and removing
// "_acme-challenge" TXT records through a dns.Provider. A wildcard
// identifier ("*.example.com") and its apex counterpart ("example.com")
// resolve to the same record name — dns.Provider implementations must
// allow both challenges' TXT values to coexist there at once (see
// dns.Provider's doc).
type DNS01Solver struct {
	Provider dns.Provider
}

// Present computes the TXT record value for challenge and publishes it via
// the underlying dns.Provider, returning the record identifier CleanUp
// needs to remove it again.
func (s *DNS01Solver) Present(domain string, challenge *Challenge, accountKey *ecdsa.PublicKey) (recordID string, err error) {
	keyAuth, err := KeyAuthorization(challenge.Token, accountKey)
	if err != nil {
		return "", err
	}
	value := DNS01RecordValue(keyAuth)

	return s.Provider.CreateTXTRecord(challengeRecordName(domain), value)
}

// CleanUp removes the TXT record Present created for domain.
func (s *DNS01Solver) CleanUp(domain, recordID string) error {
	return s.Provider.DeleteTXTRecord(challengeRecordName(domain), recordID)
}

// challengeRecordName derives the fully-qualified "_acme-challenge" TXT
// record name RFC 8555 §8.4 requires to validate domain, stripping a
// wildcard "*." prefix first — a wildcard order and its apex counterpart
// share the same challenge record, so both must map to the same name.
func challengeRecordName(domain string) string {
	return dns01ChallengeLabel + "." + strings.TrimPrefix(domain, "*.")
}

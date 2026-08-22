package dns

import "fmt"

// Route53DNS manages TXT records through the AWS Route53
// ChangeResourceRecordSets API, using IAM credentials scoped to
// HostedZoneID (route53:ChangeResourceRecordSets, route53:GetChange).
type Route53DNS struct {
	// HostedZoneID is the Route53 hosted zone ID that owns the domains
	// this provider will be asked to manage records for.
	HostedZoneID string
}

func (r *Route53DNS) CreateTXTRecord(name, value string) (string, error) {
	// TODO: name is already the fully-qualified record name (e.g.
	// "_acme-challenge.sub.example.com") — no need to derive it here, just
	// call ChangeResourceRecordSets with Action: UPSERT, a TXT
	// ResourceRecordSet named name + ".", low TTL, and ResourceRecords:
	// [{Value: `"`+value+`"`}] (TXT values are quoted). Poll GetChange
	// until INSYNC. Route53 has no per-record ID, so encode whatever
	// DeleteTXTRecord needs for cleanup (name/value) into recordID.
	return "", fmt.Errorf("not implemented yet")
}

func (r *Route53DNS) DeleteTXTRecord(name, recordID string) error {
	// TODO: ChangeResourceRecordSets with Action: DELETE, reconstructing
	// the same ResourceRecordSet (name/type/TTL/value) from recordID —
	// Route53 requires the exact record back to delete it.
	return fmt.Errorf("not implemented yet")
}

var _ Provider = (*Route53DNS)(nil)

package acme

import (
	"fmt"
	"time"
)

// dnsPropagationDelay is how long authorizeDomain waits after publishing
// the "_acme-challenge" TXT record before telling the ACME server to
// validate it. A dns.Provider's write returning success doesn't mean the
// record is queryable yet — bunny.net (and DNS backends generally) need a
// short window to propagate to the nameservers the ACME server's resolver
// actually queries. Without this, AcceptChallenge often races ahead of
// propagation and fails with a spurious "No TXT record found" even though
// the record was written correctly.
const dnsPropagationDelay = 5 * time.Second

// ObtainCertificate runs a full ACME order to completion using DNS-01
// validation: it starts an order for domains, presents and cleans up a
// "_acme-challenge" TXT record (via solver) for each one, waits for every
// authorization to become valid, finalizes the order with csr, and returns
// the issued certificate chain (PEM).
//
// account should come from LoadOrCreateAccount, not a freshly-generated
// *Account — reusing a persisted, already-registered account avoids
// registering a new ACME account on every call/run.
//
// It's written against the Client and dns.Provider interfaces, so it works
// as soon as both have real implementations (see DirectoryClient and the
// dns/ package's providers) — nothing here is provider-specific.
func ObtainCertificate(client Client, solver *DNS01Solver, account *Account, domains []string, csr []byte) ([]byte, error) {
	if len(domains) == 0 {
		return nil, fmt.Errorf("obtain certificate: no domains given")
	}

	order, err := client.NewOrder(account, domains)
	if err != nil {
		return nil, fmt.Errorf("new order: %w", err)
	}

	for i, authzURL := range order.AuthzURLs {
		if err := authorizeDomain(client, solver, account, authzURL); err != nil {
			return nil, fmt.Errorf("authorize %q: %w", domainFor(domains, i), err)
		}
	}

	if err := client.FinalizeOrder(account, order, csr); err != nil {
		return nil, fmt.Errorf("finalize order: %w", err)
	}

	cert, err := client.DownloadCertificate(account, order)
	if err != nil {
		return nil, fmt.Errorf("download certificate: %w", err)
	}

	return cert, nil
}

// authorizeDomain drives a single authorization through its dns-01
// challenge: publish the TXT record, tell the server to validate, wait for
// the result, and clean the record up regardless of outcome.
func authorizeDomain(client Client, solver *DNS01Solver, account *Account, authzURL string) error {
	auth, err := client.GetAuthorization(account, authzURL)
	if err != nil {
		return fmt.Errorf("get authorization: %w", err)
	}
	if auth.Status == "valid" {
		return nil // already satisfied (e.g. re-using an order)
	}

	challenge, ok := DNS01Challenge(auth)
	if !ok {
		return fmt.Errorf("no dns-01 challenge offered for %q", auth.Domain)
	}

	recordID, err := solver.Present(auth.Domain, &challenge, &account.PrivateKey.PublicKey)
	if err != nil {
		return fmt.Errorf("present dns-01 challenge: %w", err)
	}
	defer func() {
		// Best-effort cleanup: a failure here doesn't invalidate the
		// certificate, so it's logged by the caller rather than returned.
		_ = solver.CleanUp(auth.Domain, recordID)
	}()

	time.Sleep(dnsPropagationDelay)

	if err := client.AcceptChallenge(account, &challenge); err != nil {
		return fmt.Errorf("accept challenge: %w", err)
	}

	validated, err := client.WaitAuthorizationValid(account, authzURL)
	if err != nil {
		return fmt.Errorf("wait for validation: %w", err)
	}
	if validated.Status != "valid" {
		// The authorization's own status rarely says why it failed — the
		// dns-01 challenge's own status/error usually does (e.g. the TXT
		// record wasn't found, or didn't match), so surface that instead
		// of just "invalid" whenever it's available.
		if failed, ok := DNS01Challenge(validated); ok && failed.Error != "" {
			return fmt.Errorf("authorization ended in status %q: dns-01 challenge %s: %s", validated.Status, failed.Status, failed.Error)
		}
		return fmt.Errorf("authorization ended in status %q", validated.Status)
	}

	return nil
}

// domainFor returns domains[i] if in range, otherwise a placeholder — used
// only to annotate an error, so an out-of-range index (which shouldn't
// happen if order.AuthzURLs and domains stay in sync) degrades gracefully.
func domainFor(domains []string, i int) string {
	if i < 0 || i >= len(domains) {
		return "<unknown>"
	}
	return domains[i]
}

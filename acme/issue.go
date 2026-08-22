package acme

import (
	"fmt"
	"time"
)

// dnsPropagationDelay is how long ObtainCertificate waits, once, after
// publishing every authorization's "_acme-challenge" TXT record before
// telling the ACME server to start validating any of them. A dns.Provider
// write returning success doesn't mean the record is queryable yet —
// bunny.net (and DNS backends generally) need a short window to propagate
// to the nameservers the ACME server's resolver actually queries. Without
// this, AcceptChallenge often races ahead of propagation and fails with a
// spurious "No TXT record found" even though the record was written
// correctly.
const dnsPropagationDelay = 5 * time.Second

// ObtainCertificate runs a full ACME order to completion using DNS-01
// validation: it starts an order for domains, presents every
// authorization's "_acme-challenge" TXT record, waits once for
// propagation, then accepts and waits for every authorization to become
// valid, finalizes the order with csr, and returns the issued certificate
// chain (PEM).
//
// All records are presented before any challenge is accepted, and none
// are cleaned up until every authorization has been resolved (or the
// whole attempt has failed) — not one-domain-at-a-time. This matters
// whenever two of domains' DNS-01 challenges land on the same record name,
// which happens whenever an order covers both a domain and its wildcard
// ("example.com" + "*.example.com" both need
// "_acme-challenge.example.com"): presenting, validating, and deleting one
// before the other is even created means the two never coexist, so the
// second one races bunny.net's/the resolver's caching of the first one's
// now-deleted value instead of ever seeing its own.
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

	presented, err := presentAll(client, solver, account, order.AuthzURLs, domains)
	defer cleanUpAll(solver, presented)
	if err != nil {
		return nil, err
	}

	if len(presented) > 0 {
		time.Sleep(dnsPropagationDelay)
	}

	if err := acceptAll(client, account, presented); err != nil {
		return nil, err
	}

	if err := waitAllValid(client, account, presented); err != nil {
		return nil, err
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

// presentedChallenge is one authorization's dns-01 challenge, published and
// awaiting acceptance/validation.
type presentedChallenge struct {
	authzURL  string
	domain    string // auth.Domain — wildcard prefix already stripped by the server
	challenge Challenge
	recordID  string
}

// presentAll fetches every authorization in authzURLs and, for each one not
// already valid (e.g. reused from an earlier order against the same
// account/domain), publishes its dns-01 TXT record. It returns every
// challenge it successfully presented — even when it returns an error —
// so the caller can still clean up whatever was written before the
// failure.
func presentAll(client Client, solver *DNS01Solver, account *Account, authzURLs, domains []string) ([]presentedChallenge, error) {
	var presented []presentedChallenge

	for i, authzURL := range authzURLs {
		auth, err := client.GetAuthorization(account, authzURL)
		if err != nil {
			return presented, fmt.Errorf("authorize %q: get authorization: %w", domainFor(domains, i), err)
		}
		if auth.Status == "valid" {
			continue // already satisfied
		}

		challenge, ok := DNS01Challenge(auth)
		if !ok {
			return presented, fmt.Errorf("authorize %q: no dns-01 challenge offered for %q", domainFor(domains, i), auth.Domain)
		}

		recordID, err := solver.Present(auth.Domain, &challenge, &account.PrivateKey.PublicKey)
		if err != nil {
			return presented, fmt.Errorf("authorize %q: present dns-01 challenge: %w", domainFor(domains, i), err)
		}

		presented = append(presented, presentedChallenge{
			authzURL:  authzURL,
			domain:    auth.Domain,
			challenge: challenge,
			recordID:  recordID,
		})
	}

	return presented, nil
}

// acceptAll tells the server every presented challenge's TXT record is in
// place and validation may proceed.
func acceptAll(client Client, account *Account, presented []presentedChallenge) error {
	for _, p := range presented {
		if err := client.AcceptChallenge(account, &p.challenge); err != nil {
			return fmt.Errorf("authorize %q: accept challenge: %w", p.domain, err)
		}
	}
	return nil
}

// waitAllValid waits for every presented authorization to reach a terminal
// status, returning the first failure's reason (but still waiting out —
// not aborting early on — the others, so their state is settled before
// cleanUpAll runs).
func waitAllValid(client Client, account *Account, presented []presentedChallenge) error {
	var firstErr error
	for _, p := range presented {
		validated, err := client.WaitAuthorizationValid(account, p.authzURL)
		if err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("authorize %q: wait for validation: %w", p.domain, err)
			}
			continue
		}
		if validated.Status != "valid" && firstErr == nil {
			// The authorization's own status rarely says why it failed —
			// the dns-01 challenge's own status/error usually does (e.g.
			// the TXT record wasn't found, or didn't match), so surface
			// that instead of just "invalid" whenever it's available.
			if failed, ok := DNS01Challenge(validated); ok && failed.Error != "" {
				firstErr = fmt.Errorf("authorize %q: authorization ended in status %q: dns-01 challenge %s: %s", p.domain, validated.Status, failed.Status, failed.Error)
			} else {
				firstErr = fmt.Errorf("authorize %q: authorization ended in status %q", p.domain, validated.Status)
			}
		}
	}
	return firstErr
}

// cleanUpAll removes every TXT record presentAll published, regardless of
// how far the rest of ObtainCertificate got. Best-effort: a cleanup
// failure doesn't invalidate a certificate that otherwise issued
// successfully, so errors here are swallowed rather than surfaced.
func cleanUpAll(solver *DNS01Solver, presented []presentedChallenge) {
	for _, p := range presented {
		_ = solver.CleanUp(p.domain, p.recordID)
	}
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

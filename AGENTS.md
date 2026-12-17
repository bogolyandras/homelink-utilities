# Agent instructions

## Commands

- Build: `go build ./...`
- Run: `go run .` (expects `config.toml` in the working directory)
- Test: `go test ./...`
- Format: `gofmt -l .` / `gofmt -w .`
- Vet: `go vet ./...`

## Project shape

Go module `homelink-utilities`, Go 1.26. `main.go` just calls `run()`
(`run.go`), which reads `config.toml` (`config.ReadConfig`, `config/loader.go`),
topologically sorts identities by their `signed_by` field (`topsort/`, via
`identity_order.go`), then for each identity, in that order, generates or
loads an ECDSA P-256 key and an X.509 certificate signed by its `signed_by`
parent — or self-signed if it has none (`provision.go` + `crypto/`),
persisted through a `storage.Storage` interface (`storage/`). Each
identity's config metadata, private key, and certificate are cached in
`identity_store.go`'s `IdentityStore` (keyed by identity name) so a later
identity can look up an ancestor's `signed_by`/key/cert without needing the
whole config map passed around. See `README.md` for the full data flow.

`acme/` and `dns/` obtain additional publicly-trusted certificates from an
ACME server (e.g. Let's Encrypt) via DNS-01, alongside the local-CA issuance
above — wired into `run()` (`acme_provision.go`) for any identity that sets
`dns_authenticator`. Real end-to-end for bunny.net-backed identities;
`dns.Route53DNS` is still a stub. See "ACME/DNS certificates" below for
what's real, what's tested, and how.

## Package layout

| Package   | Purpose |
|-----------|---------|
| `config/` | TOML schema (`Config`, `IdentitiesConfig`, `SubjectConfig`) plus loading/validation (`ReadConfig`, `LoadConfig`, `ResolveSubject`) |
| `crypto/` | ECDSA key generation/parsing, certificate creation/parsing (PEM) |
| `storage/` | `Storage` interface + filesystem backend (working); `S3Storage` and `BunnyStorage` (`storage/s3_storage.go`, `storage/bunny_storage.go`) are stubs returning "not implemented yet" |
| `topsort/` | Generic DFS topological sort with cycle/missing-dependency detection — a cycle or a `signed_by` naming an unknown identity is returned as an error, not a panic |
| `dns/` | `Provider` interface for publishing/removing a TXT record (no ACME knowledge); Bunny backend working, Route53 stub |
| `acme/` | ACME DNS-01 issuance: order/challenge orchestration and the RFC 8555 client (`DirectoryClient`) |

## Per-identity flow (`run.go`)

For each identity in topological order (issuers first):

1. Load `<output_dir>.pem` if it exists, else generate a P-256 key and save it.
2. Load `<output_dir>.crt` if it exists, else create and save a certificate,
   signed by the `signed_by` identity's key/cert or self-signed if none.
3. If `signed_by` is set, (re)build `.chain.crt` and `.fullchain.crt` every
   run from the ancestor chain (`chain` = ancestors, `fullchain` = leaf +
   ancestors), excluding the self-signed root.
4. If `dns_authenticator` is set, run the ACME flow
   (`acme_provision.go`) once per `acme_providers` entry.

Keys and certificates go through the `storage.Storage` interface.

## Conventions observed in this codebase

- Errors are wrapped with `fmt.Errorf("...: %w", err)` and propagated, not
  logged inline, except in `main.go`, which uses `log.Fatal` for the
  top-level failure.
- All interfaces implementations with `var _ Interface = (*Impl)(nil)`.
- **A config value with a fixed set of valid options gets a defined string
  type + constants, not a bare `string`** — the user's explicit preference,
  not just a style nit. `config.AcmeProvider`/`config.DNSProviderType`
  (`config/config.go`) are the pattern to copy: a `type X string`, its
  valid values as `const`s, an `AllX = []X{...}` slice listing them once,
  and a `func (x X) Valid() bool { return slices.Contains(AllX, x) }`
  method — every other place that needs "is this valid" or "what are the
  valid values" (validation error text in `config/loader.go`'s
  `quotedNames` helper, `switch` statements in `acme_provision.go`)
  derives from `AllX` rather than re-listing the values. This doesn't
  replace runtime config validation — a TOML string is still just text
  until `Valid()` checks it — the payoff is entirely on the Go side: a
  typo'd constant *name* in source (`config.LetsEncrypStaging`) is a
  compile error instead of a silently-wrong string literal, and
  `switch`es over the type become checkable for exhaustiveness. Before
  `AllX` existed, `DNSAuthenticatorConfig.Type`/`IdentitiesConfig.AcmeProviders`
  were bare `string`/`[]string`, and the "supported: ..." error text was a
  separate hand-typed copy of the same values `Valid()`'s switch already
  listed — two spellings of one fact, kept in sync only by whoever
  remembered to. `AllX` collapses that back to one. Reach for this pattern
  proactively for the next config field shaped like "one of a known
  handful of strings," rather than waiting to be asked.

## Things to know before changing behavior

- `signed_by` in `config.toml` now drives actual chain-of-trust signing, not
  just generation order: `createOrRetrieveCertificate` looks up the signer's
  key/cert in `IdentityStore` and calls `crypto.CreateSignedCertificate`. An
  identity with no `signed_by` is self-signed (acts as a root).
- Every identity writes `<output_dir>.crt`. Identities with a `signed_by`
  additionally write `<output_dir>.chain.crt` and
  `<output_dir>.fullchain.crt` (`fullchain = leaf + chain`); a self-signed
  root (no `signed_by`) gets neither, since it has no chain to speak of.
  Following the certbot convention, the self-signed root at the top is
  **excluded from both** chain files even for non-root identities — so a
  leaf signed directly by a root ends up with an empty `chain.crt` and a
  `fullchain.crt` identical to `cert.crt`. This is intentional, not a bug.
- `crypto.CreateSignedCertificate`/`newCertificateTemplate` (`crypto/certificate.go`)
  take `config.IdentitiesConfig` and `config.SubjectConfig` directly — the
  `crypto` package imports `config` and builds the x509 template straight
  from those TOML-mapped structs, no intermediate spec type.
  `identity.IsCA` drives the template: `true` → `BasicConstraints CA:TRUE` +
  `KeyUsage: CertSign|CRLSign`; `false` (default) → ordinary key usage +
  `ExtKeyUsage: ServerAuth`. It's independent of `signed_by` — an
  intermediate CA has both `is_ca = true` and a `signed_by`.
  `common_name`/`subject_alternative_names` are injected into the cert's
  Subject CommonName/DNSNames (they used to only be used for logging) —
  `common_name` is additionally appended to the SAN list if not already
  present (`dnsNamesWithCommonName`), since clients validate SANs, not the
  Subject CN.
- `config.ResolveSubject` (`config/loader.go`) picks the `config.SubjectConfig`
  a given identity uses: `cfg.Subjects[identity.SubjectReference]`, or
  `cfg.Subjects["default"]` if `SubjectReference` is empty. `run.go` calls
  it per identity, inside the provisioning loop, and passes the result as
  the `subject` argument to `createOrRetrieveCertificate`. A missing
  *implicit* `default` silently yields an empty Subject (beyond CommonName)
  — but an *explicit* `subject_reference` naming a subject that doesn't
  exist is caught earlier, at load time, by `ensureSubjectReferencesExist`
  (a config error, not a silent fallback).
- `config.SubjectConfig` mirrors `pkix.Name`'s DN attributes: `Organization`,
  `OrganizationalUnit`, `Country`, `Province`, `Locality`, `StreetAddress`,
  `PostalCode`, `SerialNumber` (all scalar `string` in config, even though
  `pkix.Name`'s fields are `[]string` — `newCertificateTemplate` wraps each
  non-empty one via `singleValue`; `pkix.Name.Names`/`.ExtraNames`, the raw
  ASN.1 attribute overrides, aren't exposed). `SerialNumber` here is the DN
  attribute, unrelated to `x509.Certificate.SerialNumber` (see
  `generateSerialNumber` below).
- `IdentitiesConfig` also carries `IPAddresses` (`ip_addresses`, parsed with
  `net.ParseIP` — an unparsable entry is a config error), `ValidityDays`
  (`validity_days`, default `defaultValidityDays = 365`), `ExtendedKeyUsages`
  (`extended_key_usages`, names resolved via `extKeyUsageByName` — an
  unknown name is a config error; defaults to `["server_auth"]` for a
  non-CA identity, none for a CA identity), and `MaxPathLen` (`max_path_len`,
  a `*int` so TOML can distinguish "unset" from `0` — only applied when
  `IsCA` is true, sets `x509.Certificate.MaxPathLen`/`.MaxPathLenZero`).
  Because `newCertificateTemplate` can now fail (bad IP or EKU name), it
  returns `(*x509.Certificate, error)`; `CreateSignedCertificate`'s own
  signature is unchanged, it just propagates that error.
- `x509.Certificate.SerialNumber` (the cert's own serial, not
  `pkix.Name.SerialNumber`) comes from `generateSerialNumber`
  (`crypto/certificate.go`): a random positive value up to 128 bits via
  `crypto/rand`, generated fresh per certificate. This avoids `(issuer,
  serial)` collisions between sibling certs signed by the same CA — it used
  to be hardcoded to `1` for every certificate, which risked exactly that.
- Existing `.crt` files on disk are loaded as-is, never regenerated to pick
  up template changes — flipping `is_ca` (or anything else) in `config.toml`
  has no effect on an identity whose `.crt` already exists. Delete the
  `.crt` (the `.pem` key can stay) to force reissuance.

## ACME/DNS certificates (`acme/`, `dns/`, `acme_provision.go`)

Real end-to-end for bunny.net-backed identities; `dns.Route53DNS`
(`dns/route53_dns.go`) is the only remaining stub. Every file below is
documented in its own doc comments (config shape, validation rules, wire
protocol detail, etc.) — this section is only what a reader wouldn't get
from opening one file: the cross-cutting design decisions, and current
testing status.

- **`dns_authenticator` and `acme_providers` are deliberately independent
  config concepts** — *how* domain control is proven vs. *which CA(s)*
  issue the certificate. The same DNS authenticator can back identities
  that pick different ACME providers; don't conflate them back into one
  setting. Full schema/validation: `config.Config`'s doc comment
  (`config/config.go`) and the `ensure*` functions in `config/loader.go`.
- **`acme_provision.go` wires config into `acme.ObtainCertificate`**, one
  call per identity per `acme_providers` entry — see
  `createOrRetrieveAcmeCertificate`'s doc comment for the runtime flow,
  caching (`acmeCAs`), and output file naming.
- **`acme.ObtainCertificate` (`acme/issue.go`) presents every domain's
  DNS-01 challenge before accepting/validating any of them** — not
  one-domain-at-a-time. See its doc comment for why: a domain ordered
  together with its wildcard needs two different TXT values at the exact
  same record name simultaneously, which the original one-at-a-time
  version broke (it deleted the first challenge's record before the
  second's existed, so the second raced the first's now-stale cached
  value). Confirmed against real Let's Encrypt staging.
- **`acme.DirectoryClient` (`acme/directory_client.go`) is a full RFC 8555
  client**, no longer a stub — JWS signing (`acme/jws.go`), nonce
  handling, all seven `Client` methods; see its own and each method's
  comments for wire-level detail. **Manually verified against real Let's
  Encrypt staging**: `RegisterAccount` (fresh + idempotent
  re-registration), `NewOrder`, `GetAuthorization` all confirmed live (via
  a throwaway smoke test, not checked in). `FinalizeOrder`/
  `DownloadCertificate` weren't live-tested — needs a real DNS-01 record
  in a real zone — but share the same request plumbing already proven
  correct.
- **ACME accounts are reused, not recreated, and scoped to a
  CA/environment, never a domain.** See `acme.LoadOrCreateAccount`'s doc
  comment (`acme/account.go`) for the full reasoning — which is also why
  `[acme_providers.<name>].account_path` is mandatory config with no
  default (`config.AcmeProviderConfig`'s doc comment): guessing wrong
  risks colliding two providers' account state.
- ZeroSSL's External Account Binding requirement: `acme.ExternalAccountBinding`
  (`acme/eab.go`) and `RegisterAccount`'s use of it in
  `acme/directory_client.go`.
- `dns.Provider` (`dns/dns.go`) carries no ACME-specific knowledge by
  design — the `"_acme-challenge"` naming lives in `acme.DNS01Solver`
  (`acme/solver.go`), not in `dns/`. `dns.BunnyDNS` (`dns/bunny_dns.go`)
  is a full implementation; `dns.Route53DNS` is not.
- Credentials never live in `config.toml` — see `acme_provision.go`'s
  `buildDNSProvider`/`loadZeroSSLEAB` for exactly which env vars.

## Sensitive files — do not read or print contents

- `certs/` contains generated **private keys and certificates**. Treat any
  `.pem`/`.crt`/`.key` file under it as a secret: don't read, cat, log, or
  paste its contents. Project settings (`.claude/settings.json`) deny the
  Read/Grep tools on this path, but that doesn't cover shell commands.
- Secrets (`BUNNYNET_API_KEY`/`ZEROSSL_EAB_KID`/`ZEROSSL_EAB_HMAC_KEY`) are
  injected as environment variables by the user via `sops exec-env` (see
  `README.md`, "Credentials"); they live in a SOPS-encrypted file outside
  the repo. Never decrypt, print, or echo them. A legacy `secrets.env` may
  still exist locally — never read, print, or edit it.
  `.claude/settings.json` denies Read/Grep/Edit/Write on it, but that
  doesn't cover shell commands (`cat secrets.env`, etc.).
- `config.toml` may contain environment-specific values; check before
  sharing or committing.
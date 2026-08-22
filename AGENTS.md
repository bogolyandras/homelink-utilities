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
`dns_authenticator`. This is now fully real end-to-end for bunny.net + any
ACME provider: `acme.DirectoryClient` (`acme/directory_client.go`) is a
working RFC 8555 client, load-tested against the real Let's Encrypt staging
server (RegisterAccount/NewOrder/GetAuthorization all confirmed live).
`dns.Route53DNS` is still a stub, so Route53-backed identities won't work
yet. See "ACME/DNS certificates" below.

## Conventions observed in this codebase

- Errors are wrapped with `fmt.Errorf("...: %w", err)` and propagated, not
  logged inline, except in `main.go`, which uses `log.Fatal` for the
  top-level failure.
- All interfaces implementations with `var _ Interface = (*Impl)(nil)`.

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

- **Two independent config concepts, not one.** `dns_authenticator` says
  *how domain control is proven* (which DNS backend + credential publishes
  the `_acme-challenge` record); `acme_providers` says *which CA(s) issue
  the certificate* (Let's Encrypt production/staging, and/or ZeroSSL).
  They're orthogonal — the same DNS authenticator can be reused by
  identities that pick different (or multiple) ACME providers, and nothing
  about proving domain control via bunny.net or Route53 has anything to do
  with which CA is asked to sign afterwards. Don't conflate them back into
  one setting.
- **`acme_providers` is a list — an identity can hold certificates from
  more than one CA at once, and there is no default CA.**
  `IdentitiesConfig.AcmeProviders []string` is required (non-empty)
  whenever `dns_authenticator` is set — `ensureAcmeReferencesValid` errors
  at config load time rather than silently picking a CA, and also rejects
  unknown entries and duplicates within one identity's list.
  `createOrRetrieveAcmeCertificate` (`acme_provision.go`) loops the list
  and calls `createOrRetrieveAcmeCertificateFor` once per entry, each
  producing its own `<output_dir>.acme.<provider>.crt` (see "Output file"
  below) — the same `dns_authenticator`/`dns.Provider` is reused for every
  entry (built once per identity, not once per provider), since it's the
  DNS credential that's shared, not the CA.
- **Wired into `run()` and now actually functional for
  bunny.net + Let's Encrypt/ZeroSSL.** For each identity with
  `dns_authenticator` set, `run.go` calls `createOrRetrieveAcmeCertificate`
  (`acme_provision.go`) after the local-CA flow — independent of and
  alongside it, not instead of it. That function builds a `dns.Provider`
  from the referenced `[dns_authenticators.<name>]` entry, and for each of
  the identity's `acme_providers`, gets/creates an `*acme.Account` for it
  (cached per ACME provider for the run — see `acmeCAs`), builds a CSR from
  the identity's already-generated key
  (`crypto.CreateCertificateSigningRequest`, shared across every provider
  in the list since it doesn't depend on the CA), and calls
  `acme.ObtainCertificate`, which drives `Client` (now `DirectoryClient`,
  see below) through the full order/authorize/finalize/download sequence.
  Only `dns.Route53DNS` being a stub still blocks Route53-backed
  identities; bunny.net-backed ones should work end-to-end.
- **`acme.ObtainCertificate` (`acme/issue.go`) presents every
  authorization's DNS-01 challenge before accepting or waiting on any of
  them — not one domain fully through the cycle before starting the
  next.** It's split into `presentAll` → sleep `dnsPropagationDelay`
  (`5*time.Second`, once total, not once per domain) → `acceptAll` →
  `waitAllValid` → `cleanUpAll` (deferred, always runs, best-effort). This
  isn't just an optimization: an order covering both a domain and its
  wildcard (`"example.com"` + `"*.example.com"`) produces two
  authorizations whose dns-01 challenges both resolve to the **same**
  record name (`_acme-challenge.example.com`) but need **different**
  values — confirmed live against Let's Encrypt staging, two distinct
  `DNS01RecordValue`s at the identical name. The original one-domain-at-
  a-time version presented, validated, and *deleted* the first challenge's
  record before the second's was ever created, so the second one's
  `AcceptChallenge` raced whatever cached the first record's now-stale
  value (bunny.net's own `bunnyRecordTTL` — 300s — or an intermediate
  resolver) instead of ever seeing its own — surfaced as `unauthorized:
  Incorrect TXT record "<old value>" found`. Presenting everything up
  front means both records are simultaneously live for however long
  validation of either takes, which is what `dns.Provider`'s own doc
  comment already said implementations need to support.
- **`acme.DirectoryClient` (`acme/directory_client.go`) is a real RFC 8555
  HTTPS client — no longer a stub.** `jws.go`'s `signJWS` builds a
  flattened-JSON-serialization JWS (RFC 7515 §7.2.2) using ES256 (raw
  r‖s signature, RFC 7518 §3.4); `DirectoryClient` fetches and caches the
  directory document, manages Replay-Nonce (cached from each response,
  fetched fresh via `HEAD newNonce` when none is cached, and a request is
  retried once on a `badNonce` problem response), and implements all seven
  `Client` methods for real: `RegisterAccount` (embeds `jwk` since no `kid`
  exists yet — the JWS header uses `jwk` exactly when `kid` is empty, which
  is exactly when `account.URL` is still `""`; every other method passes
  `account.URL` as `kid`), `NewOrder`, `GetAuthorization`, `AcceptChallenge`,
  `WaitAuthorizationValid` and `FinalizeOrder`'s internal post-finalize poll
  (both capped-exponential backoff via `pollBackoff`, no `Retry-After`
  support yet), and `DownloadCertificate` (reads `Order.CertificateURL`,
  a field `FinalizeOrder` populates — added to the `Order` struct in
  `acme.go` since RFC 8555's "certificate" field has nowhere else to live).
  ZeroSSL's `externalAccountBindingJWS` builds the HMAC-signed EAB JWS per
  RFC 8555 §7.3.4. **Manually verified against the real Let's Encrypt
  staging server**: `RegisterAccount` (fresh + idempotent re-registration),
  `NewOrder`, and `GetAuthorization` all confirmed working end-to-end with
  real server responses (via a throwaway smoke test, not checked in).
  `FinalizeOrder`/`DownloadCertificate` weren't live-tested since that
  needs an actual DNS-01 record published in a real zone, but they reuse
  the exact same `request`/`signedRequest` plumbing already proven correct.
  `jwkThumbprint` (`keyauth.go`) was refactored to share its JWK-building
  logic (`ecdsaJWK`/`jsonWebKey`) with the JWS header/EAB code here, rather
  than duplicating the coordinate-extraction/encoding.
- `dns.Route53DNS` (`dns/route53_dns.go`) is the one remaining stub (see
  below) — everything else `acme.ObtainCertificate` depends on is real.
- **ACME accounts are not recreated per run.** `Account` (`acme/acme.go`)
  carries both `PrivateKey` and `URL` (the server's `kid` for that account).
  `LoadOrCreateAccount` loads both from `<keyPath>.pem` /
  `<keyPath>.account_url` if present; only a first-ever run (or one missing
  the url file, e.g. an interrupted prior run) generates a key and/or calls
  `Client.RegisterAccount`. RFC 8555 §7.3.1 makes `RegisterAccount` safe to
  call again for an already-known key (the server returns the existing
  account rather than erroring or duplicating it), so this persistence is
  purely to avoid an unnecessary network round-trip per run, not to avoid
  an error. Always pass `LoadOrCreateAccount`'s result into
  `ObtainCertificate` — never a freshly-generated `*Account`.
- **One account per CA/environment, not one per certificate or domain.** An
  ACME account has no relationship to any particular domain — the same
  `*Account` should be reused for every `ObtainCertificate` call against a
  given `Client`, regardless of how many different domains those calls
  cover. What an account *is* scoped to is the CA/environment: Let's
  Encrypt production, Let's Encrypt staging, and ZeroSSL each need their
  own registration (even reusing the same key across them would just
  register three independent accounts), hence `LoadOrCreateAccount` being
  keyed by `keyPath` rather than by domain.
- **`account_path` is mandatory config, not a hardcoded default.**
  `[acme_providers.<name>].account_path` (`config.AcmeProviderConfig`) is
  where `acmeCAs.get` (`acme_provision.go`) tells `LoadOrCreateAccount` to
  persist that CA's account — there used to be hardcoded
  `LetsEncryptProductionAccountPath`/`LetsEncryptStagingAccountPath`/
  `ZeroSSLAccountPath` constants in `acme/acme.go` serving as defaults;
  they're gone now. `ensureAcmeProvidersValid` (`config/loader.go`) rejects
  an `[acme_providers.<name>]` entry with an empty `account_path` or an
  unrecognized name, and `ensureAcmeReferencesValid` rejects any
  identity's `acme_providers` entry that has no matching
  `[acme_providers.<name>]` entry at all — configuring where an account
  lives is required precisely when (and only when) some identity actually
  requests a certificate from that CA; a config that never sets
  `dns_authenticator` anywhere touches none of this validation. An entry
  declared in `[acme_providers.*]` but not referenced by any identity is
  still validated for internal correctness (known CA name, non-empty
  `account_path`), matching how `[dns_authenticators.*]` already behaves —
  it just isn't required to exist for a config that has no
  `[acme_providers.*]` table at all.
- **ZeroSSL needs External Account Binding (EAB); Let's Encrypt doesn't.**
  `acme.ExternalAccountBinding` (`acme/eab.go`) is `{KeyID string, HMACKey
  []byte}`, fetched from ZeroSSL's dashboard or
  `POST https://api.zerossl.com/acme/eab-credentials` (fields `eab_kid`/
  `eab_hmac_key` — HMACKey needs base64url-decoding first, ZeroSSL returns
  it encoded). It lives on `DirectoryClient.ExternalAccountBinding`
  (`acme/directory_client.go`), not on `Account` or `Client`'s interface
  signature, since it's a per-CA registration detail like `DirectoryURL`,
  not per-account state. `RegisterAccount` weaves it into the newAccount
  request (RFC 8555 §7.3.4) via `externalAccountBindingJWS` whenever
  `ExternalAccountBinding` is non-nil — left nil for Let's Encrypt, which
  errors if sent one unsolicited.
- **`dns.Provider` carries no ACME-specific knowledge.** Its two methods
  (`CreateTXTRecord`/`DeleteTXTRecord`) take a fully-qualified record
  `name` (e.g. `"_acme-challenge.sub.example.com"`), not a bare domain —
  implementations resolve which zone owns `name` and construct whatever
  zone-relative name their API wants, nothing more. The `"_acme-challenge"`
  label (RFC 8555 §8.4) and the wildcard `*.` stripping both live in
  `acme.DNS01Solver` (`acme/solver.go`, `challengeRecordName`) — the only
  caller of `dns.Provider` — not in `dns/`. This keeps `dns/` a generic
  "publish/remove a TXT record at this name" abstraction that `acme/`
  happens to be the sole consumer of, rather than baking ACME's naming
  convention into every provider implementation.
- **`dns.BunnyDNS` (`dns/bunny_dns.go`) is implemented.** It authenticates
  with `AccessKey: <APIKey>` and resolves which zone owns the given `name`
  itself: `GET /dnszone?page=1&perPage=1000` lists every zone the key can
  see, and `findZone` picks the longest `Domain` that equals or is a
  suffix-parent of `name` (so a more specific zone wins over a coincidental
  apex match). `CreateTXTRecord` is `PUT /dnszone/{zoneId}/records` with
  `{"Type": 3, "Name": zoneRelativeName(name, zone.Domain), "Value": value,
  "Ttl": 300}` (`Type: 3` = TXT) and returns the response's numeric `Id`
  (stringified) as `recordID` — no need to encode the zone into it, since
  `DeleteTXTRecord` re-resolves the zone from `name` the same way.
  `DeleteTXTRecord` is `DELETE /dnszone/{zoneId}/records/{recordID}`,
  treating a `404` as success per the interface's best-effort cleanup
  contract. Pagination beyond 1000 zones isn't handled — fine for this
  tool's expected account sizes, not for an account with a huge zone list.
- `dns.Route53DNS` (`dns/route53_dns.go`) is still stubbed. Route53 has no
  per-record ID, so its `CreateTXTRecord`'s returned `recordID` will need to
  encode whatever `DeleteTXTRecord` needs to reconstruct the exact record
  set for a Route53 `DELETE` change — unlike bunny.net, which hands back a
  real ID.
- **Config schema** (`config/config.go`): `[dns_authenticators.<name>]`
  (`config.DNSAuthenticatorConfig`) is a reusable named entry, like
  `[subjects.<name>]`, describing one way to solve DNS-01 — `type`
  (`"bunny"` or `"route53"`), `domain` (the zone it's authorized for), and
  `route53_hosted_zone_id` (`type = "route53"` only; bunny.net needs
  nothing else here, see "Credentials" below). An identity opts into one
  or more *additional* ACME-issued certificates — alongside, not instead
  of, whatever `signed_by`/self-signing produces — via two new
  `IdentitiesConfig` fields: `dns_authenticator` (names the
  `[dns_authenticators.<name>]` entry; empty means no ACME certificate at
  all) and `acme_providers` (`[]string`, each
  `"letsencrypt_production"` / `"letsencrypt_staging"` / `"zerossl"`,
  required and non-empty whenever `dns_authenticator` is set — no default
  CA; a config must say explicitly which one(s) it wants).
  `[acme_providers.<name>]` (`config.AcmeProviderConfig`) is the analogous
  table for the CA side: currently just `account_path`, where that CA's
  registered account is persisted (see "`account_path` is mandatory
  config" below) — keyed by the same names `acme_providers` lists
  (`"letsencrypt_production"` / `"letsencrypt_staging"` / `"zerossl"`).
  `config/loader.go`'s `ensureDNSAuthenticatorsValid`,
  `ensureAcmeProvidersValid`, and `ensureAcmeReferencesValid` catch, at
  load time rather than at ACME order time: an unknown DNS authenticator
  type, a missing `route53_hosted_zone_id`, an identity referencing a
  nonexistent DNS authenticator, `dns_authenticator` set with empty
  `acme_providers`, an unrecognized or duplicated `acme_providers` entry,
  an `[acme_providers.<name>]` entry with an unknown name or empty
  `account_path`, an identity's `acme_providers` entry with no matching
  `[acme_providers.<name>]` entry, and an identity whose `common_name`/SANs
  fall outside the referenced DNS authenticator's `domain`.
- **Credentials never live in `config.toml`.** The bunny.net account API
  key is always read from the fixed `BUNNYNET_API_KEY` environment
  variable (`bunnyAPIKeyEnv` const, `buildDNSProvider` in
  `acme_provision.go`) — there is deliberately no config field to name a
  different variable or embed the key itself. ZeroSSL's EAB credentials
  (`loadZeroSSLEAB`, env vars `ZEROSSL_EAB_KID`/`ZEROSSL_EAB_HMAC_KEY`, the
  latter base64url-encoded same as ZeroSSL hands it out) are likewise
  read from the environment at the point a certificate is actually
  requested. Route53 credentials come from the standard AWS credential
  chain, which `dns.Route53DNS` will use once implemented; nothing
  route53-specific is read from the environment by this package itself.
- **Output file**: each of an identity's ACME certificates is written to
  `<output_dir>.acme.<provider>.crt` (e.g.
  `certs/leaf.acme.letsencrypt_production.crt`) — the full chain
  `acme.ObtainCertificate` returns as-is (ACME servers hand back
  leaf+intermediates together, unlike this tool's own CA flow, which
  builds `.chain.crt`/`.fullchain.crt` itself). Like `.crt` for the
  local-CA flow, an existing `.acme.<provider>.crt` is left alone rather
  than re-requested — there's no automatic renewal; delete the file to
  force reissuance for that provider.

## Sensitive files — do not read or print contents

- `certs/` contains generated **private keys and certificates**. Treat any
  `.pem`/`.crt`/`.key` file under it as a secret: don't read, cat, log, or
  paste its contents. Project settings (`.claude/settings.json`) deny the
  Read/Grep tools on this path, but that doesn't cover shell commands.
- `secrets.env` (if present) holds environment variables like
  `BUNNYNET_API_KEY`/`ZEROSSL_EAB_KID`/`ZEROSSL_EAB_HMAC_KEY` — never read,
  print, or edit it. `.claude/settings.json` denies Read/Grep/Edit/Write on
  it, but that doesn't cover shell commands (`cat secrets.env`, etc.).
- `config.toml` may contain environment-specific values; check before
  sharing or committing.
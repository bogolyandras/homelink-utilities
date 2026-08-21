# Agent instructions

## Commands

- Build: `go build ./...`
- Run: `go run .` (expects `config.toml` in the working directory)
- Test: `go test ./...`
- Format: `gofmt -l .` / `gofmt -w .`
- Vet: `go vet ./...`

## Project shape

Go module `homelink-utilities`, Go 1.26. `main.go` just calls `run()`
(`run.go`), which reads `config.toml` (`config_loader.go`), topologically
sorts identities by their `signed_by` field (`topsort/`, via
`identity_order.go`), then for each identity, in that order, generates or
loads an ECDSA P-256 key and an X.509 certificate signed by its `signed_by`
parent — or self-signed if it has none (`provision.go` + `crypto/`),
persisted through a `storage.Storage` interface (`storage/`). Each
identity's config metadata, private key, and certificate are cached in
`identity_store.go`'s `IdentityStore` (keyed by identity name) so a later
identity can look up an ancestor's `signed_by`/key/cert without needing the
whole config map passed around. See `README.md` for the full data flow.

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
- `run.go` resolves `cfg.Subjects["default"]` once and passes it into every
  `createOrRetrieveCertificate` call as `defaultSubject`, which becomes the
  `subject config.SubjectConfig` argument to `crypto.CreateSignedCertificate`
  — every certificate gets the *same* subject regardless of identity;
  there's no per-identity subject selection yet, and a missing
  `[subjects.default]` table silently yields an empty Subject (beyond
  CommonName) rather than an error.
- `config.SubjectConfig` mirrors `pkix.Name`'s DN attributes: `Organization`,
  `OrganizationalUnit`, `Country`, `Province`, `Locality`, `StreetAddress`,
  `PostalCode`, `SerialNumber` (all scalar `string` in config, even though
  `pkix.Name`'s fields are `[]string` — `newCertificateTemplate` wraps each
  non-empty one via `singleValue`; `pkix.Name.Names`/`.ExtraNames`, the raw
  ASN.1 attribute overrides, aren't exposed). `SerialNumber` here is the DN
  attribute, unrelated to `x509.Certificate.SerialNumber` (always `1` in
  this codebase).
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
  `pkix.Name.SerialNumber`) is still hardcoded to `1` for every certificate
  — a known, not-yet-fixed collision risk when two certs share an issuer.
- Existing `.crt` files on disk are loaded as-is, never regenerated to pick
  up template changes — flipping `is_ca` (or anything else) in `config.toml`
  has no effect on an identity whose `.crt` already exists. Delete the
  `.crt` (the `.pem` key can stay) to force reissuance.

## Sensitive files — do not read or print contents

- `certs/` contains generated **private keys and certificates**. Treat any
  `.pem`/`.crt`/`.key` file under it as a secret: don't read, cat, log, or
  paste its contents. Project settings (`.claude/settings.json`) deny the
  Read/Grep tools on this path, but that doesn't cover shell commands.
- `config.toml` may contain environment-specific values; check before
  sharing or committing.
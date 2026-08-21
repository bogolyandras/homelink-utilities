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
- There is currently no `is_ca` concept: `crypto.newCertificateTemplate`
  unconditionally sets `IsCA: true` and `KeyUsage` includes `CertSign` for
  every certificate, leaf or CA. A leaf cert is therefore technically CA-
  capable too. Known follow-up, not yet scheduled.
- `[subjects.*]` config is parsed but not yet used when building certificates.

## Sensitive files — do not read or print contents

- `certs/` contains generated **private keys and certificates**. Treat any
  `.pem`/`.crt`/`.key` file under it as a secret: don't read, cat, log, or
  paste its contents. Project settings (`.claude/settings.json`) deny the
  Read/Grep tools on this path, but that doesn't cover shell commands.
- `config.toml` may contain environment-specific values; check before
  sharing or committing.
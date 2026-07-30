# Agent instructions

## Commands

- Build: `go build ./...`
- Run: `go run .` (expects `config.toml` in the working directory)
- Test: `go test ./...` (no tests exist yet)
- Format: `gofmt -l .` / `gofmt -w .`
- Vet: `go vet ./...`

## Project shape

Go module `homelink-utilities`, Go 1.26. `main.go` reads `config.toml`,
topologically sorts identities by their `signed_by` field (`topsort/`), then
for each identity generates or loads an ECDSA P-256 key and an X.509
certificate (`crypto/`), persisted through a `storage.Storage` interface
(`storage/`). See `README.md` for the full data flow.

## Conventions observed in this codebase

- Errors are wrapped with `fmt.Errorf("...: %w", err)` and propagated, not
  logged inline, except in `main.go` where `must()` / `log.Fatal` are used
  for top-level failures.
- Interfaces (`storage.Storage`, `dns.Storage`) are asserted against their
  implementations with `var _ Storage = (*Impl)(nil)`.
- New storage backends should implement `storage.Storage` following the
  pattern in `storage/filesystem_storage.go`; unimplemented backends return
  `fmt.Errorf("not implemented yet")` per method (see `s3_storage.go`,
  `bunny_storage.go`) rather than panicking.

## Things to know before changing behavior

- `signed_by` in `config.toml` currently only affects **generation order**,
  not actual signing — every certificate is self-signed
  (`crypto.CreateSelfSignedCertificate`). Don't assume chain-of-trust
  certificates work until this is implemented.
- `[subjects.*]` config is parsed but not yet used when building certificates.

## Sensitive files — do not read or print contents

- `certs/` contains generated **private keys and certificates**. Treat any
  `.pem`/`.crt`/`.key` file under it as a secret: don't read, cat, log, or
  paste its contents. Project settings (`.claude/settings.json`) deny the
  Read/Grep tools on this path, but that doesn't cover shell commands.
- `config.toml` may contain environment-specific values; check before
  sharing or committing.
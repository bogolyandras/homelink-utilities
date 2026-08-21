# homelink-utilities

A small Go CLI that generates ECDSA (P-256) private keys and X.509 certificates
for a set of named "identities" described in `config.toml`, writing the PEM
output to disk.

## How it works

1. `config.toml` declares one or more **identities** — each with a common
   name, optional subject alternative names, an output path, and an optional
   `signed_by` reference to another identity (its intended issuer).
2. Identities are topologically sorted (`topsort/`) by their `signed_by`
   relationships, so an issuer is always processed before anything it signs.
   A cycle or a reference to an unknown identity is reported as an error
   instead of crashing.
3. For each identity, in order:
   - If `<output_dir>.pem` already exists, the existing private key is
     loaded; otherwise a new P-256 ECDSA key is generated and saved.
   - If `<output_dir>.crt` already exists, the existing certificate is
     loaded; otherwise a new certificate is created and saved — signed by
     its `signed_by` identity's key/certificate, or self-signed if it has
     none.
   - Identities with a `signed_by` also get `<output_dir>.chain.crt` and
     `<output_dir>.fullchain.crt`, (re)built every run from the identity's
     ancestor chain (`chain` = ancestors, `fullchain` = leaf + ancestors).
     Following the certbot convention, the self-signed root at the top of
     the chain is excluded from both files — it's expected to be trusted
     separately, not shipped alongside the chain. A leaf signed directly by
     a root therefore gets an empty `chain.crt` and a `fullchain.crt`
     identical to its `cert.crt`.
   - A self-signed root (no `signed_by`) has no issuer and thus no chain:
     it gets `<output_dir>.crt` only — no `.chain.crt`/`.fullchain.crt`.
4. Keys and certificates are read/written through a `storage.Storage`
   interface (`storage/`). Only the filesystem backend is implemented;
   `S3Storage` and `BunnyStorage` are stubs (`storage/s3_storage.go`,
   `storage/bunny_storage.go`) that return "not implemented yet".

### Known limitations

- There is no `is_ca` concept yet: every certificate is issued with
  `IsCA: true` and CA-capable key usage, whether it's meant to be a root, an
  intermediate, or a leaf/end-entity certificate.
- `[subjects.*]` config is parsed but not yet wired into certificate
  generation.

## Configuration

```toml
[subjects.default]
organization = "Homelink"
country      = "HU"

[identities.ca]
common_name               = "homelink.local"
subject_alternative_names = ["www.homelink.local", "api.homelink.local"]
output_dir                = "certs/homelink"

[identities.middle]
common_name               = "dashboard.homelink.local"
subject_alternative_names = []
output_dir                = "certs/dashboard"
signed_by                 = "ca"
```

- `[subjects.<name>]` — reusable subject metadata (organization, country).
  Not yet wired into certificate generation.
- `[identities.<key>]` — one certificate/key pair to produce.
  - `common_name` — certificate CN.
  - `subject_alternative_names` — SAN list.
  - `output_dir` — path (without extension) for the `.pem` key and the
    `.crt` / `.chain.crt` / `.fullchain.crt` certificate files, relative to
    the working directory.
  - `signed_by` — optional identity key of the issuer that signs this
    identity's certificate. Also determines generation order: an issuer is
    always processed before anything it signs. Omit it to make the identity
    a self-signed root.

## Usage

```sh
go run .
```

Reads `config.toml` from the current directory, generates/loads keys and
certificates for every identity, and prints a summary of identities and
subjects processed.

## Project layout

| Package         | Purpose                                                        |
|-----------------|------------------------------------------------------------------|
| `config/`       | TOML config schema (`Config`, `IdentitiesConfig`, `SubjectConfig`) |
| `crypto/`       | ECDSA key generation/parsing, certificate creation/parsing (PEM) |
| `storage/`      | `Storage` interface + filesystem (working), S3 and Bunny (stub) backends |
| `topsort/`      | Generic DFS-based topological sort with cycle/missing-dependency detection |
| `dns/`          | `Storage` interface stub for DNS record management (unused by `main`) |

## Security note

`certs/` holds generated private keys and certificates for local/dev use.
It's excluded from git via `.gitignore` — don't commit real key material.
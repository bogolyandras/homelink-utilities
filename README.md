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
     loaded; otherwise a new certificate is created and saved.
4. Keys and certificates are read/written through a `storage.Storage`
   interface (`storage/`). Only the filesystem backend is implemented;
   `S3Storage` and `BunnyStorage` are stubs (`storage/s3_storage.go`,
   `storage/bunny_storage.go`) that return "not implemented yet".

### Known limitation

`signed_by` currently only controls **processing order**, not signing:
`createOrRetrieveCertificate` always calls `crypto.CreateSelfSignedCertificate`,
so every certificate is self-signed regardless of its declared issuer. Chain
(CA-signed) certificate generation is not implemented yet.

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
  - `output_dir` — path (without extension) for the `.pem` key and `.crt`
    certificate, relative to the working directory.
  - `signed_by` — optional identity key of the intended issuer; determines
    generation order (see limitation above).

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
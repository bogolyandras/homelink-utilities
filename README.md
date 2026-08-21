# homelink-utilities

A small Go CLI that generates ECDSA (P-256) private keys and X.509 certificates
for a set of named "identities" described in `config.toml`, writing the PEM
output to disk.

## How it works

1. `config.toml` declares one or more **identities** — each with a common
   name, optional subject alternative names, an output path, an optional
   `signed_by` reference to another identity (its intended issuer), and an
   `is_ca` flag.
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
     none. Its Subject CommonName and DNS SANs come from `common_name`/
     `subject_alternative_names` (with `common_name` also added to the SAN
     list if not already present there, since TLS clients validate hostnames
     against SANs, not the Subject CN). The rest of its Subject —
     Organization, OrganizationalUnit, Country, Province, Locality,
     StreetAddress, PostalCode, SerialNumber — comes from the
     `[subjects.<name>]` entry named by `subject_reference` (or `default` if
     that's empty). If `is_ca` is true it gets
     `BasicConstraints CA:TRUE` and CertSign/CRLSign key usage; otherwise it
     gets ordinary leaf key usage and `ExtKeyUsage: ServerAuth`. `is_ca` is
     independent of `signed_by` — an intermediate CA has both set. IP SANs
     come from `ip_addresses`; validity length from `validity_days`
     (default 365); Extended Key Usage from `extended_key_usages` (default
     `["server_auth"]` for a non-CA identity, none for a CA); and, for a CA
     identity only, `max_path_len` constrains how many further intermediate
     CAs may sit beneath it.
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

## Configuration

```toml
[subjects.default]
organization        = "Homelink"
organizational_unit = "Engineering"
country             = "HU"
province            = "Budapest"
locality            = "Budapest"
street_address      = "Main Street 1"
postal_code         = "1011"
serial_number       = "SN-001"

[subjects.dashboard-team]
organization        = "Homelink"
organizational_unit = "Dashboard Team"
country             = "HU"

[identities.ca]
common_name               = "homelink.local"
subject_alternative_names = ["www.homelink.local", "api.homelink.local"]
output_dir                = "certs/homelink"
is_ca                     = true
validity_days             = 3650
max_path_len              = 1

[identities.middle]
common_name               = "dashboard.homelink.local"
subject_alternative_names = []
ip_addresses              = ["192.168.1.10"]
output_dir                = "certs/dashboard"
signed_by                 = "ca"
is_ca                     = true
extended_key_usages       = ["server_auth", "client_auth"]
subject_reference         = "dashboard-team"
```

- `[subjects.<name>]` — reusable Subject metadata, mapping onto
  `crypto/x509/pkix.Name`: `organization`, `organizational_unit`, `country`,
  `province`, `locality`, `street_address`, `postal_code`, `serial_number`
  (the pkix.Name "serialNumber" DN attribute — not the certificate's own
  serial number, which is randomly generated per certificate). Every field
  is optional and, if empty, is simply omitted from the certificate's
  Subject. Which entry an identity uses is selected by its
  `subject_reference` (see below); identities that don't set one use
  `default`.
- `[identities.<key>]` — one certificate/key pair to produce.
  - `common_name` — certificate Subject CommonName; also added to the SAN
    list automatically if not already present in
    `subject_alternative_names`.
  - `subject_alternative_names` — certificate DNS SANs.
  - `ip_addresses` — certificate IP SANs. Each entry must parse as an IP
    address (e.g. `"192.168.1.10"`).
  - `validity_days` — how many days the certificate is valid for, starting
    from generation time. Defaults to `365`.
  - `extended_key_usages` — Extended Key Usage list by name: `server_auth`,
    `client_auth`, `code_signing`, `email_protection`, `time_stamping`,
    `ocsp_signing`. Defaults to `["server_auth"]` for a non-CA identity;
    defaults to none (unrestricted) for a CA identity. An unrecognized name
    is a config error.
  - `max_path_len` — CA-only: constrains how many intermediate CAs may
    appear below this one in the chain. Omit for unconstrained (the normal
    case); `0` means this CA may only sign leaf/end-entity certificates, not
    further CAs. No effect on a non-CA identity.
  - `output_dir` — path (without extension) for the `.pem` key and the
    `.crt` / `.chain.crt` / `.fullchain.crt` certificate files, relative to
    the working directory.
  - `signed_by` — optional identity key of the issuer that signs this
    identity's certificate. Also determines generation order: an issuer is
    always processed before anything it signs. Omit it to make the identity
    a self-signed root.
  - `is_ca` — whether this certificate is itself a CA (`BasicConstraints
    CA:TRUE`, CertSign/CRLSign key usage) as opposed to a leaf/end-entity
    certificate (ordinary key usage, `ExtKeyUsage: ServerAuth`). Independent
    of `signed_by`: a root is `is_ca = true` with no `signed_by`; an
    intermediate CA is `is_ca = true` *and* has a `signed_by`. Defaults to
    `false`.
  - `subject_reference` — which `[subjects.<name>]` entry this identity's
    certificate takes its Organization/Country/etc. from. Omit it to use
    `default`. If set, the named entry must exist — an unknown reference is
    a config error at load time (unlike a missing `default`, which is
    silently tolerated as an empty Subject beyond CommonName).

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
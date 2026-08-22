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

## ACME DNS-01 (skeleton — not yet wired into `main`)

`acme/` and `dns/` lay out how this tool will obtain publicly-trusted
certificates from an ACME server (Let's Encrypt, ZeroSSL) via DNS-01
validation, alongside the local CA issuance above. Neither package is
called from `run()` yet — see `AGENTS.md` for exactly what's real versus
stubbed.

- `dns.Provider` (`dns/dns.go`) is a generic abstraction for
  publishing/removing a TXT record at a given fully-qualified name —
  `CreateTXTRecord`, `DeleteTXTRecord`. It carries no ACME-specific
  knowledge of its own; `BunnyDNS` (`dns/bunny_dns.go`) is a full bunny.net
  implementation — it resolves which DNS zone owns the given name itself
  (by suffix match against `GET /dnszone`) and creates/deletes the TXT
  record through bunny.net's DNS API. `Route53DNS` (AWS) is still a stub,
  mirroring `storage/`'s provider-stub pattern.
- `acme.KeyAuthorization`/`acme.DNS01RecordValue` (`acme/keyauth.go`) are
  fully implemented: they compute the RFC 7638 JWK thumbprint of a P-256
  account key and derive the TXT record value from a challenge token, per
  RFC 8555 §8.1/§8.4.
- `acme.DNS01Solver` (`acme/solver.go`) owns the `"_acme-challenge"`
  record-naming convention (RFC 8555 §8.4) — including stripping a
  wildcard `*.` prefix so an apex domain and its wildcard order share one
  record — and drives a `dns.Provider` through presenting and cleaning up
  that TXT record for one domain.
- `acme.Client` (`acme/acme.go`) is the ACME server abstraction
  (RegisterAccount/NewOrder/GetAuthorization/AcceptChallenge/
  WaitAuthorizationValid/FinalizeOrder/DownloadCertificate);
  `acme.DirectoryClient` (`acme/directory_client.go`) — the real RFC 8555
  HTTPS implementation — is a stub.
- **One ACME account per CA/environment, reused across every domain — not
  one per certificate.** An ACME account isn't scoped to a domain; the same
  account can order certificates for any number of unrelated domains, so
  `acme.LoadOrCreateAccount` (`acme/account.go`, fully implemented) is keyed
  by CA/environment, not by domain. It loads a persisted account key +
  account URL from `storage.Storage` (`<keyPath>.pem` /
  `<keyPath>.account_url`), or generates a key and calls
  `Client.RegisterAccount` only the first time, then persists the URL it
  gets back — the same load-or-generate shape `provision.go` uses for
  identity keys. `LetsEncryptProductionAccountPath`,
  `LetsEncryptStagingAccountPath`, and `ZeroSSLAccountPath` (`acme/acme.go`)
  are the conventional `keyPath` for each supported CA, since an account
  *is* scoped to one CA/environment (they don't share accounts even for the
  same key).
- **ZeroSSL** speaks the same ACME protocol as Let's Encrypt but requires
  External Account Binding (EAB) at registration — a key ID + HMAC key from
  the ZeroSSL dashboard/API, proving you also own a ZeroSSL account.
  `acme.ExternalAccountBinding` (`acme/eab.go`) holds those credentials;
  set it on `DirectoryClient.ExternalAccountBinding` (nil for Let's
  Encrypt, which rejects the field if sent) and its `RegisterAccount` stub
  includes it per RFC 8555 §7.3.4.
- `acme.ObtainCertificate` (`acme/issue.go`) is the fully-written
  orchestration of a whole order end-to-end against `Client` and
  `DNS01Solver`, taking the `*Account` `LoadOrCreateAccount` returns. It
  works as soon as a real `Client` and `dns.Provider` exist — nothing in it
  is provider-specific.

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
| `dns/`          | `Provider` interface for publishing/removing a TXT record at a name (no ACME knowledge of its own); Bunny backend (working), Route53 backend (stub) |
| `acme/`         | ACME DNS-01 certificate issuance: order/challenge orchestration is implemented against `Client`/`dns.Provider`; the real ACME HTTP client is a stub (unused by `main`) |

## Security note

`certs/` holds generated private keys and certificates for local/dev use.
It's excluded from git via `.gitignore` — don't commit real key material.
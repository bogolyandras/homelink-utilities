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

## ACME DNS-01

`acme/` and `dns/` obtain publicly-trusted certificates from an ACME server
(Let's Encrypt, ZeroSSL) via DNS-01 validation, alongside — not instead of
— the local CA issuance above. This is called from `run()`
(`acme_provision.go`) for any identity that sets `dns_authenticator` (see
"ACME configuration" below). **This now works end-to-end for bunny.net**:
`acme.DirectoryClient`, the RFC 8555 HTTPS client, is fully implemented and
has been manually verified against the real Let's Encrypt staging server
(account registration, order creation, and authorization fetch all
confirmed live). `dns.Route53DNS` is still a stub, so Route53-backed
identities won't work yet — see `AGENTS.md` for the full breakdown.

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
  `acme.DirectoryClient` (`acme/directory_client.go`) is a full RFC 8555
  implementation — JWS request signing (`jws.go`, ES256), Replay-Nonce
  handling with automatic retry on a stale nonce, and all seven `Client`
  methods against a real ACME server's directory.
- **One ACME account per CA/environment, reused across every domain — not
  one per certificate.** An ACME account isn't scoped to a domain; the same
  account can order certificates for any number of unrelated domains, so
  `acme.LoadOrCreateAccount` (`acme/account.go`, fully implemented) is keyed
  by CA/environment, not by domain. It loads a persisted account key +
  account URL from `storage.Storage` (`<keyPath>.pem` /
  `<keyPath>.account_url`), or generates a key and calls
  `Client.RegisterAccount` only the first time, then persists the URL it
  gets back — the same load-or-generate shape `provision.go` uses for
  identity keys. The `keyPath` for each CA comes from
  `[acme_providers.<name>].account_path` in `config.toml` — see "ACME
  configuration" below — since an account *is* scoped to one CA/environment
  (they don't share accounts even for the same key), and there's no
  built-in default to fall back to.
- **ZeroSSL** speaks the same ACME protocol as Let's Encrypt but requires
  External Account Binding (EAB) at registration — a key ID + HMAC key from
  the ZeroSSL dashboard/API, proving you also own a ZeroSSL account.
  `acme.ExternalAccountBinding` (`acme/eab.go`) holds those credentials;
  set it on `DirectoryClient.ExternalAccountBinding` (nil for Let's
  Encrypt, which rejects the field if sent) and `RegisterAccount` weaves it
  into the registration request per RFC 8555 §7.3.4.
- `acme.ObtainCertificate` (`acme/issue.go`) is the fully-written
  orchestration of a whole order end-to-end against `Client` and
  `DNS01Solver`, taking the `*Account` `LoadOrCreateAccount` returns —
  and now runs against a real `Client` (`DirectoryClient`) and a real
  `dns.Provider` (`BunnyDNS`), not just interfaces.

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

[dns_authenticators.bunny-main]
type   = "bunny"
domain = "example.com"

[acme_providers.letsencrypt_staging]
account_path = "acme/letsencrypt-staging-account"

[acme_providers.zerossl]
account_path = "acme/zerossl-account"

[identities.public-site]
common_name       = "app.example.com"
output_dir        = "certs/public-site"
dns_authenticator = "bunny-main"
acme_providers    = ["letsencrypt_staging", "zerossl"]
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
  - `dns_authenticator` — which `[dns_authenticators.<name>]` entry (see
    below) this identity should use to prove domain control for one or
    more additional, publicly-trusted ACME certificates. Omit it (the
    default) to skip ACME entirely for this identity — it's independent of
    `signed_by`, so an identity can have both a locally-signed certificate
    and separate ACME one(s).
  - `acme_providers` — which ACME certificate authorities to request
    certificates from: a list, each entry `"letsencrypt_production"`,
    `"letsencrypt_staging"`, or `"zerossl"`, no duplicates, each with a
    matching `[acme_providers.<name>]` entry (see below) — a name without
    one is a config error. **Required** (non-empty) whenever
    `dns_authenticator` is set — there's no default CA, a config must say
    explicitly which one(s) it wants (see "ACME configuration" below for
    why). One certificate is requested and written per entry (see
    `output_dir` above), so an identity can hold both a
    `letsencrypt_production` and a `zerossl` certificate side by side.
- `[dns_authenticators.<name>]` — reusable config for one way to prove
  domain control for ACME DNS-01, referenced by `dns_authenticator` above.
  This is a separate concept from `acme_providers`: it says *how you
  authenticate to publish the challenge record*, not *who issues the
  certificate* — the same DNS authenticator can back identities that pick
  different (or multiple) ACME providers.
  - `type` — `"bunny"` or `"route53"`.
  - `domain` — the DNS zone (or subdomain) this authenticator is authorized
    to manage records under. Every identity referencing it must have a
    `common_name`/SAN within `domain` — checked at config load time.
  - `route53_hosted_zone_id` — `type = "route53"` only: the AWS Route53
    hosted zone ID that owns `domain`. AWS credentials come from the
    standard AWS environment/credential chain, not from this file.
    `type = "bunny"` needs nothing else here — see "ACME configuration"
    below for where its credential comes from.
- `[acme_providers.<name>]` — configures one ACME certificate authority,
  referenced by `acme_providers` above. `<name>` must be one of
  `"letsencrypt_production"`, `"letsencrypt_staging"`, `"zerossl"`.
  - `account_path` — base path (no extension), relative to the working
    directory, where this CA's registered account is persisted:
    `<account_path>.pem` (the account private key) and
    `<account_path>.account_url`. **Required** — there is no built-in
    default. This matters because an ACME account, once registered, is
    meant to be reused indefinitely (see "ACME configuration" below); an
    unconfigured or wrong path risks registering a fresh account every run,
    or two providers silently colliding on the same files.

### ACME configuration

Each of an identity's ACME certificates is requested from one CA in
`acme_providers`, using the DNS authenticator `dns_authenticator` names to
prove domain control — the two are independent choices (see above).
Credentials never live in `config.toml`:

- **bunny.net**: the account API key always comes from the
  `BUNNYNET_API_KEY` environment variable — there's no config field for it,
  intentionally; `config.toml` is plausibly version-controlled.
- **Route53**: credentials come from the standard AWS credential chain
  (environment variables, shared config file, instance role, etc.) —
  nothing Route53-specific needs to be set beyond `route53_hosted_zone_id`.
- **ZeroSSL** additionally needs External Account Binding credentials for
  registration: environment variables `ZEROSSL_EAB_KID` and
  `ZEROSSL_EAB_HMAC_KEY` (the latter base64url-encoded, as ZeroSSL's
  dashboard/API hands it out).

`acme_providers` has no default — you always list explicitly which CA(s)
you want. Consider `"letsencrypt_staging"` while proving out a new
`dns_authenticator`: staging has much higher rate limits (Let's Encrypt
production allows only 5 duplicate certificates and 50 certificates per
registered domain per week — easy to burn through while still debugging),
so mistakes there cost nothing. The tradeoff is that staging certificates
chain up to a root browsers and OSes don't trust, so they're only good for
confirming the DNS-01 flow works end-to-end — not for actual use. Once an
identity's staging certificate issues successfully, add
`"letsencrypt_production"` to its `acme_providers` deliberately (dropping
`"letsencrypt_staging"` once you no longer need both).

**Issuance is real for `type = "bunny"`.** `acme.DirectoryClient` is a
working RFC 8555 HTTPS client, manually verified against the real Let's
Encrypt staging server. `type = "route53"` identities won't work yet —
`dns.Route53DNS` is still a stub — but everything else in the chain (config
schema/validation, DNS provider construction, CSR generation, JWS signing,
nonce handling, and the full order/authorize/finalize/download sequence)
is real.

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
| `config/`       | TOML config schema (`Config`, `IdentitiesConfig`, `SubjectConfig`) plus loading/validation (`ReadConfig`, `LoadConfig`, `ResolveSubject`) |
| `crypto/`       | ECDSA key generation/parsing, certificate creation/parsing (PEM) |
| `storage/`      | `Storage` interface + filesystem (working), S3 and Bunny (stub) backends |
| `topsort/`      | Generic DFS-based topological sort with cycle/missing-dependency detection |
| `dns/`          | `Provider` interface for publishing/removing a TXT record at a name (no ACME knowledge of its own); Bunny backend (working), Route53 backend (stub) |
| `acme/`         | ACME DNS-01 certificate issuance: order/challenge orchestration is implemented against `Client`/`dns.Provider`; the real ACME HTTP client is a stub (unused by `main`) |

## Security note

`certs/` holds generated private keys and certificates for local/dev use.
It's excluded from git via `.gitignore` — don't commit real key material.
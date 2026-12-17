# homelink-utilities

[![Test](https://github.com/bogolyandras/homelink-utilities/actions/workflows/test.yml/badge.svg)](https://github.com/bogolyandras/homelink-utilities/actions/workflows/test.yml)

A small Go CLI that manages the keys and certificates for your home network
from a single `config.toml`:

- **Local CA chains** — generate ECDSA (P-256) private keys and X.509
  certificates for named "identities": self-signed roots, intermediate CAs,
  and leaf certificates, each signed by the identity you point it at.
- **Public certificates via ACME** — obtain publicly trusted certificates
  from Let's Encrypt or ZeroSSL using DNS-01 validation (bunny.net DNS
  supported; Route53 is not implemented yet).

Everything is written to disk as PEM files.

## Quick start

```sh
go run .
```

The tool reads `config.toml` from the current directory, processes every
identity (issuers before the identities they sign), and prints a summary.
Existing keys and certificates are reused, not regenerated.

## Output files

For an identity with `output_dir = "certs/site"`:

| File                      | Contents                                              |
|---------------------------|-------------------------------------------------------|
| `certs/site.pem`          | Private key                                           |
| `certs/site.crt`          | Certificate                                           |
| `certs/site.chain.crt`    | Issuing chain (identities with `signed_by` only)      |
| `certs/site.fullchain.crt`| Certificate + chain (identities with `signed_by` only)|

Following the certbot convention, the self-signed root is left out of the
chain files — distribute it to clients separately. A self-signed root gets
only `.pem` and `.crt`.

To reissue a certificate (for example after changing `is_ca` or the
validity), delete its `.crt` and run again. The `.pem` key can stay.

## Configuration

```toml
[subjects.default]
organization        = "Homelink"
organizational_unit = "Engineering"
country             = "HU"

[identities.ca]
common_name   = "homelink.local"
output_dir    = "certs/homelink"
is_ca         = true
validity_days = 3650
max_path_len  = 1

[identities.dashboard]
common_name               = "dashboard.homelink.local"
subject_alternative_names = ["www.homelink.local"]
ip_addresses              = ["192.168.1.10"]
output_dir                = "certs/dashboard"
signed_by                 = "ca"
extended_key_usages       = ["server_auth", "client_auth"]

[dns_authenticators.bunny-main]
type   = "bunny"
domain = "example.com"

[acme_providers.letsencrypt_staging]
account_path = "acme/letsencrypt-staging-account"

[identities.public-site]
common_name       = "app.example.com"
output_dir        = "certs/public-site"
dns_authenticator = "bunny-main"
acme_providers    = ["letsencrypt_staging"]
```

### `[subjects.<name>]`

Reusable certificate Subject details. All fields are optional:
`organization`, `organizational_unit`, `country`, `province`, `locality`,
`street_address`, `postal_code`, `serial_number`. Identities use the
`default` entry unless they set `subject_reference`.

### `[identities.<name>]`

| Field                       | Description |
|-----------------------------|-------------|
| `common_name`               | Subject CommonName. Also added to the SANs automatically. |
| `subject_alternative_names` | DNS SANs. |
| `ip_addresses`              | IP SANs (must be valid IP addresses). |
| `output_dir`                | Path without extension for the output files, relative to the working directory. |
| `signed_by`                 | Name of the issuing identity. Omit for a self-signed root. |
| `is_ca`                     | Make this a CA certificate. Independent of `signed_by`; an intermediate CA sets both. Default `false`. |
| `max_path_len`              | CA only: how many further intermediate CAs may sit below it. Omit for unlimited; `0` allows leaf certificates only. |
| `validity_days`             | Validity period in days. Default `365`. |
| `extended_key_usages`       | Any of `server_auth`, `client_auth`, `code_signing`, `email_protection`, `time_stamping`, `ocsp_signing`. Default `["server_auth"]` for non-CA identities, unrestricted for CAs. |
| `subject_reference`         | Which `[subjects.<name>]` entry to use. Must exist if set. |
| `dns_authenticator`         | Enables ACME for this identity, using this `[dns_authenticators.<name>]` entry. |
| `acme_providers`            | CAs to request certificates from: `letsencrypt`, `letsencrypt_staging`, `zerossl`. Required when `dns_authenticator` is set; each needs an `[acme_providers.<name>]` entry. One certificate is issued per provider. |

### `[dns_authenticators.<name>]`

How to prove domain control for DNS-01. This is separate from *which CA*
issues the certificate, so one authenticator can serve identities that use
different providers.

- `type` — `"bunny"` or `"route53"`.
- `domain` — the DNS zone this authenticator may manage. Every identity that
  uses it must have a name within this domain.
- `route53_hosted_zone_id` — Route53 only.

### `[acme_providers.<name>]`

`<name>` is `letsencrypt`, `letsencrypt_staging` or `zerossl`.

- `account_path` — **required**. Base path (no extension) where the CA
  account is saved (`<account_path>.pem` and `<account_path>.account_url`).
  The account is reused on every run, so give each provider its own path.

## Credentials

Credentials are never stored in `config.toml`; they come from the
environment:

| Variable                                     | Used for |
|----------------------------------------------|----------|
| `BUNNYNET_API_KEY`                           | bunny.net DNS |
| `ZEROSSL_EAB_KID`, `ZEROSSL_EAB_HMAC_KEY`    | ZeroSSL account registration (HMAC key base64url-encoded, as ZeroSSL provides it) |
| Standard AWS credential chain                | Route53 (once implemented) |

### Launching with SOPS

Rather than keeping a plaintext env file next to the project, keep the
variables in a [SOPS](https://github.com/getsops/sops)-encrypted dotenv file
outside the repo and let `sops exec-env` decrypt them into the environment of
a single process. Nothing is written to disk in plaintext.

Create the encrypted file once (an editor opens; enter plain `KEY=value`
lines, and SOPS encrypts them on save):

```sh
sops "$HOME/.secrets/homelink.enc.env"
```

```dotenv
BUNNYNET_API_KEY=...
ZEROSSL_EAB_KID=...
ZEROSSL_EAB_HMAC_KEY=...
```

Then run the tool through it:

```sh
sops exec-env "$HOME/.secrets/homelink.enc.env" "go run ."
```

On Windows PowerShell:

```powershell
sops exec-env "$HOME\.secrets\homelink.enc.env" "go run ."
```

The variables exist only for that `go run .` process and its children. The
same pattern works for a built binary (`... "./homelink-utilities"`). SOPS
needs a key configured (e.g. age via `SOPS_AGE_KEY_FILE`, or a `.sops.yaml`
creation rule) — see the SOPS docs.

## Tips for ACME

There is no default CA — you list the ones you want. While setting up a new
`dns_authenticator`, start with `letsencrypt_staging`: its rate limits are
far higher than production's (which allows only 5 duplicate certificates
per week). Staging certificates aren't trusted by browsers, so they only
prove the DNS-01 flow works. Once it does, add `letsencrypt` to
`acme_providers`.

## Development

```sh
go build ./...
go test ./...
go vet ./...
gofmt -l .
```

See `AGENTS.md` for architecture and implementation notes.

## Security note

`certs/` holds generated private keys and certificates. It's excluded from
git via `.gitignore` — don't commit real key material.

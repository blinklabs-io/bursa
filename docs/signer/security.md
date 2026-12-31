# Signer Security Guide

## Threat model

The signer's job is to hold or reach signing keys and produce signatures only
for authenticated, authorized, and policy-compliant requests, without ever
regressing an anti-double-sign watermark. The assets and the controls that
protect them:

| Asset | Threat | Control |
|-------|--------|---------|
| Private key material | Exfiltration from the signer host | Prefer custody where the key never enters the signer process - a PKCS#11 HSM token or Vault Transit; keep the plaintext software backend on loopback/dev only |
| The signing capability | Unauthorized callers | mTLS client certificates, authorized-keys Ed25519 or ML-DSA-65 request signing (timestamp window + nonce replay cache), or bearer JWT (HS256/JWKS) with configured `iss`/`aud` checks; per-subject caller ACL over the resolved identity |
| Correct-but-unwanted signatures | Over-broad key use | Deny-by-default per-key policy (`allowed_requests`, `backend`, tx/cip8 policy) |
| Consensus safety / key reuse | Double-signing, period rollback | Watermark store in `enforce` mode; KES period guard in the KES agent |
| Request contents | Leakage via logs/errors | No secrets or raw CBOR logged; 5xx bodies masked; audit IDs correlate |
| Transport | Eavesdropping / tampering | Server-side TLS required off-loopback |

Out of scope: the signer trusts its configuration file and host. Protect the
config, the TLS key, the JWT secret / Vault token, and any key files with
filesystem permissions and a dedicated service user (see the systemd units in
`packaging/signer/`).

## Machine-to-machine authentication

The signer is a service-to-service component; its production auth is designed for
machine callers, tried in precedence order **mTLS > request-signing > JWT**:

- **mTLS client certificate** (`client_ca_cert`, `require_client_cert`) binds the
  caller identity to a certificate verified during the TLS handshake - a
  transport-level identity that a captured bearer token cannot override. With
  `require_client_cert` every connection must present a verified cert. The
  caller is taken from the chain the TLS stack verified, never from an
  unverified peer certificate. `require_cn_only_subject` refuses a CommonName
  caller whose subject carries any attribute (`O`, `OU`, `C`, `DC`,
  `serialNumber` or other) besides its one CommonName. The server certificate,
  key and client CA bundle are reloaded at the next handshake after they change,
  so removing a CA from the bundle refuses its clients without a restart.
- **Authorized-keys request signing** (`authorized_keys`) has each caller sign
  `METHOD|PATH|sha256(body)|timestamp|nonce` with an Ed25519 or ML-DSA-65
  (post-quantum) key chosen per caller. The signature covers the body, and a
  timestamp window (`request_sign_skew_seconds`) plus a nonce replay cache stop
  capture-and-replay. No long-lived bearer secret is sent
  on the wire.
- **JWT bearer** remains available for IdP-issued tokens (`iss`/`aud` enforced).

All three resolve to a single caller identity fed to the per-subject caller ACL.
Only schemes presenting no credential fall through to the next configured
scheme; an invalid credential rejects the request.

## Custody guarantees

**Keys never leave the HSM/Vault.** With the `pkcs11` backend the private key
lives in the HSM token and the token itself performs the Ed25519 signature
(`CKM_EDDSA`); with the `vault` backend the signer sends only the digest to Vault
Transit and receives a signature back. In both cases the signer process never
holds the key. These are the recommended postures for production and for any
high-value key (pool cold, governance, payment hot). The `pkcs11` driver is CGO
and requires the `-tags pkcs11` build; the default pure-Go build refuses to boot
if a `pkcs11` backend is configured (`ErrPKCS11NotCompiled`).

The `nitro` and `confidential-space` backends keep keys inside an attested
enclave and trust a key only after verifying platform attestation and each
signature; see [`attested-custody.md`](attested-custody.md) for the protocol and
for what the enclave itself must enforce when the host is untrusted.

The `sops` backend fetches SOPS-encrypted envelopes from GCP Secret Manager or a
local directory and decrypts them **in process** at boot; the decrypted key then lives in signer
memory for the process lifetime. This is stronger than plaintext-at-rest but
still places key material in the signer's address space.

## The file/software backend is development-only

The `software` (a.k.a. `file`) backend loads plaintext `*.skey` files (or
passphrase-decrypts them) directly into process memory
(`internal/signer/backend/software.go`). It exists for local development and
testing. **Never use it in production**, mirroring Signatory's guidance to never
run the file backend in production.

The signer enforces this with a guardrail:

- If a `software`/`file` backend is configured **and** the listen address is
  non-loopback (including the all-interfaces empty address) **and**
  `signer.allow_insecure_file_backend` is not set, the signer **refuses to
  boot** with a clear error.
- On a loopback address, or with `allow_insecure_file_backend: true` explicitly
  set, boot proceeds but a **loud warning** is logged on every start.

Set `allow_insecure_file_backend: true` only for deliberate, isolated
development setups where you understand that plaintext keys are exposed to
anything that can read the process memory or the key directory.

## Deployment hardening checklist

- Run under a dedicated, unprivileged service user; use the provided systemd
  hardening (`NoNewPrivileges`, `ProtectSystem=strict`, `MemoryDenyWriteExecute`,
  etc.).
- Serve TLS 1.3, or terminate TLS at a co-located proxy that requires it; never
  expose a plaintext non-loopback listener.
- Prefer mTLS client certificates (with `require_client_cert`) or
  authorized-keys request signing for machine callers. When using JWT, use
  JWKS with `iss` and `aud` enforced and rotate signing keys at the IdP.
- Configure a caller ACL so each subject reaches only the keys it needs. For
  opcert issuance, also grant only the staged KES verification keys that caller
  may certify with each cold key; opcert requests have no unrestricted mode.
- Prefer the `pkcs11` (HSM) or `vault` backend so keys never enter the process;
  reserve `software`/`file` for development.
- Run the watermark in `enforce` mode with a durable `file` (SQLite) store for
  one active signer. Multiple replicas for the same keys require one shared
  `postgres` store; never point active replicas at independent databases or
  per-instance stores. Bursa requires hostname-verified TLS for remote database
  connections; configure failover so every acknowledged watermark row survives
  promotion.
- Restrict the config file, TLS key, and any key files to the service user.
- Scrape `/metrics` from its dedicated listener. It binds loopback unless
  `metrics.address` is set; bind it only where your scraper can reach it and
  nothing untrusted can. Alert on
  `bursa_signer_watermark_conflicts_total` and
  `bursa_signer_backend_errors_total`.

# Attested Remote Key Custody

An attested backend holds private keys inside a trusted execution environment
(TEE) and lets the signer use them only through a purpose-bound protocol. The
signer process never holds key material; it trusts a key only after verifying
platform attestation evidence, and it verifies every signature before use.

Three verifiers ship in the signer:

| Backend `type` | Platform | Evidence | Verified against |
|----------------|----------|----------|------------------|
| `nitro` | AWS Nitro Enclaves | COSE_Sign1 attestation document | pinned AWS Nitro root certificate, expected PCR values |
| `confidential-space` | GCP Confidential Space | Google Cloud Attestation OIDC token | Google's published token signing keys, audience, container image digest |
| `armory` | USB armory Mk II with an SE050 | Ed25519 signature by the device identity key | pinned identity public key |

## Trust boundaries

| Component | Trusted for | Not trusted for |
|-----------|-------------|-----------------|
| Enclave workload (measured image) | holding keys, enforcing its own signing policy | nothing beyond its measurement |
| Cloud attestation service / KMS | issuing evidence; releasing wrapped key material only to the measured workload | - |
| Host OS and Nitro proxy client identity | restricting enclave lifecycle, inventory and challenge RPC access to the dedicated proxy process | confidentiality of custody keys, availability |
| Host proxy (vsock or socket forwarder) | presenting the authorized RPC client identity | custody-key confidentiality; it can drop, delay, replay, or rewrite messages |
| Signer process | caller authentication, per-key policy, Cardano operation validation, watermarks, signature verification | key custody |

Because the proxy remains untrusted for response integrity, correctness rests
on four checks the signer performs itself:

1. The key inventory is accepted only when its attestation evidence verifies and
   commits to the signer's fresh nonce, the exact key list and, when selected,
   the requested profile (`InventoryBindingForProfile`). Evidence cannot be
   replayed for another nonce or paired with a different profile or key list.
2. Every sign request carries a fresh random nonce that the response must echo;
   a stale or replayed response is refused.
3. Every signature is verified against the attested public key before it is
   returned or used (`SignTx`, `SignOpCert` and `SignCIP8` all verify). A
   signature from any other key is discarded.
4. A backend configured with a profile requires a second signature over the
   complete request and Cardano signature. This prevents a proxy from selecting
   a different profile while replaying a valid signature from the same key.

### Authorization boundary

The Nitro host/enclave gRPC channel requires mutual TLS. The enclave trusts only
client certificates issued by its dedicated proxy CA, and the proxy client key
must be owner-only. A signing RPC also needs a fresh one-time enclave challenge and a request
signed by the separate signer authority key. The signer process holds that private key; the
proxy can only forward signed requests. A root compromise can reach both
identities, while disclosure of the proxy client key alone cannot request a
cold-key signature. Enclave/KMS custody still prevents extraction of the private
cold key.

The enclave also enforces, inside the measured image:

- the purpose, role and payload-shape rules below;
- a monotonic operational-certificate issue counter for the lifetime of each
  loaded cold key;
- any transaction policy the operator relies on when the host is not trusted;
- refusal of a repeated request nonce.

Reloading the same key preserves the in-memory nonce and counter guards. A new
key or enclave restart resets them, so the signer's durable watermark remains
required. The Nitro backend additionally seals its counter into host storage
and restores it on reload (see [Nitro custody](nitro-custody.md)); the
watermark remains required there too, since the host can roll that state back.
The Nitro enclave signs an identical payload again at the stored counter, so a
retry succeeds when the response was lost before the signer committed the
issue counter. The enclave refuses a different payload at that counter, and
the signer's watermark refuses a retry after the signer committed it.

The Confidential Space workload also requires TLS 1.3 mutual authentication
for both protocol endpoints. This prevents network clients without the
signer's certificate from requesting inventory or signatures. The client
private key resides on the signer host, so compromise of that host also
compromises this caller credential. The workload's payload and durable counter
checks remain the limits on what that credential can request.

Anything else the enclave does not enforce is only as strong as the host
authorization boundary.

## Protocol

The protocol version is `bursa-attested-signer/1`. The inventory response and
both sign messages carry it, and a peer answering with another version is
refused. The inventory request carries the nonce and optional profile. Messages
are JSON; `[]byte` fields are base64.

`POST /v1/inventory` takes `{"nonce": <32 bytes>, "profile": <optional string>}`
and returns:

```json
{"version": "bursa-attested-signer/1",
 "keys": [{"role": "pool", "public_key": "<32 bytes>"}],
 "attestation": "<platform evidence>"}
```

For an unprofiled workload, the evidence must commit to
`sha256("bursa-attested-signer/1" || nonce || for each key: decimal(len(role)) || ":" || role || public_key)`.
For a non-empty profile, let `LP(x)` be `decimal(len(x)) || ":" || x`; the
evidence must instead commit to
`sha256(LP("bursa-attested-inventory-profile/1") || LP("bursa-attested-signer/1") || LP(nonce) || LP(profile) || for each key: decimal(len(role)) || ":" || role || public_key)`.
Nitro carries the selected digest in the document's `user_data`. Confidential Space carries the selected digest as
`hex(binding)` in the token's `eat_nonce`; Armory signs the profile-bound digest
with the device identity key. Keys are identified by their Cardano key hash
(blake2b-224 of the public key) and carry the role the enclave attests:
`payment`, `stake`, `drep`, `cc-hot`, `cc-cold`, `pool`, or `policy`.
An unknown role, a malformed public key, or a duplicate key fails the load, and
a failed load leaves the backend serving no keys.

The JSON request and response shapes and protocol version remain unchanged.
Profiled producers and consumers must be upgraded together: mixing the legacy
unprofiled digest with the profile-bound digest fails inventory attestation.

`POST /v1/sign` takes:

```json
{"version": "bursa-attested-signer/1", "purpose": "opcert",
 "key_hash": "<56 hex>", "role": "pool", "nonce": "<32 bytes>",
 "payload": "<bytes>", "profile": "<optional string>", "era": "<optional uint>"}
```

and returns `{"version", "nonce", "signature", "binding_signature", "issue_counter"}` or
`{"version", "nonce", "error"}`. `binding_signature` is required when the
backend has a profile and omitted for compatibility when it does not.

| Purpose | Payload | Additional field | Key role |
|---------|---------|------------------|----------|
| `tx-body` | Exact encoded transaction body | Resolved `era` | any |
| `tx-hash` | 32-byte transaction body hash (legacy) | - | any |
| `opcert` | 48-byte OCertSignable: KES vkey, issue counter, KES period | - | `pool` only |
| `opcert-next` | 48-byte payload: KES vkey, on-chain opcert counter, KES period | - | `pool` only |
| `cip8` | COSE Sig_structure for CIP-8 data signing | - | any |

For `tx-body`, the workload evaluates the body, computes its Blake2b-256 hash,
and signs that hash. Bursa independently extracts the original body bytes from
the transaction, verifies the returned signature against their hash, and
refuses a response for a body substituted by the proxy. It does not re-encode
the body before sending or hashing it.

For `opcert-next`, the payload carries the counter currently on chain, not the
number to issue. The enclave keeps its own floor on the chain counter and
issues the chain counter plus one, or refuses a chain counter below its floor;
a higher number would leave a gap nodes reject. It returns that
number as the JSON number `issue_counter` and signs `kes_vkey || issue || period`
(issue and period as 8-byte big-endian). The binding signature covers the
request as sent, so its payload still holds the chain counter. Bursa never
picks the issue number. It refuses the response unless `issue_counter` is
present and greater than the chain counter, and the signature verifies under
the pool key over the reconstructed bytes. The coordinator's
`SignOpCertFromChain` uses this purpose for attested pool keys and also
refuses any `issue_counter` other than the chain counter plus one. The method is
`SignOpCertNext(ctx, kesVKey, chainCounter, kesPeriod)` on attested pool keys
(`OpCertNextSigner`); the plain `SignPurpose` path refuses this purpose because
it cannot return the issue number. The signer's `opcert` request, where the
caller supplies the counter, is unchanged.

The binding signature is Ed25519 over the SHA-256 digest of the request fields
and Cardano signature. Each field is framed as its decimal byte length, `:`,
then its bytes, in this order: version, purpose, key hash, role, nonce, payload,
profile, decimal era, signature. Bursa verifies it with the requested key.

The signer refuses a request whose payload shape or key role does not fit its
purpose before contacting the enclave. KES header signing is not carried here:
it uses the KES agent's `sign` mode, whose request is likewise typed (see
[`kes-agent-protocol.md`](kes-agent-protocol.md)).

The existing signer checks stay authoritative: caller ACL, per-key policy,
Cardano operation validation, watermarks, role guard for operational
certificates, and signature verification all run in the signer before and after
the enclave call. A plain `Sign` on an attested key is refused.

The Nitro signer can reach its enclave through an `http://`, `https://` or
`unix:///path` address because attestation and response verification protect
that protocol across the host proxy; the proxy-to-enclave gRPC hop uses mutual
TLS for proxy authorization. Confidential Space requires an `https://`
address, a pinned server CA, and a signer client certificate. Forwarding the
address onto the platform's vsock or workload port remains the deployment's
job.

## AWS Nitro Enclaves

```yaml
backends:
  - name: "nitro"
    type: "nitro"
    address: "unix:///run/bursa/enclave.sock"   # host proxy to the enclave vsock
    host_key_file: "/etc/bursa/signer/nitro-host.skey"
    root_ca_file: "/etc/bursa/signer/aws-nitro-root.pem"
    pcrs:
      0: "<96 hex: image measurement from the built EIF>"
      # 1, 2, 8 optional
```

- `root_ca_file` is the AWS Nitro Enclaves root certificate, obtained from AWS
  and checked against the fingerprint AWS publishes. The signer trusts no
  embedded root.
- PCR0 is mandatory and must not be all zeros. A debug-mode enclave reports zero
  PCRs, so it can never match; an unattested or debug build is refused at boot.
- The attestation document's certificate chain must verify to the pinned root at
  the current time, and its ES384 signature must verify under the leaf key.
- Boot fails if attestation fails. Re-attestation (for example after an enclave
  restart) is `AttestedBackend.Load`, which drops all keys before verifying.

Operators wire the enclave side as follows; these controls live in AWS and in
the enclave image, outside the signer:

- Store only envelope-encrypted key material in Secrets Manager; the data key is
  wrapped by a KMS key.
- Bind decryption to the measured image with a KMS key policy that allows
  `kms:Decrypt` only when the request carries a Nitro attestation and
  `kms:RecipientAttestation:ImageSha384` equals the EIF's PCR0 (add
  `kms:RecipientAttestation:PCR1`/`PCR2` as needed). KMS then refuses a
  differently measured or debug enclave.
- Build the EIF reproducibly from pinned inputs and record its PCR values from
  the build output. Rotating the image changes PCR0: add the new value to the
  KMS policy and to `pcrs`, roll the signer, then remove the old value.

The production workload, host proxy, provisioning/reload flow, KMS policy, and
PCR build and rotation procedure are documented in
[`nitro-custody.md`](nitro-custody.md). That enclave signs `opcert` and
`opcert-next` requests. It serves the profiles it was started with, each with
its own counter state; a Nitro backend sets `profile` only to one of them, and
leaves it empty for an enclave started without any.

## GCP Confidential Space

```yaml
backends:
  - name: "gcp-cs"
    type: "confidential-space"
    address: "https://workload.example.internal:8443"
    profile: "pool@mainnet"                     # optional; must match a `--profile` of `bursa confidential-space-workload`, unset without any
    audience: "https://signer.example.internal"
    image_digest: "sha256:<64 hex>"
    tls_ca_file: "/etc/bursa/confidential-space-ca.pem"
    tls_client_cert_file: "/etc/bursa/confidential-space-client.pem"
    tls_client_key_file: "/etc/bursa/confidential-space-client-key.pem"
    # jwks_url: defaults to Google's published token signing keys
```

The signer accepts a token only when all of these hold:

- it is RS256-signed by a key in the JWKS (HTTPS, or loopback HTTP, only);
- issuer is `https://confidentialcomputing.googleapis.com`, audience equals
  `audience`, and `iat`, `nbf`, and `exp` are present and valid;
- `dbgstat` is `disabled-since-boot`, `swname` is `CONFIDENTIAL_SPACE`, and
  `secboot` is true, `hwmodel` is `GCP_AMD_SEV`, `GCP_AMD_SEV_ES`, or
  `GCP_INTEL_TDX`, and the image carries the `STABLE` support attribute;
- `submods.container.image_digest` equals `image_digest`;
- `eat_nonce` contains the inventory binding.

The Workload Identity Pool provider that authorizes access to Cloud KMS and
Cloud Storage (or Secret Manager, with `--state-secret`) must enforce the same hardware boundary in its
[attestation policy](https://cloud.google.com/confidential-computing/confidential-space/docs/create-grant-access-confidential-resources#create-an-attestation-policy).
Use `assertion.hwmodel == "GCP_AMD_SEV"` for AMD or
`assertion.hwmodel == "INTEL_TDX"` for Intel, matching Google's documented
[Workload Identity attestation assertion values](https://cloud.google.com/confidential-computing/confidential-space/docs/reference/attestation-assertions#vm-assertions),
and combine that condition with the software name, `STABLE` support attribute,
and container image digest conditions. The custom OIDC token verified by Bursa
uses `GCP_INTEL_TDX` for Intel. Neither policy admits `GCP_SHIELDED_VM`.

### Pool cold-key workload

The `bursa confidential-space-workload` command is the enclave side of the
protocol for one pool cold key. It runs from the signer container image, obtains
custom tokens from the Confidential Space launcher socket, and exposes only
`/v1/inventory` and `/v1/sign` over TLS 1.3. Both endpoints require a client
certificate signed by `--client-ca-file`. The sign endpoint accepts only a
`pool` key with the `opcert` or `opcert-next` purpose and the 48-byte
operational-certificate payload. It rejects reused request nonces and verifies
each signature before returning it.

The workload serves both opcert forms, and keeps all counter state in the
Cloud Storage counter object:

- `issue_counter` requests (`opcert`) must carry the next number in the
  object's sequence. The workload records that number and the certificate's
  KES period.
- `chain_counter` requests (`opcert-next`) follow the armory device's rules.
  The workload issues the chain counter plus one and returns it as
  `issue_counter`. It records the highest chain counter reported, the last
  number issued and that certificate's KES period. It refuses a chain counter
  below the recorded one ("chain counter below the recorded on-chain counter")
  or above the last issued number ("chain counter above the last counter the
  device issued"); the signer maps both to HTTP 409. It also refuses
  reissuing the last number at a lower KES period ("KES period below the
  logged opcert at this counter"), and with the same text a chain counter
  that would issue a number below the last issued one, whose KES period is
  not recorded, so the last issued number never decreases. Repeating the
  recorded request signs again without a write.

The counter object keeps its version. It gains `opcert_floor`, `last_issued`
and `last_issued_period`, omitted while zero, so an object written earlier
loads unchanged. For such an object the last issued number is taken to be the
one before `next_issue_number`, and the unknown KES period is 0 and refuses
nothing. Both request forms write the new fields, and an earlier workload
release cannot read an object that has them; roll the workload forward, not
back, once this release has signed a certificate.

#### Profiles

Without `--profile` the workload serves unprofiled requests only, and refuses
any request or inventory that names a profile. With `--profile NAME`
(repeatable) it serves each named profile, so one workload can serve a pool on
several networks, or several pools, to signer backends that each set
`profile`. A single-key envelope holds one cold key under every profile; a
multi-key envelope (see "Several pool keys in one workload") holds a different
cold key under each profile:

- Requests and inventories must name a configured profile; an unprofiled
  request or an unknown profile is refused, and the refusal consumes no nonce
  and no counter. A profile name is 1 to 32 characters from letters, digits
  and `._@-`, as on the armory device.
- Each profile has its own counter object,
  `<counter-object>/profiles/<profile>`, for both `opcert` and `opcert-next`,
  so profiles never share an issue counter, chain-counter floor or KES-period
  record. The object records its `profile`, and the workload refuses an object
  that names another profile or none. The unprofiled object at
  `--counter-object` is neither read nor written, and is unchanged; a profile
  does not adopt it, so a profile's counter starts empty. Use `opcert-next`,
  which takes the on-chain counter, to continue a pool whose certificates were
  issued earlier.
- Every profiled response carries `binding_signature`, the pool key's
  signature over `AttestedResponseBinding` (the request including its profile,
  and the Cardano signature). The signer rejects a response whose binding does
  not match the profile it asked for, so an untrusted proxy cannot move a
  request to another profile.
- The attestation token is bound to the nonce, selected profile and key list.
  With a single-key envelope the key is the same under every profile, while
  inventory attribution, signing requests and counters remain separated by
  profile. With a multi-key envelope the key list of a profile is that
  profile's key alone.
- First boot, and a restart that finishes a pending bootstrap, create every
  profile's counter object, as they create the unprofiled one. With an active
  envelope a missing profile counter stops startup, so a deleted object is not
  silently reset. To add a profile, grant its object (see the permissions
  below) and start the workload once with `--create-profile-counter NAME`
  (repeatable) naming only the profiles being added, then remove the flag.
  The flag creates the missing counter of the named profiles only; a missing
  counter of any other profile still stops startup, and a named profile's
  object deleted while the flag is set would be recreated empty. A counter
  object that carries a `profile` cannot be read by an earlier workload
  release.

The first boot generates the Ed25519 pool key and an AES-256-GCM data-encryption
key inside the workload. Cloud KMS wraps the data-encryption key. The workload
persists only authenticated ciphertext, the wrapped data-encryption key, and
public metadata in the file named by `--wrapped-key-file`. It first publishes a
`counter-pending` envelope with mode `0600`, creates the matching counter
object, and atomically replaces the envelope with an authenticated `active`
form before serving. A restart can finish an interrupted pending bootstrap with
the same pool identity. An active envelope never recreates a missing
unprofiled counter, and creates a missing profile counter only under
`--create-profile-counter` naming that profile.
Cloud KMS must unwrap the same data-encryption key before the public key is
served. A denial, corrupt envelope, mismatched KMS resource, or changed public
metadata stops startup.

The command requires one storage mode, below, and the following; the
`--profile` lines are optional (see Profiles above):

```text
bursa confidential-space-workload \
  --listen :8080 \
  --audience https://signer.example.internal \
  --kms-key projects/PROJECT/locations/LOCATION/keyRings/RING/cryptoKeys/KEY \
  --wrapped-key-file /var/lib/bursa/pool-cold.wrapped \
  --counter-bucket POOL_COUNTER_BUCKET \
  --counter-object pool-cold/counter.json \
  --profile pool@mainnet --profile pool@preview \
  --wif-credentials /etc/bursa/wif.json \
  --tls-secret projects/PROJECT/secrets/WORKLOAD_TLS \
  --client-ca-file /etc/bursa/client-ca.pem
```

#### Workload inputs

A Confidential Space VM has no persistent storage, so every input reaches the
container either inside the measured image or from a cloud store read through
the attested federated identity.

| Input | Flag | How it reaches the VM |
| --- | --- | --- |
| Client CA | `--client-ca-file` | File in a deployment image derived from the Bursa image |
| WIF credential configuration | `--wif-credentials` | File in the same derived image |
| Server certificate chain and private key | `--tls-secret` | One PEM bundle in Secret Manager, read at startup |

The client CA and the WIF configuration are not secret. The client CA is the
workload's only caller-authorization root, since the workload verifies no host
signature, so it must be integrity-protected: inside the image, whose digest the
WIF provider and KMS bindings require, it is. The WIF configuration is needed
before any cloud call, so it cannot come from a cloud store. Build both into a
small image derived from the Bursa image and deploy that image:

```dockerfile
FROM ghcr.io/blinklabs-io/bursa@sha256:BURSA_IMAGE_DIGEST
COPY confidential-space-client-ca.pem /etc/bursa/client-ca.pem
COPY confidential-space-wif.json /etc/bursa/wif.json
```

Pass `--client-ca-file /etc/bursa/client-ca.pem` and
`--wif-credentials /etc/bursa/wif.json`. The WIF provider and the KMS bindings
must name the digest of the derived image, not of the Bursa image.

The TLS private key never ships in an image. `--tls-secret
projects/PROJECT/secrets/SECRET` names an existing Secret Manager secret whose
most recently created version holds one PEM bundle: the certificate chain, leaf
first, and one private key, in any order, with nothing but white space between
the blocks. The workload reads it through the same external-account
credentials as `--state-secret`, and it excludes `--tls-cert-file` and
`--tls-key-file`; exactly one TLS source is required, and a certificate file
without a key file (or the reverse) is refused. A malformed secret name is
refused before the workload starts. Startup stops if the read fails, the
version is empty or not PEM, the bundle has text outside its PEM blocks, a block
of another type, no certificate, no private key or more than one key, or the key
does not match the leaf certificate. Errors and logs carry no key material. The
workload clears its own copy of the bundle after parsing; the parsed key stays
in process memory while the workload serves.

The workload reads the secret once at startup, through the `latest` alias,
since a stale read of a certificate is harmless. The alias names the most
recently created version and does not skip a disabled one: disabling the newest
version stops the next start rather than falling back to an older one. Rotating
the certificate takes a new version and a restart.

Grant the image's federated principal `secretmanager.versions.access` on that
secret only. It needs no other permission on it, and the TLS secret is a
different secret from the `--state-secret` one.

The file flags `--tls-cert-file` and `--tls-key-file` still work as before, for
a host that has a persistent, protected file system.

#### Storage modes

Exactly one storage mode is selected:

- `--wrapped-key-file`, `--counter-bucket` and `--counter-object`, all three
  (above): the wrapped key in a file and the counters in Cloud Storage.
- `--state-secret projects/PROJECT/secrets/SECRET`: the wrapped key and every
  counter in one existing Secret Manager secret, for a workload with no
  persistent storage and no bucket. It excludes the three flags above.

With `--state-secret` the secret holds one JSON document: the wrapped-key
envelope, stored byte for byte, and one sealed counter record per profile (the
unprofiled state is its own record). Each record is AES-256-GCM sealed under a
key derived with HKDF from the envelope's data-encryption key, which the
workload unwraps through Cloud KMS at startup, so only the measured workload
can read or write counters. The additional data binds the record version, the
pool public key, the KMS key name and the profile; a record moved to another
profile, or altered, stops startup. Counter rules, including `opcert-next`,
are those of the Cloud Storage counter.

- The workload reads the secret once, at startup, and memory is authoritative
  from then on. A request computes the next state and adds it as a new secret
  version before any signature is returned. The older enabled versions are then
  destroyed; a failed destroy is logged, does not fail the request, and is
  retried by the next write.
- A failed write stops the counter: every later request is refused until the
  workload restarts and reloads the newest version.
- Startup reads the newest version by number, since the `latest` alias and the
  version list are eventually consistent. If the newest version is disabled or
  destroyed, startup stops rather than load an older one.
- Bursa never creates or deletes the secret. A missing secret, a secret without
  a version, or an empty payload stops a normal start; the workload never
  generates a pool key in this mode and refuses to create one. Only the import
  below writes a wrapped key into it.
- A pending envelope creates the counters of the profiles being served, and
  `--create-profile-counter` adds a profile later, as in the Cloud Storage mode.
- There is no compare-and-swap. Run one workload per secret. The signer's
  watermark, not the secret, is the authority against a secret restored to an
  older version.
- Grant the image's federated principal, on this secret only,
  `secretmanager.versions.access`, `secretmanager.versions.add`,
  `secretmanager.versions.list` and `secretmanager.versions.destroy`, and
  Cloud KMS encrypt and decrypt on the wrapping key.

#### Importing an existing pool cold key

A registered pool cannot take a new key, so `--state-secret` is provisioned by
importing its existing cold key into the empty secret. The workload never
generates a key in this mode; the import is the only way the secret gets one.

Start the workload in import mode, against a secret whose newest version is
enabled or absent, whose enabled versions all have an empty payload, and which
has no disabled version:

```text
bursa confidential-space-workload \
  --import \
  --import-authority-file /etc/bursa/import-authority.pub \
  --state-secret projects/PROJECT/secrets/SECRET \
  --audience https://signer.example.internal \
  --kms-key projects/PROJECT/locations/LOCATION/keyRings/RING/cryptoKeys/KEY \
  --wif-credentials /etc/bursa/confidential-space-wif.json \
  --tls-cert-file /etc/bursa/confidential-space-server.pem \
  --tls-key-file /etc/bursa/confidential-space-server-key.pem \
  --client-ca-file /etc/bursa/confidential-space-client-ca.pem
```

`--import` requires `--state-secret` and `--import-authority-file`, and excludes
`--profile` and `--create-profile-counter`: the profiles come from the request.
`--import-authority-file` holds the hex Ed25519 or ML-DSA-65 public key of
the provisioning authority. For an authority written by `armory-pool host-key
-algorithm mldsa65`, that is the `public_key` it prints, decoded from base64
and written as hex. It must be a different key from the signer client's
mTLS identity: the workload refuses a request whose client certificate carries
the authority's key, and the import client refuses to run with one. Import mode
keeps mutual TLS, serves only `POST /v1/import/challenge` and
`POST /v1/import`, and never serves `/v1/sign` or `/v1/inventory`. It accepts
`--tls-secret` in place of `--tls-cert-file` and `--tls-key-file`, as a
signing start does.

Run the client on the machine that holds the cold key. It connects to the
workload and, unless `--jwks-url` names another source, fetches Google's token
signing keys:

```text
bursa confidential-space import \
  --address https://workload.example.internal:8080 \
  --tls-ca-file ca.pem --tls-client-cert-file client.pem --tls-client-key-file client-key.pem \
  --audience https://signer.example.internal \
  --image-digest sha256:IMAGE_DIGEST \
  --kms-key projects/PROJECT/locations/LOCATION/keyRings/RING/cryptoKeys/KEY \
  --signing-key-file pool-cold.skey \
  --vkey-file pool-cold.vkey \
  --authority-key-file import-authority.key \
  --profile pool@mainnet=8 --profile pool@preview=0
```

- `--signing-key-file` is the non-extended `StakePoolSigningKey_ed25519` file
  (`cborHex` is `5820` and the 32-byte seed), as `cardano-cli` and
  `bursa key pool-cold` write it. The seed is the workload's Ed25519 seed. An
  extended key is refused: its first 32 bytes are a scalar, not the seed.
- `--require-hybrid-tls` offers only X25519MLKEM768 and refuses a workload
  without it; start the workload with the same flag. It is off by default.
- `--vkey-file` is the pool's registered `StakePoolVerificationKey_ed25519`
  file. The client checks that the signing key derives it, and the workload
  checks it again before it wraps anything.
- `--authority-key-file` is the authority's `ArmoryHostSigningKey_mldsa65`
  envelope file, or its hex Ed25519 seed (or 64-byte private key). The workload
  must be started with the matching public key in `--import-authority-file`.
- Each `--profile` is `NAME=NEXT`. `NEXT` belongs to that profile alone: it
  seeds the profile's own counter record (`NextIssueNumber`), the one the
  profile's counter object or sealed record holds, so profiles never share it
  and may start at different values, as in the example above. It is the next
  issue number the profile may sign, for the key that profile signs with: the
  shared key with plain key paths, or the profile's own key with `NAME=FILE`.
  Work it out per profile, from that profile's key and chain.
  Stop issuing certificates with the old signer first. `NEXT` is one above the
  highest issue number that key has signed on that profile's network, whether
  or not that certificate is on chain, and never below that pool's on-chain
  operational-certificate counter plus one. Take that highest number from the
  old signer's records; do not import while it cannot be established. Use `0`
  for a profile whose key has never issued. For a positive `NEXT`, both the
  last issued number and the `opcert-next` floor of that profile are
  `NEXT - 1`, so the explicit-counter path cannot issue below `NEXT` and
  `opcert-next` refuses a chain counter below `NEXT - 1`. `NEXT = 0` records no
  issued certificate and no floor. The workload cannot correct `NEXT` after the
  import.

The import runs in three steps.

1. The challenge. `POST /v1/import/challenge` makes a one-use X25519 key pair,
   a one-use ML-KEM-768 key pair and a fresh 32-byte challenge, and returns both
   public keys (`public_key`, `kem_public_key`) with an attestation token whose
   nonces are `hex(challenge)` and `hex(SHA-256(len-prefixed X25519 public key
   and ML-KEM encapsulation key))`.
2. The client check. The client verifies the token with the signer's
   Confidential Space verifier: Google's signature, the audience, the image
   digest, the production image (`disabled-since-boot`, secure boot, a stable
   image), and that the token carries both nonces. It builds nothing, and sends
   nothing, if any check fails.
3. The request. The client seals the key and the profile list to the workload's
   keys with a hybrid X25519 and ML-KEM-768 exchange, HKDF-SHA-256 and
   XChaCha20-Poly1305. It encapsulates to the workload's ML-KEM key and sends the
   ciphertext as `kem_ciphertext`; a request without it is refused. The HKDF
   input is the X25519 shared secret followed by the ML-KEM shared secret, so a
   recording of the exchange stays sealed unless both X25519 and ML-KEM-768 are
   broken. The HKDF salt and the AEAD additional data are a binding over the
   protocol version, the route, the challenge, the token nonce, both X25519
   public keys, the ML-KEM encapsulation key and ciphertext, the KMS key name and
   the sorted profile names. The
   authority signs, with Ed25519 or ML-DSA-65 as its key is, a digest of that
   binding and the SHA-256 of the ciphertext, as Nitro provisioning signs its
   binding.

#### Several pool keys in one workload

A single-key envelope holds one cold key and every profile signs with it.
To hold a different cold key under each profile, so that several pools share
one workload, KMS binding and state secret, import with a key per profile: give
`--signing-key-file` and `--vkey-file` as `NAME=FILE` for every `--profile`,
each profile under a distinct key:

```text
  --profile pool-a@mainnet=8 --profile pool-b@mainnet=0 \
  --signing-key-file pool-a@mainnet=pool-a.skey \
  --signing-key-file pool-b@mainnet=pool-b.skey \
  --vkey-file pool-a@mainnet=pool-a.vkey \
  --vkey-file pool-b@mainnet=pool-b.vkey
```

A value is `NAME=FILE` when the text before its first `=` is a valid profile
name; write a path that contains `=` as `./PATH`. Plain paths, one of each, are
the shared key as before, and the two forms are not mixed. The profiles must be
exactly the `--profile` set, the keys must differ (a key given under two
profiles is refused; use a plain path to share one), and each key must derive
its own `--vkey-file`.

The import then writes an envelope of version
`bursa-confidential-space-key/3`. (`/2` is the existing pending/active
envelope, so the multi-key envelope is `/3`.) It has no top-level key; `keys`
maps each profile to its public key and its sealed seed, all under one
KMS-wrapped data-encryption key. The wrapped key's additional data covers the
whole profile-to-public-key map and each seed's covers its profile, so moving a
seed to another profile or editing the map stops startup. The envelope is
always `active`, only an import writes it, and the workload never replaces it
or generates a key for it.

- Inventory for a profile reports that profile's key only. A request signs with
  the profile's key and must carry that key's hash; another profile's hash is
  refused without consuming a nonce or counter. `binding_signature` is made
  with the profile's key, so a signer backend verifies it against the key its
  own inventory reported.
- Counters stay per profile, as above, and each is bound to its profile's key.
  Each is seeded from that profile's own `NEXT`, which is not shared with any
  other profile.
- Start the workload with exactly the `--profile` flags of the envelope's
  profiles. A start with an unprofiled workload, a missing profile, or a
  profile the envelope holds no key for stops, and so does
  `--create-profile-counter` naming a profile with no key.
- The set of profiles is fixed at import. To add or remove a profile or key,
  import into a new, empty state secret.
- Migration: a single-key envelope (`/1` and `/2`) and its state secret load
  unchanged, with or without `--profile`, and unprofiled behaviour is
  unchanged. Nothing converts one into the other. A state secret that holds a
  `/3` envelope cannot be read by an earlier release, which refuses the
  envelope, so a workload cannot be rolled back to one while it is in use.
- The import protocol for per-profile keys is
  `bursa-confidential-space-import/2`; the binding covers the version, so a
  request cannot be replayed as the shared-key `/1`. An import client and
  an import-mode workload must both be of a release that has it.

`POST /v1/import` verifies the authority's signature, opens the request, and
spends the challenge, which is used once. It then checks that the key derives
the expected verification key and refuses a mismatch, wraps the key into an
`active` envelope exactly as a generated key is wrapped, and adds the envelope
and one sealed counter record per profile as a new version of the secret,
refusing if any enabled version already holds data or any version is
disabled. The check and the write are not atomic: run one import-mode workload
per secret. A request is refused if it is altered, replayed, built for another
route, signed by another authority, or sent while the secret is not empty.
After a successful import the workload wipes the ephemeral key and the
plaintext and exits. A refused import leaves it running; the client requests a
fresh challenge for the next attempt.

Start the workload without `--import` and with the `--profile` flags of the
imported profiles to serve the key. The envelope is `active`, so a start
creates no counter: a profile that was not imported stops startup.

An import into an empty secret is the whole of this mode. It does not add a
pool to a secret that holds a key. It holds one key that every profile signs
with, or, with `NAME=FILE` keys, one key per profile.

Configure `tls_ca_file` on the signer with the CA that issued the workload
server certificate. Configure `tls_client_cert_file` and
`tls_client_key_file` with a client identity issued by the CA passed to
`--client-ca-file`. The workload has no plaintext or optional-client-certificate
mode.

By default a signer without the hybrid key exchange still negotiates a
classical one. Both ends are Bursa, so `--require-hybrid-tls` on the workload
and `require_hybrid_tls: true` on the signer backend offer only X25519MLKEM768
and refuse a peer without it. `bursa confidential-space import` takes
the same `--require-hybrid-tls` flag. On the backend the setting needs an
`https` address. A TLS-terminating proxy in the path breaks it, which is why it
is off by default. The `nitro` and `armory` backends take the same setting only
with an `https` address, which the `unix://` socket of `bursa nitro proxy` and
the armory's plain `http://` link are not. Backend types other than
`confidential-space`, `nitro` and `armory` refuse it.

The credential file must be a Google external-account configuration that uses
`https://sts.googleapis.com/v1/token`, does not impersonate a service account,
and reads its text subject token only from
`/run/container_launcher/attestation_verifier_claims_token`. This is the
launcher's automatically refreshed default token for the Workload Identity
Federation provider. The custom token returned to the signer is separate: the
workload requests it for the configured signer audience with
`hex(InventoryBindingForProfile)` as its nonce on every inventory request.

Use direct resource access for the Cloud KMS key and counter object. Before a
signature is made, the workload commits the operational-certificate issue
counter to the configured Cloud Storage object with a generation precondition.
For `issue_counter` requests the first counter must be `0`, and every later
counter must be exactly one greater than the committed value. A
`chain_counter` request instead issues the chain counter plus one, which can
skip numbers or repeat the last one, and a repeat of the recorded request
signs without a write. The maximum `uint64` value is refused. This keeps the
counter consistent across restarts and concurrent workload replicas without
allowing one request to exhaust the counter range. Give the workload
identity only `storage.objects.get`,
`storage.objects.create`, and `storage.objects.delete` on the configured object
name. With `--profile`, grant them instead on each profile's object name,
`<counter-object>/profiles/<profile>`, and not on `--counter-object`, which is
then neither read nor written; grant a new profile's object before the start
that adds it. Cloud Storage requires delete permission when a new generation
replaces an existing object. Enable Object Versioning for recovery evidence,
and do not expose the workload's attestation credential outside the measured
image.
Counter objects written with `bursa-confidential-space-counter/1` migrate once
with a generation precondition: `next_issue_number` becomes the stored
`issue_number` plus one. A legacy maximum value, malformed state, or a key-hash
mismatch stops startup.

The Workload Identity Federation provider must map the container image digest
and require
`CONFIDENTIAL_SPACE`, `disabled-since-boot`, secure boot, the approved digest,
and the production support attribute. Grant encrypt and decrypt on only the
wrapping key, and the three object permissions above on only the counter
object or profile counter objects, to that digest-bound federated principal.
With `--state-secret`, grant the secret permissions above on only that secret
instead. The same condition makes Cloud KMS and Cloud Storage (or Secret
Manager) refuse an unapproved
digest, a debug image, an expired default token, or a request without
attestation. The signer
independently verifies those properties on the custom inventory token before
it accepts the public key.

With `--wrapped-key-file`, persist the wrapped-key file and counter object, or
each profile's counter object, across workload restarts. With `--state-secret`,
the secret is the persistent state; never restore it to an older version or
remove it for an existing pool key.
Losing the wrapped-key file creates a new pool identity on the next boot;
copying or rolling it back restores the same pool identity because the private
key never leaves its envelope. Back up the wrapped file together with the Cloud
KMS key's retention policy. The counter object is created with a new wrapped
identity; startup fails if that identity later has no matching counter object.
Never restore or remove a counter object for an existing pool key.

## USB armory

```yaml
backends:
  - name: "armory"
    type: "armory"
    address: "http://10.0.0.1"                  # the device on its USB network link
    profile: "pool@preview"                     # required: the device profile holding the keys
    identity_public_key: "<64 hex>"             # the device identity key, pinned
    host_key_file: "/etc/bursa/armory-host.skey" # optional: authenticates signing requests
    protocol: "negotiate"                       # optional: "1" (default), "negotiate", or "2"
```

The USB armory Mk II holds the pool cold key and the owner stake key in its
SE050 secure element, one profile per pool and network. Its signing firmware
serves this protocol at `/v1/inventory` and `/v1/sign`.

Several armory backends, each with its own profile, may hold one cold key (the
same key in profiles on different networks). Requests then name the profile; see
the runbook's profile routing section. Each backend keeps its own opcert
counter records.

For `opcert-next`, the profile record also holds the last counter the device
issued, and a chain counter above it is refused: the ledger only holds
counters the device issued. A reissue of that counter, as for a pool that has
not forged since, may not take a KES period below the one the signing log
holds for it for the same profile and cold key, so it cannot extend an older
KES key's window. A profile name reprovisioned with a different cold key does
not inherit the old key's period; the log records the cold key hash with each
`opcert-next` entry. `bursa signer`
answers a request the device refuses for its floor, its last issued counter
or a backdated reissue with HTTP 409, whatever its watermark mode: the device
signs nothing. A record written before this counter existed has
none until its next `opcert-next`. `POST /provision/floor` on the provisioning
firmware sets the floor to the operator's chain counter and clears the last
issued counter. Firmware without this counter refuses a record that carries
it, so a profile that has issued an opcert is unreadable to such firmware
until a floor reset clears the counter.

The evidence is the device identity key's Ed25519 signature over the inventory
binding. The signer accepts the inventory only when that signature verifies
under `identity_public_key`. This proves the inventory came from a device
holding the identity key. It is not a measurement of the firmware: the board
boots unsigned images, so anyone holding the device can run other firmware.
Record the identity key when the device is provisioned; the device's legacy
`/pubkey` endpoint returns a different key.

Profiled responses carry the second signature described above, so the signer
also refuses a response produced for another profile.

The firmware also answers sign requests at version `bursa-attested-signer/2`,
which `armory-pool witness` sends for `tx-body`. The reply echoes that version
and adds `summary`, the signing policy's description of the body (for a pool
registration: pledge, cost, margin, relays, the first four bytes of the VRF
key hash as `vrf=`, and up to the first four bytes of the metadata hash as
`meta=`, a shorter hash whole and `meta=none` without metadata). Its binding
appends the summary as one more length-prefixed field after the signature,
present even when empty. A
version-1 request gets the version-1 reply and binding, without `summary`.
Inventory and challenge replies stay at version 1.

### Pool registration pins

Without pins the policy checks a registration's operator, owner and reward
account only. A host that can request signatures could then register another
VRF key, other relays or another metadata URL, or set pledge, cost and margin
freely. `POST /provision/pins`, served only by the provisioning firmware and
host-key authenticated like `/provision/reward`, pins a profile's
registrations:

- `vrf_key_hash` (32 bytes, hex) must match exactly.
- `metadata_hash` (32 bytes, hex) must match exactly. With `relays_digest`
  set, an empty `metadata_hash` pins the absence of metadata: a registration
  that carries any is refused.
- `relays_digest` (20 bytes, hex) must match the registration's relays, in
  order, and its metadata URL: blake2b-160 of the CBOR array `[relays, url]`,
  each relay in its ledger encoding and `url` null without metadata
  (`policy.RelaysDigest`). Adding, removing, reordering or changing a relay, or
  changing the URL, is refused. An empty `relays_digest` leaves the relays,
  the metadata URL and the metadata hash unpinned, so registrations may change
  them without new pins, for example when a relay moves; `metadata_hash` must
  then be empty too. A host that can request signatures can then point the
  registration at other relays or other metadata, but not change the VRF key,
  pledge, cost or margin.
- `pledge_min` / `pledge_max` (inclusive), `cost_max` (inclusive) and
  `margin_max_num` / `margin_max_den` (margin at most the fraction, at most 1).

The pins are a separate 128-byte binary object per profile, `0x20e50500` plus
the profile slot, with its own versioned layout (`profile.EncodePins`); the
profile record is unchanged. A second request replaces the pins. A profile
without a pins object keeps the unpinned checks, so existing devices keep
working. The pins apply to pool registrations only. An unreadable pins object
refuses `tx-body` signing for the profile until the pins are provisioned
again. `/wipe/profile` and `/wipe/device` delete the pins object.

The startup report lists `registration pins set`, `set, relays and metadata
not pinned`, `none` or `unreadable` for each profile. Inventory replies are unchanged, so the signer's strict decoding
still accepts them. `armory-pool pins-request` prints the request body; it
takes each relay as `-relay`, in registration order (`HOST:PORT`,
`IPV4:PORT`, `[IPV6]:PORT`, `IPV4,[IPV6]:PORT` or `srv:NAME`), and the
metadata URL as `-metadata-url`, and computes `relays_digest` from them.
`-unpinned-relays` leaves the relays and metadata unpinned instead and is
refused with `-relay` or `-metadata-*`. Send the body with
`armory-pool -host-key host.skey provision pins`.

The signer sends version 1 unless the backend sets `protocol`:

- `"1"` or unset: version 1 only. The reply carries no summary.
- `"negotiate"`: `tx-body` requests go out at version 2 and the signer verifies
  the summary under the key's binding signature. If the device answers
  `unsupported protocol version` (version 1 firmware), the signer repeats the
  request at version 1 with a new nonce (and, with `host_key_file`, a new
  challenge), and keeps sending version 1 until it restarts or a request fails
  to reach the device.
- `"2"`: as `negotiate`, but a device that does not support version 2 is an
  error.

A reply at any version other than the one requested is refused. The
unsupported-version answer is not signed, so a party on the path to the device
can forge it and keep a `negotiate` signer on version 1; that loses the summary
and no signature check. Use `"2"` where the summary is required. The signer
writes the summary in the `summary` field of the `sign request` audit line for
a signed transaction; it is not part of the API response.

`host_key_file` holds a host signing key written by `armory-pool host-key`
and registered on the device. With it set, the signer fetches a one-time
challenge from `/v1/challenge` before each signature and adds `challenge`,
`host_key` and `host_signature` to the request: an Ed25519 or ML-DSA-65
signature, as the key is, over `AttestedRequestBinding`, the domain `bursa-armory-request/1` followed by the
request fields and the challenge, length-prefixed as in the response binding.
A device with a registered host key refuses requests without it. The file
must not be readable by group or others, and an unreadable or malformed file
fails startup. A multi image (below) authenticates inventory requests as well:
a host-key enclave whose unauthenticated `/v1/inventory` request is refused
asks again with `challenge`, `host_key` and `host_signature`, signed over
`AttestedInventoryRequestBinding` (the domain `bursa-armory-inventory-request/1`,
the nonce, the profile and the challenge, length-prefixed). The inventory
attestation binds the selected profile but does not separately encode a network
or chain, so the pinned identity key verifies a multi image as any other. Point
`host_key_file` at the key of the profile's scope.

### Cold key provisioning

The provisioning firmware's `POST /provision/cold` imports a cold key into a
free cold key object (`0x20e50010`-`0x20e5001f` or `0x20e50600`-`0x20e5060f`):
`{"cold_key_id": N, "signing_key": "<cborHex>"}`, the cardano-cli `cborHex`
(`5820` and the 32-byte seed). An existing object is never replaced; repeating
the request with the same key confirms the earlier import.

The device never generates a cold key. A key made inside the SE050 cannot be
exported or backed up, so a lost or broken device would lose the pool for
good. A cold key is always created off the device, kept in a backup, and
imported, so the pool can move to a replacement device.

Before `armory-pool` reads a cold or owner signing key from standard input, it
requires `-identity`, obtains a one-time challenge, and sends its ephemeral
X25519 public key to `/v1/identity`. The device answers with an ephemeral
X25519 public key and an ephemeral ML-KEM-768 encapsulation key, and signs the
route, challenge, the host key, both device keys, and its public identity under
the pinned identity key. The tool verifies that proof before reading the
request. It then performs the X25519 exchange, encapsulates to the ML-KEM key,
and derives the channel key with HKDF-SHA-256 from both shared secrets, the
signed binding and the KEM ciphertext. The complete request is encrypted under
that key with XChaCha20-Poly1305 and sent with the host X25519 public key and
the KEM ciphertext. Reading a recorded request therefore requires breaking
both X25519 and ML-KEM-768, which keeps a cold-key seed confidential against an
adversary who records the link now and gains a quantum computer later. A device
rejects a request that carries no KEM ciphertext, and the tool rejects a proof
with no valid ML-KEM key, so the tool and the device firmware must be updated
together: a device with older firmware needs reflashing. A forwarding or
substituted HTTP endpoint sees only ciphertext. This holds only when the pinned
identity came from a trusted source: `armory/e2e/sim-signer-opcert.sh` pins the
identity it read over the same link, which protects against a later
substitution but not against an endpoint present from the start.

The identity proof rate limit is device-wide, so a peer on the USB link can
exhaust it and keep the operator from provisioning until the window passes.

The device zeroes its decrypted request buffer and decoded key after the
request. `armory-pool` clears the explicit plaintext request buffer after
encryption; host JSON processing and transport layers can retain copies outside
the device's zeroization boundary.

The provisioning firmware accepts private keys only through the encrypted
`/provision/cold` and `/provision/profile` requests. It does not serve the
legacy plaintext `/provision` import.

### Provisioning and wipe authentication

The provisioning and wipe images authenticate requests with the host keys the
signing routes use. A host key is registered for the network and chain of the
image that registers it, and an image trusts only keys of its own network and
chain. The exception is a key registered by an image that did not scope host
keys: it carries no network or chain, and every image but a mainnet one
trusts it. The provisioning and wipe images serve `POST /v1/challenge`.

- While no host key of any network or chain is registered, the provisioning
  routes take unsigned requests, so a fresh device can be set up. This is the
  only time `POST /provision/host-key` adds a key unsigned, and the
  provisioning and wipe images accept `POST /reset` unsigned only in this
  bootstrap state.
- Once any host key is registered, `/provision/profile`, `/provision/floor`,
  `/provision/reward`, `/provision/pins`, `/provision/cold`,
  `/provision/identity`, `/provision/host-key`, `/provision/host-key/revoke`,
  `/wipe/profile`, `/wipe/cold`, `/wipe/signlog` and `/reset` need `challenge`,
  `host_key` and `host_signature` fields
  from a host key of the image's network and chain. A key of another network
  or chain does not qualify, and does not let the image's first key in
  unsigned. Private-key requests also use the identity-authenticated encrypted
  channel described above.
- The signature is an Ed25519 signature over `AdminBinding`: the domain
  `bursa-armory-admin/1`, the route, the request as the device's Go types
  encode it with the three fields empty and each private key (`signing_key`
  of `/provision/cold`, `owner_signing_key` of `/provision/profile`) replaced
  by the hex SHA-256 of its decoded bytes, and the challenge, each
  length-prefixed as in the request binding. The signature thus binds the
  exact key while the key never passes through the JSON encoder used for the
  binding. The challenge is one-time.
- The device's last host key cannot be revoked: an empty list is the
  bootstrap state, which accepts provisioning without a host signature and
  permits the first host-key enrollment.
  Add the replacement key first, then revoke the old one; only a device wipe
  returns to the bootstrap state.
- The canonical host key list is SE050 object `0x20e50021`. Replacements are
  first written and verified in persistent staging object `0x20e50024`; while
  it contains a valid list, it is authoritative. The canonical copy is then
  replaced and verified before the staging copy is deleted. After staging
  verifies, an interruption leaves at least one valid list, and recovery uses
  the valid stage or the canonical copy. A stage that is present but
  unreadable or malformed is not replaced by the older canonical copy: the
  device refuses every authenticated route until a restart reads a valid list
  or a device wipe resets it. An interrupted write therefore fails closed
  instead of returning a provisioned device to the unsigned bootstrap state.
- A host key list the device cannot read refuses every authenticated route,
  because no key is left to check a signature against.
- `POST /wipe/device` stays confirmed by the identity public key alone and
  unsigned. It is the recovery path when every host key is lost or the host key
  list is unreadable, and the only one: it destroys everything the armory
  holds (keys, profiles, host keys, the signing log head and the identity
  key), after which the device is in the bootstrap state again. Anyone who can
  boot the wipe image and knows the identity public key can do this.
  `POST /wipe/objects` only lists object IDs.

#### Multi image

`make imx NETWORK=multi` builds one image that serves a set of scopes: every
testnet (network id 0), `cardano-mainnet` and `prime-mainnet` (network id 1,
profile names ending `@cardano-mainnet` or `@prime-mainnet`, because chains
sharing network id 1 cannot be told apart otherwise). The single-scope images
are unchanged. `TESTNET=1` is refused with it.

- Scope binding. Every request that targets a profile needs a host key whose
  scope equals the profile's: signing, inventory, `/provision/profile`,
  `/provision/floor`, `/provision/reward`, `/provision/pins` and
  `/wipe/profile`. A testnet key never signs or provisions for a mainnet
  profile, and a cardano-mainnet key never for a prime-mainnet one. A key
  registered by an image that did not scope host keys is a testnet key. A
  new testnet profile may not take a name ending `@cardano-mainnet` or
  `@prime-mainnet`. Every profile request and every device-wide request
  needs a host key, testnet profiles included. The exceptions are the
  device's first host key, `/v1/challenge`, and the wipe image's
  `/wipe/device` and `/wipe/objects`.
- First keys. Only the provisioning image (`PROVISION=1`) accepts an
  unsigned `POST /provision/host-key`, and only while the device holds no
  host key at all, for a `scope` (`testnet`, `cardano-mainnet` or
  `prime-mainnet`) of the image; the answer lists only that scope's keys.
  The first key of every other scope is a signed add by a key of a mainnet
  scope, so an unsigned key never gains device-wide power over scopes
  already on the device. The signing and wipe images never accept an
  unsigned request. A signed add names the `scope`, which is part of the
  signed request; the key that signs it is of that scope, or, while the
  scope has no key, of a mainnet scope. The list keeps its four slots and its stored format; a
  scoped entry already holds the network id and a tag of the chain label.
  This image registers a key for one scope only and refuses a key another
  scope already holds. A key that an older image registered for several
  scopes keeps every one of them and acts under each.
- Device-wide requests. `/provision/identity`, `/wipe/signlog`, the signing
  log read and listing the keys of other scopes need a key of a mainnet scope
  while the image serves one. A key revokes keys of its own scope; revoking
  another scope's key is device-wide too, and never removes that scope's
  last key. A scope may revoke its own last key while another scope holds
  one, and gets its next first key from a mainnet key; the device's last key
  of all stays.
- One key, one scope. A cold key import or an imported owner key whose public
  key already belongs to a profile of another scope is refused, as is a cold
  key slot a profile of another scope names. Two slots of one scope may hold
  the same key.
- Cold key ownership. There are 32 cold key objects, `0x20e50010`-`0x20e5001f`
  and `0x20e50600`-`0x20e5060f`. Any scope imports into any free one, and the
  import first records the scope as its owner in one fixed-size object
  (`0x20e50023`: a version byte, then per cold key object a claimed flag, the
  network id and the chain tag). A cold key object holding a key is used only
  by its owner: `/provision/cold` and `/provision/profile` refuse another
  scope's, so a cold key imported by one scope cannot be taken by a profile of
  another, across restarts too. An empty object is free whatever a stale claim
  says. Single-scope images keep the record with their own scope. A corrupt
  record is refused with an error until the device is wiped. Signing refuses
  a cold key the record gives to another scope than the profile's; a record
  that cannot be read, or no claim, does not stop signing. A profile stored
  by an older image is still served.
- Legacy and unowned keys. A cold key an older image stored has no claim; it
  belongs to the scope of the profiles that name it, and to none when
  profiles of two scopes name it. A key with no claim and no
  profile belongs to no scope and every scope is refused; a mainnet key
  removes it with the wipe image's `/wipe/cold`. A multi image refuses it,
  and a single-scope image keeps serving it as before.
- Removing cold keys and profiles. `POST /wipe/cold` on the wipe image, with
  `identity_public_key` and `cold_key_id` and signed by a host key, deletes a
  cold key no profile names and its claim. The owner's key may; a key of a
  mainnet scope may delete a testnet key or one with no owner, never the
  other mainnet scope's. A key a profile names goes with `/wipe/profile`,
  which a mainnet key also sends for a testnet profile.
- Not changed: `/wipe/device`, which stays confirmed by the identity public
  key alone as the recovery path when every host key is lost, and
  `/wipe/objects`, which only lists object IDs and needs no confirmation.
- Encrypted private keys. Cold and owner private keys use the same encrypted
  provisioning routes in single-scope and multi images.
- No downgrade. An image older than this one does not know the persistent
  host-key staging object, the second cold key block
  (`0x20e50600`-`0x20e5060f`) or the
  ownership record: its
  `/wipe/device` leaves them on the chip, and it imports into an object
  another scope owns. Wipe with this version's wipe image before flashing an
  older one.
- Moving a testnet device. Flashing the multi image over a device that ran a
  testnet image keeps its profiles and host keys: the stored list is not
  rewritten. A testnet key does not act device-wide on the multi image and
  the device's last key cannot be revoked, so adding mainnet scopes takes a
  device wipe. `/wipe/device` deletes every armory object: the cold keys and
  their ownership record, the profiles with their owner keys and pins, the
  host keys, the signing log head and the identity key. Then, on the multi
  provisioning image, register a mainnet key unsigned and add the testnet key
  with it; send `/provision/identity`, which generates a new identity key, and
  pin its public key as `identity_public_key` in place of the old one; import
  the backed-up testnet cold keys with a signed `/provision/cold`; provision
  each testnet profile again with `chain_counter` at the pool's on-chain
  counter, and send its `/provision/pins` again.
  An owner key the device generated is gone, so the profile gets a new one
  unless its owner key is imported again. The signing log starts again on a
  zeroed card, as for any device wipe.

`armory-pool` signs these requests with its host key. The request JSON is read
from standard input and the device's answer is printed. `armory-pool host-key
-out host.skey` writes a new host key and prints the `/provision/host-key`
request for its public key:

```sh
armory-pool host-key -out host.skey > host-key.pub
armory-pool -host-key host.skey provision host-key < host-key.pub
armory-pool -identity "$IDENTITY" -host-key host.skey provision cold < cold-request.json
armory-pool -identity "$IDENTITY" -host-key host.skey provision profile < profile-request.json
armory-pool -host-key host.skey wipe signlog < wipe-request.json
armory-pool wipe device < wipe-request.json
```

`host-key` writes an Ed25519 key by default. `-algorithm mldsa65` writes an
ML-DSA-65 (FIPS 204) key in an `ArmoryHostSigningKey_mldsa65` envelope, whose
cborHex is a CBOR byte string holding the 32-byte seed (`5820` followed by the
seed), with an empty signing context. The key and
signature lengths (1952 and 3309 bytes, against 32 and 64) tell the device
which algorithm to verify, and a device can pin both kinds at once. A device
holding an ML-DSA-65 key stores its host key list in a larger versioned
format, 7856 bytes, which an older image reads as an unreadable list: do not
flash an older image over such a device. A list of Ed25519 keys keeps the
earlier format, so removing the last ML-DSA-65 key restores it.

For a multi image, `armory-pool host-key -scope prime-mainnet -out prime.key`
prints a request that names the scope, and `-host-key-dir DIR` picks
`DIR/<scope>.key` by the profile a request or `-profile` names (a name ending
`@cardano-mainnet` or `@prime-mainnet` is that scope, any other is testnet;
a network-0 profile an older image stored under such a name takes
`-scope testnet`).
The device's first key is added unsigned, so send that request without
`-host-key` or `-host-key-dir`; register a mainnet scope's key first. Add
every other scope's first key with that key, e.g. `-host-key-dir DIR -scope
cardano-mainnet provision host-key < testnet.pub`. Requests that
name no profile, such as `provision cold`, `provision identity`, `wipe
signlog` and `signlog`, need `-scope`. `opcert-check -host-key` takes the key
of the profile's scope. `signlog-verify` and `opcert-check` read no network or
chain: a log with entries of several scopes verifies as one chain.

`provision` takes `profile`, `floor`, `reward`, `pins`, `cold`, `identity`,
`host-key` or `host-key/revoke`; `wipe` takes `objects`, `device`, `profile`,
`cold` or `signlog`. Without `-host-key` a request is sent unsigned, which the device
accepts only in the bootstrap state, and always for `wipe device` and `wipe
objects`. `provision cold` and `provision profile` require the pinned
`-identity`. Register the first host key and provision the identity before
importing private keys.

### Signing log

The signing firmware records every signature and opcert it issues in a log on
a microSD card in the device, and refuses to sign when it cannot. An entry
holds the profile, role and purpose, the body hash (or the issue counter, KES
period and KES key hash for an opcert) and the parameter summary the device
computed, cut to 1024 bytes with a flag when it was cut. Entries are chained
by hash and each is signed by the device identity key. The SE050 keeps the
number and hash of the latest entry (object `0x20e50022`), and the device
checks the card against it at boot and before every write, so an older copy of
the card, a blank card or a truncated log is refused. The entry is written and
the card read back before the signature leaves the device.

A card formatted by this firmware uses log format version 2, whose
`opcert-next` entries also carry the cold key hash (blake2b-224 of the cold
verification key, the pool ID). A card formatted by earlier firmware (format
version 1) is still read, verified and appended to in its own format: its
entries carry no cold key hash, and an entry without one limits every cold key
of its profile. `signlog-verify` reads both versions.

One request is not recorded again: an `opcert-next` whose profile, issue
counter, KES key hash, cold key hash and KES period match the latest entry is signed again
without a new entry, since that entry already records it. The device checks
the card against the head before signing such a repeat, as it does before a
write.

With no card, an unreadable card, a card that does not match the head, a full
card or a failed write, the device refuses to sign and says why in the
response and in the startup report; inventory and health are still served. A
full card still serves a repeat of its latest entry, which writes nothing. A
card that is full stays full: the device never overwrites an entry. The log is
opened once at startup, so a card inserted later takes effect after a restart.

The signing and provisioning firmware never reset the head object, so a lost,
failed or full card, or an unreadable head object, leaves the device refusing
to sign. A device wipe deletes the head object with the identity key; after a
new identity is provisioned, the signing firmware formats a zeroed card and
starts a new log. To start a new log under the same identity, the wipe
firmware's `POST /wipe/signlog`, confirmed with the device identity public key
as `identity_public_key`, deletes only the head object. Only the wipe image
serves it, so the wipe image must be loaded onto the board. The identity
public key is public, so once a host key is registered the request must also
be signed by one, as described under Provisioning and wipe authentication. The old card
is refused once the head is gone, so image it if its entries are wanted, then
zero it or insert a zeroed card; the signing firmware formats it
at its next start, with entries numbered from 1 again. The old card's entries
stay verifiable from its image with `signlog-verify -identity HEX -image FILE`.

The first start with an all-zero card and an unset head object formats the
card for the device identity key; it holds up to 32768 entries. A new card
usually carries a partition table, which is refused, so write zeros over the
whole card first, for example with
`dd if=/dev/zero of=/dev/sdX bs=4M conv=fsync`, where `/dev/sdX` is the
card's whole device (check it with `lsblk`; `dd` overwrites whatever it is
given). Erasing it is not enough, since some cards read erased blocks as
`0xff`. A card formatted for another identity is refused. A card with data
after the last entry, beyond one incomplete final record, is refused at
startup as it is by `signlog-verify`.

Read the log from the device with `armory-pool -identity HEX signlog`, which
verifies every signature and the chain under the pinned identity key and
prints one line per entry. The host sends a fresh nonce and refuses the read
unless the pinned device identity attests the current head and card size for
that nonce. The signed head anchors the subsequently verified log blocks, so a
party on the HTTP path cannot substitute an older valid prefix. `-head-seq N
-head-hash HEX` additionally pins the latest entry the operator expects. The
endpoint, `POST /v1/signlog`, needs the same host key authentication as a
signing request, and serves only the header, the entries and the slot after the
latest one. A card removed from the device is checked with `signlog-verify
-identity HEX -image FILE`.

### Bluetooth module

The board carries a u-blox ANNA-B112 Bluetooth LE module. Left alone it runs
its factory software and advertises as `ANNA-B1-<id>`. Every firmware image
(signing, provisioning, wipe and the testnet build) drives the module's
active-low reset line (BT_RESET, GPIO1_IO09) low as its first step, before
bring-up and the network, and holds it there for as long as the firmware runs.
The firmware then reads the pad back; the startup report shows
`bluetooth: module held in reset` when it reads low. If it reads high, the
report says so and the result is `RESULT: FAIL`; the firmware keeps running.

The limits:

- The module can advertise from power-on until the firmware reaches that step,
  and whenever the board runs other firmware or a bootloader.
- The hold depends on the firmware. Other firmware on the board can release the
  module, and the board boots unsigned images.
- Holding the module in reset is not removal. For a mainnet device, physically
  removing the module is the stronger control.

## KES agent in a protected workload

The KES agent's `sign` mode already keeps the KES key inside the agent. Running
`bursa kes-agent` in sign mode inside an attested workload extends that to the
cloud boundary:

| Boundary | What it protects |
|----------|------------------|
| Enclave / Confidential Space workload | the KES key, its evolution state, and the period guard file |
| Unix socket permissions (or an authenticated forwarder to it) | who may submit header bodies |
| Cold-key custody (separate backend) | the pool cold key; the agent holds only the cold verification key |

For a remote Dingo producer, `bursa-attested-kes/1` applies two independent
checks: TLS client certificates, when `attested_client_ca_file` is set,
authenticate Dingo to the workload, and fresh
nonce-bound platform evidence authenticates the measured workload and its
active public KES state to Dingo. The AWS adapter places the protocol binding
in Nitro `user_data`. The GCP adapter places its hex encoding in Confidential
Space `eat_nonce`. Dingo applies the same pinned PCR, image digest, debug-state,
issuer, audience, expiry, and secure-boot rules used by the attested signer.

- Sign mode accepts only a Praos (ten-field) or Dijkstra (twelve-field) header
  body whose slot lies in the requested period and whose issuer key, KES key, issue counter, certificate period and
  cold-key signature match the installed operational certificate.
- Stage, certify and install keys through the control socket as described in
  [`kes-agent.md`](kes-agent.md); the opcert is issued with the cold key
  elsewhere (the signer's `opcert` purpose on a `pool` key).
- Restart recovery: the guard file refuses any period below the highest served,
  so it must persist across restarts. It protects against re-serving a
  superseded period only on the storage it lives on, so a failover instance must
  mount that same guard state, or be given a freshly staged key and a new
  operational certificate; never start a second agent with a copy of an older
  guard file.
- A restarted workload has no key until one is staged and installed again. The
  guard survives on workload-private durable storage; wrapped recovery material
  may be released only to the approved measurement. If the provider adapter,
  attestation service, KMS release, durable guard, or operational-certificate
  check fails, the workload exposes no signing service.

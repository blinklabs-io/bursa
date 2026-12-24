# KES Agent Daemon

`bursa kes-agent` is a KES (Key Evolving Signature) agent daemon: a Go replica
of IOG's kes-agent, serving a Go block producer (dingo) rather than
cardano-node.

The configuration described here is consumed by `bursa kes-agent`, separately
from the remote signer's configuration. Run `bursa kes-agent --help` for command
options.

The agent holds the block-production KES signing key in memory with best-effort
`mlock`, evolves it forward-securely each KES period, and serves it to the
producer over Unix-domain sockets. **The pool cold signing key never touches the
agent**; the agent holds only the cold *verification* key and consumes the
operational certificate that the cold signer (e.g. cardano-cli or `bursa signer`
in `opcert` mode) issued.

For the socket wire format, see
[`kes-agent-protocol.md`](kes-agent-protocol.md). For all config keys, see
[`kes-agent.example.yaml`](kes-agent.example.yaml).

## Modes

- **`serve-key`** - the agent pushes the current KES signing key (with its
  opcert) to the producer over the service socket. Key custody moves to the
  producer for actual header signing.
- **`sign`** - the producer sends a block header body and the agent returns
  its signature; the KES signing key never leaves the agent. Only header
  bodies matching the installed key and operational certificate are signed
  (see the protocol document). To run the agent inside an attested workload,
  see [`attested-custody.md`](attested-custody.md).

## Profiles

One agent can serve several pools, on one network or several. Each pool is a
profile in `kes_agent.profiles` with:

- `name`: 1-64 characters, starting with an ASCII letter or digit and followed
  by ASCII letters, digits, `.`, `_` or `-`, unique in the agent;
- its own `cold_vkey_file` or `cold_vkey_hex`;
- its network's `system_start`, `slot_length` (default 1),
  `slots_per_kes_period`, `max_kes_evolutions` (default 62) and
  `max_clock_skew` (default `5s`);
- optionally `network_magic` (the Cardano network magic, a number; 0 is
  unset): set it when two profiles use the same cold key on networks with the
  same `system_start`. It becomes part of the profile's identity and, with
  `store.type: postgres` or `sqlite`, of its guard and key-store records (see
  [Shared guard store](#shared-guard-store-postgresql)). Without it a
  profile is identified by cold key and `system_start` alone, exactly as
  before;
- its own `guard_file`. Two profiles may not share a guard file.

Two profiles with the same cold key, `system_start` and `network_magic` (or
none) are the same pool on the same network and are refused at startup, since
each would sign its own header for one slot.

Each profile has its own staged and active KES key, operational certificate,
evolution schedule, period floor and last signed slot, and its own lock. A
refusal in one profile, such as a second header for a signed slot, does not
affect another.

The `sign` service routes each header to a profile by its issuer key (the
pool's cold key) and the KES key named by its operational certificate. One
cold key may be used on several networks; the KES key tells those profiles
apart. A header that matches no profile is refused. `serve-key` mode takes
exactly one profile, since a producer subscribes to one key. On the attested
listener, each session is bound to one profile. With more than one profile,
the attestation request selects it with its optional `kes_vkey` and `profile`
fields (see the protocol document), and the session then signs only headers
that route to that profile. The local socket still routes by header across
every profile.

Control commands take the profile name. With one profile it may be omitted,
and `info` without a name lists every profile.

A configuration without `profiles` serves one profile named `default` from the
single-pool settings (`cold_vkey_file`, `system_start`, `network_magic`,
`guard_file` and so on), and its existing guard file is that profile's state.
Setting `profiles` together with those single-pool settings is refused at
startup, as is a top-level `slot_length` or `max_kes_evolutions` other than
its default.

## Sockets

Two Unix-domain sockets, each with its own independent mode (default `0600`,
owner-only):

- **service socket** (`service_socket`, mode `service_socket_mode`) - the
  block producer connects here.
- **control socket** (`control_socket`, mode `control_socket_mode`) -
  operator key management. Can drop/install keys; keep this owner-only.

Access is governed purely by filesystem permissions - do not expose either
socket over a network. A pathname Unix-socket client needs *write* permission
on the socket itself, plus *execute* (search) permission on every parent
directory; read access alone is not sufficient. There are two supported ways
for the block producer (a different UID) to reach the service socket:

- Run the producer and the agent under the same UID, or
- Add the producer's user to the agent's group and set
  `service_socket_mode: "0660"`.

Never apply the same widening to `control_socket_mode` - doing so would let
the producer's group drop or install KES keys. Keep it at the owner-only
default `0600` regardless of how `service_socket_mode` is configured.

## Attested remote signing

Sign mode can additionally listen on `attested_listen_address` for a remote
Dingo producer. This listener speaks `bursa-attested-kes/1`. It never
offers serve-key mode. A client may open a sign session only for profiles whose
`sign_client_spki_sha256` list pins its verified certificate or whose
`sign_client_common_names` list names it. A client listed separately in
`control_client_spki_sha256` or `control_client_common_names` can open a
control session (see
[Remote control role](#remote-control-role)); control authority does not imply
signing authority. Dropping keys stays on the local control socket.

Before accepting a header request, Dingo sends a fresh 32-byte challenge. With
the `nitro` or `confidential-space` provider, the agent asks its workload-local
provider adapter for evidence that commits to the
challenge, pool cold verification key, active KES verification key, installed
operational certificate, and active period. Dingo verifies that evidence with
the pinned Nitro PCR policy or Confidential Space image policy described in
[`attested-custody.md`](attested-custody.md). Provider failure, a wrong nonce or
provider, a failed measurement, or a failed client certificate (where the agent requires one) closes the
connection before signing is available.

The provider adapter is configured by `attester_address`. It accepts the
protocol binding at `POST /v1/attest` over HTTPS, loopback HTTP, or a Unix
socket. Static evidence is insufficient because every connection has a fresh
challenge.

### Listener transport modes

The agent supports three modes. Each authenticates a different thing at the
agent itself; transport security can also be provided outside the agent, for
example by a sidecar or the network.

| Mode | Configuration | Authenticated at the agent |
| --- | --- | --- |
| TLS 1.3 with client certificates | `attested_tls_cert_file`, `attested_tls_key_file`, `attested_client_ca_file` | The agent to the client by its server certificate; the client to the agent by a certificate issued by the CA. |
| TLS 1.3, server authentication only | `attested_tls_cert_file`, `attested_tls_key_file` | The agent to the client. No client certificate is requested. |
| Plain TCP | `attested_plaintext: true` | Nothing at the transport. |

`attested_plaintext` cannot be combined with the TLS certificate, key or client
CA files; the agent refuses to start. A TLS 1.3 client without the hybrid key
exchange still negotiates a classical one by default. Set
`attested_require_hybrid_tls: true` (env `KESAGENT_ATTESTED_REQUIRE_HYBRID_TLS`)
to offer only X25519MLKEM768 and refuse such a client; the agent refuses to
start with it and `attested_plaintext` or without `attested_listen_address`,
and a TLS-terminating proxy in front of the listener breaks it. All modes speak the same protocol: hello,
the attestation exchange, then sign frames. Only mutual TLS establishes the
verified client identity a client list requires; the other modes cannot admit
a signing or control session. The agent logs which mode it is serving at
startup.

### Rotating the TLS files

At each TLS handshake the agent checks whether `attested_tls_cert_file`,
`attested_tls_key_file` or `attested_client_ca_file` has changed (file
identity, size, mode or modification time) and loads the new file before the
handshake continues. New connections use it; established sessions are not
interrupted. Publish a file by renaming a complete new file over the old one,
or by swapping a Kubernetes Secret volume's `..data` link, so a reader never
sees a partial write.

A file that fails to load is logged once ("TLS certificate reload failed" or
"client CA reload failed") and the agent keeps serving the last certificate and
key that loaded together, and verifying with the last good CA bundle. A
certificate published before its key is such a failure until the key follows.
The CA bundle is parsed strictly: every PEM block must be a certificate that
parses, and a bundle cut off mid-block is refused whole rather than used in
part. To rotate the client CA, publish a bundle holding both the old and new
CA, reissue the client certificates, then publish the new CA alone; a client of
the removed CA is refused at its next connection.

The key file keeps the checks it has at startup: the last path component is
opened without following a symlink, and the file must be regular with no group
or other access (mode `0400` or `0600`). File ownership is not checked, but the
agent must be able to open the file. In a Kubernetes Secret volume:

- The top-level names are symlinks, so name the key through the volume's
  `..data/` directory (for example `/run/secrets/kes-agent/..data/tls.key`).
- The files belong to root. A pod `fsGroup` gives them to that group and adds
  group read, which the check refuses.
- A direct `..data/tls.key` mount therefore works only for an agent running as
  uid 0, with `defaultMode: 0400` (or `0600`) and no `fsGroup`.
- An agent running as a non-root uid (for example 65532) cannot open a
  root-owned `0400` file. Run a companion container that writes a complete
  owner-only copy, owned by the agent's uid, to a shared volume and renames it
  over the previous copy whenever the Secret changes; the agent picks up each
  rename at the next handshake.

A key copied out of the Secret once at pod start is never rotated; the agent
serves the copy until it restarts.

A new TLS key changes `server_spki_sha256`; the agent logs the new value with
the startup message. A client that pins it under the `none` provider, and a
signer `kes_agents` grant for an agent attesting with its TLS key, refuse the
new key until they are updated. Add the new pin before rotating, renew the
certificate on the same private key (cert-manager
`privateKey.rotationPolicy: Never`), or attest with
`staged_key_attestation_key_file`, which a TLS rotation does not change.

### none provider

Without platform evidence, set `attestation_provider: "none"`. There is no
attester and `attester_address` must be unset. The agent answers the challenge
with an empty `attestation`. The provider describes evidence only: it provides
no workload measurement, so use `nitro` or `confidential-space` where a
measured workload is required. Transport authentication is independent of the
provider. A client may pin the agent's server certificate public key (SHA-256
of its SubjectPublicKeyInfo) and the agent may require client certificates;
both are options of the client and the agent. Compute the pin with:

```sh
openssl x509 -in server.pem -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -r | cut -d' ' -f1
```

At startup the agent logs the same value as `server_spki_sha256` when it
serves TLS (message "attested KES server certificate public key"). `nitro` and
`confidential-space` are unchanged and still require `attester_address`. With
`attested_listen_address` set and no provider configured, the agent refuses to
start; without the attested listener no provider is needed.

## Remote signing authorization

Remote signing and control both require the TLS listener with client
certificate verification. List each producer certificate in
`sign_client_spki_sha256` for every profile it may sign for. The same
certificate can be listed in several profiles for a deliberate multi-profile
producer:

```yaml
kes_agent:
  attested_client_ca_file: /etc/bursa/client-ca.pem
  profiles:
    - name: pool-a
      sign_client_spki_sha256:
        - "<hex sha256 of the producer certificate SPKI>"
```

With a single pool, set `sign_client_spki_sha256` (or
`KESAGENT_SIGN_CLIENT_SPKI_SHA256`, comma-separated) at the `kes_agent` level.
An empty list authorizes no remote sign client.

### Clients named by CommonName

A pin changes whenever a client renews its key. To admit a client across
renewals, list the CommonName of its certificate in `sign_client_common_names`
or `control_client_common_names` instead (env
`KESAGENT_SIGN_CLIENT_COMMON_NAMES` and `KESAGENT_CONTROL_CLIENT_COMMON_NAMES`,
comma-separated, at the `kes_agent` level for a single pool):

```yaml
kes_agent:
  attested_client_ca_file: /etc/bursa/client-ca.pem
  profiles:
    - name: pool-a
      sign_client_common_names: ["producer-a"]
      control_client_common_names: ["kes-rotator"]
```

A certificate is admitted when `attested_client_ca_file` verified it and its
subject is exactly one CommonName, listed for the role, and no other attribute.
A subject that also carries `O`, `OU`, `C`, `DC`, `serialNumber` or any other
attribute is refused even when its CommonName matches, so a certificate issued
for a longer subject cannot pass as the bare name. Subject alternative names
are not consulted. Matching is exact and case-sensitive; spaces
around an entry are trimmed and an empty entry is refused at startup. The CA
decides who may hold a name, so use a CA that issues only these clients'
certificates, such as a dedicated cert-manager issuer. A role may list both
SPKI pins and CommonNames; either admits a client. The CommonName lists have
the same transport requirement as the SPKI lists.

## Remote control role

A rotation controller outside the agent's pod can stage a key and install an
operational certificate over the attested listener. List the controller's
client certificate in `control_client_spki_sha256` (SHA-256 of the DER
SubjectPublicKeyInfo, 64 hex characters each) in each profile it may control:

```yaml
kes_agent:
  attested_listen_address: "0.0.0.0:3001"
  attested_tls_cert_file: /etc/bursa/server.pem
  attested_tls_key_file: /etc/bursa/server.key
  attested_client_ca_file: /etc/bursa/client-ca.pem
  profiles:
    - name: pool-a
      # ...
      control_client_spki_sha256:
        - "<hex sha256 of the controller certificate SPKI>"
```

With a single pool, set `control_client_spki_sha256` (or
`KESAGENT_CONTROL_CLIENT_SPKI_SHA256`, comma-separated) at the `kes_agent`
level.

The remote role lists, by SPKI or CommonName, require the TLS listener with
client certificate verification. A signing or control list is refused at
startup when
`attested_listen_address` or `attested_client_ca_file` is unset or
`attested_plaintext` is set, and malformed entries are refused too. A client
is admitted to the control role only when its verified client certificate is
in the role-specific list of the profile it is attested for, by SPKI or
CommonName; there is no setting that admits a remote client without a verified
certificate.

The client chooses the session with the `role` field of its attestation
request: `"control"` opens a control session, and `"sign"` or no role opens a
sign session as before. The role is checked before any key state or evidence
is produced, so a client that is not listed receives an error and no evidence,
and the connection closes. The attestation response carries `role` with the
admitted role. The server hello is sent before the request and always names
mode `sign`. The control session answers the same attestation exchange as a
sign session, for the profile chosen by the request's `profile` and
`kes_vkey`, which must be one the client is listed for. A profile with no
installed key, such as after an agent restart without a key store, is
admitted to a listed control client: the attestation response omits
`kes_vkey`, `opcert` and `period`, and any evidence binds that keyless state,
so it never verifies as a keyed one. `info` then reports no active key,
and `gen-staged-key` and `install-key` install a first key as on a keyed
profile. Selecting the profile by `kes_vkey` needs an active key; select it by
`profile`, or omit both on a single-profile agent. A sign session still
requires an installed key and is refused on a keyless profile.

The session serves `gen-staged-key`, `install-key` and `info`, each on a
profile the client is listed for. Each command names its `profile` when the
agent has several; `info` without a profile is refused on a multi-profile agent
rather than listing every profile. A command naming an unknown profile or a
profile the client is not listed for is refused. `drop-key` is not served and
is refused on a remote control session; it stays on the local control socket.
Sign frames on a control session and control frames on a sign session are
refused. The local control socket is unchanged.

## Key lifecycle (control socket)

1. **`gen-staged-key`** - the agent generates a fresh staged KES key pair and
   returns its verification key.
2. Issue an operational certificate for that KES vkey **offline** with the pool
   cold key (cardano-cli or `bursa signer` `type: opcert`). The cold key stays
   in its own custody.
3. **`install-key`** - hand the agent the opcert (CBOR). The agent verifies the
   opcert's cold signature against the configured cold verification key,
   confirms it commits to the staged/active KES vkey, and checks the KES period
   before promoting the staged key to active and serving it. **The agent never
   issues an opcert.**
4. **`drop-key`** - drop `active`, `staged`, or `all` key material.
5. **`info`** - status snapshot (active period/start/end, current period,
   guard floor, exhaustion, staged/active vkeys).

`bursa kes-agent control` sends one of these commands to a running agent's
control socket and prints the reply as JSON, with keys in hex. It finds the
socket from the agent's config file (`--config` or `BURSA_CONFIG`) or from
`--socket`; `--profile` names the profile when the agent has several. A
rotation, run where the socket is (in a pod, through `kubectl exec`):

```sh
bursa kes-agent control --config /etc/bursa/kes-agent/config.yaml gen-staged-key --out kes.vkey
# issue node.cert for kes.vkey with the pool cold key, offline
bursa kes-agent control --config /etc/bursa/kes-agent/config.yaml install-key --opcert node.cert
bursa kes-agent control --config /etc/bursa/kes-agent/config.yaml info
```

`--out` writes the verification key as a cardano-cli envelope and refuses to
replace an existing file. `--attestation-out` writes the agent's signed
attestation of the staged key as JSON, for the signer's opcert request (see
[Staged-key attestation](#staged-key-attestation)). `install-key` reads a cardano-cli
`NodeOperationalCertificate` envelope. The command exits non-zero when the
agent refuses a command.

### Staged-key attestation

When the agent runs in sign mode with an attested TLS listener
(`attested_tls_cert_file` and `attested_tls_key_file`), `gen-staged-key`, on
the local socket and on a remote control session, also returns an attestation:
a signature by the listener's TLS key over `bursa-kes-agent-staged-key-v1`, the
profile name, the staged KES verification key and the hash of the profile's
cold key, with the key's SPKI. The TLS key is the identity because its SPKI
SHA-256 (`server_spki_sha256`, logged at startup) is already what clients pin.
Each attestation uses the key the listener serves at that moment, so after a
[TLS rotation](#rotating-the-tls-files) it carries the new key without a
restart.
It is ed25519, ECDSA or RSA, whatever the certificate carries, unless a
post-quantum identity key is configured below. Without a TLS
listener (serve-key mode, or `attested_plaintext`) and without that key, the
agent has no identity key and returns no attestation; rotation then relies on
the signer's `kes_vkeys` list.

#### Post-quantum identity key

Go's TLS cannot use an ML-DSA certificate, so the TLS key stays classical. To
attest with a post-quantum key instead, set `staged_key_attestation_key_file`
(env `KESAGENT_STAGED_KEY_ATTESTATION_KEY_FILE`) in sign mode. The file holds
the 32-byte FIPS 204 seed of an ML-DSA-65 key as 64 hex characters and must be
private to the agent's user:

```sh
(umask 077; set -C
  head -c 32 /dev/urandom | od -An -vtx1 | tr -d ' \n' > /etc/bursa/attest.key)
```

`set -C` makes the command fail rather than overwrite an existing seed, which
would change the agent's identity at its next restart. To rotate the key,
remove the file first, then pin the new `attestation_spki_sha256`.

With it set, `gen-staged-key` attestations are signed with that key, with an
empty ML-DSA context over the same `bursa-kes-agent-staged-key-v1` message,
and carry its SubjectPublicKeyInfo (RFC 9881, id-ML-DSA-65
`2.16.840.1.101.3.4.3.18`, 1974 bytes). The signature is 3309 bytes. The
attestation key does not need a TLS listener. Its SPKI SHA-256 is not
`server_spki_sha256`: read it from `attestation_spki_sha256` in the output of
the `bursa kes-agent control --config <file> gen-staged-key` run that stages the
key being certified, and pin that in the signer grant. Do not run
`gen-staged-key` again only to read the pin: each run replaces the staged key,
and an opcert issued for the previous one can no longer be installed.
Unset, the TLS key remains the identity.

A signer that lists this agent under `opcerts[].kes_agents` certifies the
staged key from the attestation alone; see the signer
[runbook](runbook.md#caller-acl). The attestation names the cold key, so it
cannot be replayed to certify the key for another pool. Each agent is
identified by its own TLS key, so with several replicas pin the SPKI of each one
unless they share a certificate. With `staged_key_attestation_key_file` set, the
ML-DSA-65 key is the identity instead: pin the `attestation_spki_sha256` of each
replica with a distinct seed, even when they share a TLS certificate.

To make that key mandatory, set `require_staged_key_attestation_key: true`
(env `KESAGENT_REQUIRE_STAGED_KEY_ATTESTATION_KEY`). In sign mode the agent
then refuses to start without `staged_key_attestation_key_file` instead of
attesting with the classical TLS key; in `serve-key` mode the setting is
refused. It defaults to false. A signer that should accept only ML-DSA-65
attestations sets `signer.require_mldsa65_staged_key_attestation` (see the
[runbook](runbook.md#caller-acl)).

## Period guard

The agent enforces a monotonic non-decreasing floor on the KES period it will
serve or sign for, protecting against re-serving a superseded period after a
clock jump, restart, or stale key re-install - a belt-and-suspenders complement
to KES forward security. A period strictly below the floor is refused; a period
equal to the floor is allowed (a producer signs many headers within one period).
The floor is persisted to `guard_file` via an atomic temp-file + rename write.
Each profile has its own guard file and floor.
`guard_file` is required unless a shared guard store is configured (below);
the daemon refuses to start without a durable path.
In `sign` mode, requests for a period later than the agent's wall-clock current
period are rejected before key evolution or guard persistence. So is a header
whose slot is ahead of the agent's current slot by more than `max_clock_skew`
(a Go duration, default `5s`, five slots at a one-second `slot_length`):
recording it would refuse every earlier slot until the clock reached it. Keep
the agent's and the producers' clocks synchronised to well within that
allowance.

In `sign` mode the guard also records the slot and a SHA-256 of the body of the
last header signed, in the same write as the floor. The agent signs at most one
header body per slot and never an older slot: the identical body may be signed
again (a retry), but a different body for a signed slot or a lower slot is
refused. Several producers can therefore share one agent for a pool, and the
first header signed for a slot wins. The record survives restarts and key
installs, since slots are absolute. A guard file from an earlier version loads
with no slot record, so slots signed before the upgrade are not covered: a
header for a slot the earlier version already signed is accepted even with a
different body until a higher slot has been recorded after the upgrade.
Each refusal is counted in
`bursa_kesagent_slot_guard_refusals_total` with a `reason` of `equivocation`
(a different body for a signed slot) or `rollback` (a lower slot); both
series start at 0 for every profile.

While it runs, the agent holds an exclusive lock on `<guard_file>.lock`, a file
next to the guard file that it creates if needed and leaves in place on exit.
A second agent process started on the same guard file fails at startup with a
"guard file is locked" error. The lock is released when the agent exits. It
uses `flock` and is not taken on platforms without it (Windows, AIX). The guard
file's directory must exist at startup.

A missing or empty guard file loads with no floor and no slot record. That is
expected on a first start, so the agent still starts, but it logs a warning
naming the file and sets `bursa_kesagent_guard_fresh` to 1 for that profile.
On any later start it means the record of signed slots was lost (for example a
wiped volume), and the agent could sign a second header for a slot it already
signed; alert on this gauge. Since the gauge is also 1 on a first start,
silence that alert for a profile's first deployment.

For restart recovery, preserve the guard on durable storage available only to
the approved workload measurement, then stage and install a key whose current
period is at or above that floor. A replacement workload must use that same
floor or a newly certified KES key. Do not run active and standby agents from
independent guard copies.

### Shared guard store (PostgreSQL)

Several agent replicas can share one guard through PostgreSQL instead of guard
files. Without `store` the agent uses guard files exactly as described above.

```yaml
kes_agent:
  store:
    type: "postgres"          # default "file": each profile's guard_file
    dsn_env: "KESAGENT_PG_DSN" # environment variable holding the DSN
```

With `type: postgres`, leave `guard_file` unset (the agent refuses both). The
DSN is read only from the variable `dsn_env` names. A non-loopback host
requires `sslmode=verify-full`; a Unix socket or loopback host does not. The
agent uses the signer's watermark tables (`signer_watermark` and
`signer_counter_watermark`) and creates them if they do not exist. Its records
are keyed by the hash of the pool cold verification key and scoped by the
profile's network (`system_start`, and `network_magic` when set), so one cold
key on several networks keeps separate records. Set `network_magic` (in the
profile, or at the top level for a single-pool configuration) when agents or
profiles sharing one database serve the same cold key on networks with the
same `system_start`. A profile without `network_magic` uses the same scopes as
before the setting existed, so existing records apply unchanged.

- The KES period floor is one shared non-decreasing record: a period below it
  is refused on every replica.
- Each signed slot is one shared record of its header body. The first body
  recorded for a slot wins on every replica; the identical body may be signed
  again (a retry); a different body is refused as an equivocation. Two
  replicas can never both sign different headers for one slot.
  When the floor rises, the records of slots more than one KES period below
  it are deleted: a header for such a slot is refused by the floor before its
  record is read. The deletion runs in the background, so no signature waits
  for it. A failed deletion never fails a signature; it is counted in
  `bursa_kesagent_slot_guard_store_errors_total`.
- Refusing a slot older than the last one signed is per replica, from the
  replica's own memory, and starts empty on each start.

The first start against an empty store has no floor, so the agent logs a
warning and sets `bursa_kesagent_guard_fresh` to 1, as for a missing guard
file. Moving from guard files to the store does not copy the file's floor.
A database error refuses the signature; it is not counted as a slot-guard
refusal.

Every replica of a profile must use the same `network_magic`: replicas that
differ use separate records, and each can sign a header for the same slot.
Adding or changing `network_magic` on a profile that already has records
starts it with empty ones, as on a first start, losing its signed-slot
record, period floor and shared keys, so set it before the first start
against the store.

### Single-host store (SQLite)

An agent on one host can keep its guard in a SQLite file instead of
`guard_file`, which lets it keep its KES key across a restart (next section)
without a PostgreSQL server.

```yaml
kes_agent:
  store:
    type: "sqlite"
    path: "/var/lib/bursa/kes-agent/agent.db"  # required
```

`path` is required with `type: sqlite`, and `dsn_env` and every profile's
`guard_file` must be unset (the agent refuses them). `path` is a file path, not
a SQLite URI or `:memory:`, and must not contain `?`. The agent creates the file, readable by its owner
only, and the `watermark` and `counter_watermark` tables in it if
they do not exist. An existing file that group or other users can access, a
symlink, or anything that is not a regular file is refused, as for other secret
files; so is an existing `-wal`, `-shm` or `-journal` file next to it that fails
the same check. The guard records are the same as in the
PostgreSQL store, including their keys and the network scope above.

The file is the guard, and with the age settings it is also the key:

- Keep it on durable storage that only the agent's user can reach. Losing it
  loses the floor and the signed-slot record (the agent then logs a fresh
  start, as for a missing guard file) and the stored key.
- Run one agent on it. Do not copy it to start a second agent on another
  host: two hosts holding separate copies each record slots on their own, and
  could each sign a different header for the same slot. Several agents on
  other hosts need the PostgreSQL store.
- Moving from a guard file to the store does not copy the file's floor.

### Shared KES key (sealed with age)

With the PostgreSQL store, the replicas can also share each profile's KES key,
so any replica can sign for any profile. With the SQLite store, one agent keeps
its key across restarts. Without these settings each agent keeps its key in
memory only, as before, and after a restart it has no key until a new key and
opcert are installed.

```yaml
kes_agent:
  store:
    type: "postgres"
    dsn_env: "KESAGENT_PG_DSN"
    age_recipients: ["age1pq1..."]          # seal staged keys to these
    age_identity_file: "/etc/bursa/age.txt" # unseal installed keys with these
    key_poll_interval: "10s"                # optional, default 10s
```

The same settings work with the SQLite store; use `type: "sqlite"` and `path`
in place of `dsn_env`. With SQLite the agent is the only reader: it seals to
`age_recipients`, restarts load the key with `age_identity_file`, and
`key_poll_interval` only matters if something else changes the file.

Use post-quantum hybrid `age1pq1...` recipients. Classical X25519 `age1...`
recipients are still accepted, and the agent logs a warning naming each one at
startup: a key sealed to one can be decrypted later by an adversary who keeps
the ciphertext and can break X25519.

To refuse them, set `age.require_post_quantum: true` (or
`AGE_REQUIRE_POST_QUANTUM=true`). The agent then fails at startup with an
error naming the setting when `age_recipients` holds any recipient that is not
`age1pq1...`.

`age_recipients` and `age_identity_file` are set together and only with
`type: postgres` or `type: sqlite`. Like other secret key files, `age_identity_file` is refused
when group or other users can access it. The keys live in the `kes_agent_key` table, created on first
use, with at most one staged and one installed key per pool cold key and
network (the same identity the guard records use, including `network_magic`
when set).

- `gen-staged-key` on any replica generates the key, seals it with age to
  `age_recipients` and stores it as the staged key, replacing any staged
  before. It refuses a key that this replica's own identity cannot open.
- `install-key` on any replica checks the opcert against the stored staged key
  and the cold key as before, unseals the key, and marks it installed in one
  transaction. If two replicas install at once, one install wins; the other
  gets an error unless it installed the very same opcert.
- Every replica loads the installed key at startup, before its sockets open,
  and checks for a newly installed one every `key_poll_interval`. It re-checks
  the opcert against the cold key, unseals the key, evolves it to the current
  KES period and signs with it. Until a replica has loaded the key it refuses
  signs for that profile, and the error names why (for example, an identity
  the key was not sealed to). A replica that misses an install keeps signing
  with its previous key until its next poll.
- `drop-key` removes the key from the shared key store as well as this
  replica's memory: `active` deletes the installed record, `staged` the
  staged one, `all` both. The other replicas stop serving the key, and stop
  reporting a staged key the store no longer holds, at their next poll; a
  restart does not load it again. If the store cannot be
  reached the local key is wiped, the command reports the error, and it can be
  repeated.

The stored key is sealed at the period it was generated at and is not
re-sealed as it evolves. It is at rest in the database (for SQLite, the
file) and in every backup of it, and anything holding the age identity can
read it. The stored copy can
sign for every period the key covers, including periods the replicas have
already evolved past, so it has no KES forward security. Unsealing goes through age's own buffers, which
the agent cannot wipe; the agent wipes its own copies and keeps the key in
locked memory as before.

### Running replicas

1. Give every replica the same profiles and the same `store` settings, except
   `age_identity_file`, which names that replica's own identity. Replicas can
   each have their own identity, as long as every one is listed in
   `age_recipients` on every replica, since a key is sealed on whichever
   replica runs `gen-staged-key`. A replica whose identity a key was not
   sealed to cannot load it and reports not ready (see
   [Health and metrics](#health-and-metrics)).
2. Start the replicas. With no installed key yet, each one starts, refuses
   signs for that profile and stays ready, so a pool added to a running set of
   replicas does not take them out of service for the pools they already sign
   for.
3. Run `gen-staged-key` on any one replica, issue the opcert offline as in
   [Key lifecycle](#key-lifecycle-control-socket), and run `install-key` with
   it on any replica. The others load the key within `key_poll_interval`.
4. Rotate the same way. Until a replica's next poll it keeps signing with the
   previous key and opcert.

Point every replica at one database. PostgreSQL replication and failover are
outside Bursa: a failover must keep every committed row, and replicas must
never be split across independent databases, or two of them could each sign a
different header for the same slot.

A replica that goes unready is only removed from new connections by whatever
routes to it (a load balancer or a Kubernetes Service). Producer sessions that
are already open stay on it until they reconnect. For a profile whose new key
it cannot load, it keeps signing with the key it holds, or refuses signs with
the reason when it holds none.

## Locked memory

The agent attempts to lock the KES signing key buffer with `mlock` so that
buffer cannot be swapped to disk. This requires a sufficient `RLIMIT_MEMLOCK`;
the provided systemd unit sets `LimitMEMLOCK`. If the platform does not support
`mlock` or the lock request is refused, the agent logs a warning and continues
with unlocked memory, which may be swapped to disk.

## Slot / period configuration

Absolute KES periods are derived from the current slot and
`slots_per_kes_period`. The current slot is counted at `slot_length` from an
anchor: `shelley_start_slot` at `shelley_start_time` when set, otherwise slot 0
at `system_start`. Networks whose Byron era used 20-second slots need the
Shelley anchor, or the agent runs ahead of the chain and refuses every header:
mainnet is slot 4492800 at `2020-07-29T21:44:51Z`, preprod is slot 86400 at
`2022-06-21T00:00:00Z`. Preview has no Byron era and needs none. Set these to match the target
network (e.g. mainnet `slots_per_kes_period: 129600`, `max_kes_evolutions: 62`).
The scheduler ticks every `evolve_interval` (default `1m`) to evolve the key as
periods advance.

## Health and metrics

When `metrics.port` is non-zero the agent serves, on the dedicated metrics
listener:

- `GET /healthz` - liveness: 200 while the process runs.
- `GET /readyz` - 200 when the agent is ready to sign, 503 when it is not.
  Without a `store` it is always ready. With a PostgreSQL or SQLite store it
  is not ready while the database does not answer a test write within three seconds,
  or while any profile has an installed key in the shared key store that the
  replica could not read or load on its latest poll. A profile with no
  installed key does not make it unready.
- `GET /metrics` - Prometheus metrics. A Grafana dashboard for them is in
  [docs/dashboards](../dashboards/README.md).

The configured address must be a loopback host without a port; it defaults to
`127.0.0.1` so a local collector can scrape it without exposing KES activity
on a network interface. Setting `metrics.port` to 0 also disables the health
endpoints.

Because the listener is loopback only, an HTTP probe from outside the host or
pod cannot reach it. `bursa kes-agent ready --config <file>` reads the same
config file, queries `/readyz` and exits 0 when the agent is ready and 1
otherwise, so it can run as an exec readiness probe:

```yaml
readinessProbe:
  exec:
    command: ["bursa", "kes-agent", "ready", "--config", "/etc/bursa/config.yaml"]
  periodSeconds: 10
  timeoutSeconds: 6
```

Every metric except `bursa_kesagent_service_connections` carries a `profile`
label, which is `default` for a single-pool configuration.

| Metric | Meaning |
|--------|---------|
| `bursa_kesagent_served_keys_total` | Keys pushed to producers |
| `bursa_kesagent_sign_total` | Sign operations (sign mode) |
| `bursa_kesagent_evolutions_total` | KES evolutions performed |
| `bursa_kesagent_current_period` | Current absolute KES period |
| `bursa_kesagent_exhausted` | Active key exhausted (1/0) |
| `bursa_kesagent_service_connections` | Active service-socket connections |
| `bursa_kesagent_slot_guard_refusals_total` | Headers refused by the slot guard, by `reason` (`equivocation`, `rollback`) |
| `bursa_kesagent_guard_fresh` | Guard file was missing or empty at startup (1/0) |
| `bursa_kesagent_slot_guard_write_duration_seconds` | Histogram of shared guard store write durations |
| `bursa_kesagent_slot_guard_store_errors_total` | Shared guard store calls that failed (timeout, unreachable); refusals are not counted |
| `bursa_kesagent_last_period` | Last absolute KES period the active key can sign in |
| `bursa_kesagent_opcert_issue_number` | Issue number of the active operational certificate |
| `bursa_kesagent_last_sign_timestamp_seconds` | Unix time of the last successful sign (0 before the first) |

## Shutdown

`SIGINT` / `SIGTERM` stops the listeners and removes the socket files.

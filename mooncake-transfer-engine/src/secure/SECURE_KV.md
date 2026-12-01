# Secure KV mode (WITH_SECURE_KV)

Secure mode keeps KV-cache plaintext off the fabric and authenticates the
control plane, for deployments (Isambard) where the network between nodes is
not trusted. It has two halves that share one switch and one key:

- **Data path** (`kv_crypto`, `secure_transport`, `secure_push`, the store's
  `SecurePyClient`): every byte that leaves a process over the transfer engine
  or the store is sealed with an AEAD and verified before use.
- **Control plane** (`control_auth`, `handshake_auth`, the store's
  `rpc_auth`): every P2P handshake message and every store coro_rpc
  *request* carries an HMAC tag (an RPC's covers its route key, its
  arguments and the server it is for); untagged, forged, stale, replayed or
  misdirected requests are refused. RPC *responses* are not authenticated
  (see [Threat model and limits](#threat-model-and-limits)).

The code lives in `src/secure/` directories (and `include/secure/`) and is
compiled only with `-DWITH_SECURE_KV=ON` (needs OpenSSL libcrypto). With the
option off (the default) none of it is built and the wire formats are
upstream's.

## Switching it on

| Variable | Meaning |
| --- | --- |
| `MC_SECURE_MODE` | `1`/`true`/`on`/`yes` turns both halves on. Unset, empty or `0`/`false`/`off`/`no`: off. Any other value: on, with a configuration error (fails closed). `MC_CONTROL_AUTH` is an alias; if both are set they must agree. |
| `MC_SECURE_KEY_FILE` | Path of the key file, normally a mounted Kubernetes Secret. |
| `MC_SECURE_KEY` | One key inline (e.g. a `secretKeyRef` env), used only when no key file is named. |
| `MC_SECURE_PREVIOUS_KEY_FILE`, `MC_SECURE_PREVIOUS_KEY` | Previous keys, accepted for opening/verifying only. |

`MC_CONTROL_AUTH_KEY_FILE` / `MC_CONTROL_AUTH_KEY` are read as aliases of
`MC_SECURE_KEY_FILE` / `MC_SECURE_KEY` when neither of those is set.
The authoritative list, with parsing rules, is
[`secure_env.h`](secure_env.h); tunables specific to one half are in
[`include/secure/kv_crypto.h`](../../include/secure/kv_crypto.h),
[`include/secure/secure_push.h`](../../include/secure/secure_push.h)
(`MC_SECURE_P2D_*`),
[`mooncake-store/include/secure/sealed_object.h`](../../../mooncake-store/include/secure/sealed_object.h)
(`MC_SECURE_STORE_*`: store crypto threads, segment size, CPU pinning,
plaintext scratch cap) and [`control_auth.h`](control_auth.h). These tune the
halves only; none switches secure mode or names a key.

A binary built **without** `WITH_SECURE_KV` refuses to start (exit 78, a
message on stderr) if `MC_SECURE_MODE` or `MC_CONTROL_AUTH` asks for secure
mode, so a wrong image cannot silently run in plaintext
([`mooncake-common/include/secure_mode_guard.h`](../../../mooncake-common/include/secure_mode_guard.h)).

## The key file

One Secret serves every process (prefill, decode, store clients, master).
The file holds either exactly 32 raw bytes, or one key per line as 64 hex
digits or base64 of 32 bytes (`#` lines are comments). The first key is
current; later lines are previous keys. Generate one with
`openssl rand -hex 32`.

```yaml
env:
- {name: MC_SECURE_MODE, value: "1"}
- {name: MC_SECURE_KEY_FILE, value: /etc/mooncake-secure/key}
volumeMounts:
- {name: mooncake-secure, mountPath: /etc/mooncake-secure, readOnly: true}
volumes:
- name: mooncake-secure
  secret: {secretName: mooncake-secure-kv, items: [{key: key, path: key}]}
```

Each half derives its own keys from the shared key and never uses it
directly: the data path through HKDF-SHA256 with its own labels (per purpose,
plus a key id), the control plane as HMAC-SHA256(key,
`"mooncake control-auth v1"`). The labels differ, so the halves never share a
key.

Rotation: put the new key on the first line and the old one after it (or in
`MC_SECURE_PREVIOUS_KEY_FILE`), roll that out everywhere, then drop the old
key. Both halves seal/tag with the current key and accept current or
previous. Keys are read once per process, on first use: restart pods to
pick up a changed Secret.

## Fail-closed behaviour

Secure mode switched on but unusable (unreadable or malformed key, bad switch
value) never falls back to plaintext: the transfer engine refuses to install
transports, servers that would serve RPC abort, and the control plane makes
and accepts no tags.

## One copy per module

The Python modules `engine.so` (vLLM's P2P connector) and `_store*.so` (its
store connector) each link the transfer engine and the secure code
statically, and a prefill worker loads both. Secure mode keeps process-wide
state (the key ring and sealers, control-auth's key and replay cache, the
handshake framing hook and the push endpoints it carries), so every secure
symbol, and the hook in `common.h`, has hidden visibility: each module keeps
its own copy, used only by the transfer engines that module creates. Default
visibility would let the dynamic linker merge some of that state across
modules (an `inline` variable becomes `STB_GNU_UNIQUE`, one per process) or
bind one module's calls to the other's, and a handshake read through one
module's hook would record a peer's push endpoint where the other module's
sender never looks. Each copy reads the same switch and key, and its seals
use their own random salts, so two copies interoperate like two processes.
For the same reason a secure build needs `BUILD_SHARED_LIBS=OFF`.
[`tests/check_module_isolation.py`](tests/check_module_isolation.py) checks
a secure build's modules export no secure symbol;
[`tests/two_module_p2d_test.py`](tests/two_module_p2d_test.py) pushes from a
process that has loaded both.

## Replay protection

A control-auth tag carries a timestamp and a random nonce; a receiver
accepts it once (an in-memory replay cache) and only within the skew window
(`MC_CONTROL_AUTH_MAX_SKEW_MS`, 30 s). Because the cache is in memory, a tag
made before the receiving process started is refused outright
(`kPredatesBoot`): a request captured before a master restarted cannot be
replayed to the restarted one. A store RPC tag also names the server it is
for (`rpc_auth.h`): `<ip>:<port>` as the client dialed it, so a request to
one master or peer-snapshot seat cannot be replayed to another that shares
the key; a client that dials a host name binds to the port only, and
`MC_SECURE_RPC_BIND_SERVER=0` (for address translation, e.g. a Kubernetes
Service, where the server sees another address) binds to any server. The
replay cache holds `MC_CONTROL_AUTH_REPLAY_CAPACITY` tags (2 Mi); when full
it refuses new tags rather than forget old ones. The master's `/metrics`
shows `mooncake_control_auth_replay_cache_entries`, `..._capacity` and
`mooncake_control_auth_refused_total{reason="replayed"|"cache_full"}`. A
receiver checks a tag's size, magic, timestamp and server before it hashes
the request's arguments.

The secure push's control channel has its own equivalent: requests are
sealed for the receiver's segment name and its boot id, a random value the
receiver draws when it starts and advertises with its control endpoint over
the authenticated handshake; the receiver refuses a sealed request it has
seen (per sender sealer, a 4096-message window), and each sender uses a
sealer of its own per receiver, so that window sees one sender's requests
numbered densely.

## Wire versions and rolling updates

Every Mooncake process of one store cluster (masters, prefills, decodes,
store clients) must run the same secure wire version, or a build that
accepts both during a rolling update. The versions on the wire:

| Where | Version |
| --- | --- |
| control-auth tag (handshake, RPC) | the tag's magic, `MCA1` |
| store RPC attachment (tag, version byte, server id) | `kRpcWireVersion` in [`rpc_auth.h`](../../../mooncake-store/src/secure/rpc_auth.h) |
| push endpoint advertised in the handshake (`mc_secure_p2d.v`) | `kP2dEndpointVersion` in [`handshake_auth.h`](handshake_auth.h) |
| push control channel (HELLO) | `kHelloVersion` in `secure_push.cpp` |
| sealed objects and segments | the sealed header's format version (`kv_crypto.h`) |

A receiver refuses a version it does not accept (an RPC with
`kUnauthenticated`, an endpoint by not recording it, so the sender does not
push there). A release that changes a format must keep accepting the
previous version for at least one release, so masters (in prefill pods),
prefills and decodes can roll at different times; a release that drops the
old version needs every process of the cluster on the new one first (or a
new store cluster id for the new image generation).

## Opening sealed bytes in memory peers can write

Ciphertext lives in NIC-registered memory a fabric peer may be able to
write while it is being opened: a store client opens a local replica where
it lies in its segment, remote ones in staging, and the push opens each
segment in its receive slot. A generic AES-GCM or ChaCha20-Poly1305
implementation reads each chunk twice (authenticate, decrypt), so a racing
writer could have one version authenticated and another decrypted. The host
AEAD backend therefore copies each piece of ciphertext into a private
per-thread 64 KiB buffer and decrypts from there: every byte is read once.
Headers and tags are copied out once before use. (The push's earlier
whole-segment copy, `MC_SECURE_P2D_RX_COPY`, is gone; opening in place is no
longer an option.) The copy is an extra sequential pass that cannot overlap
the decryption on the same core. On a DGX Spark (GB10) it costs about 20% of
single-thread open throughput (AES-256-GCM 7.8 -> 6.3 GB/s), about 13% of
the store's 8-thread open (50 -> 43 GB/s) and about 12% of a local secure
get (39 -> 35 GB/s at 512 MiB); transfers over the network are bound by the
network, not by opening (TCP: no change; the push: no change, since it
already made a whole-segment copy before).

## Key use limits

A sealer draws a fresh random salt, and so a fresh HKDF subkey, after 2^32
seals or 2^40 plaintext bytes under one subkey (and in a forked child), far
inside AES-GCM's usage bounds for one key. `MC_SECURE_AEAD` must be
`aes-256-gcm` (default) or `chacha20-poly1305`; anything else is a
configuration error and secure mode fails closed.

## Secure push discovery and control limits

A sender finds a receiver's push control endpoint in the receiver's segment
descriptor, which travels only over the authenticated handshake, and gets its
slot layout over the sealed control channel; nothing about discovery is kept
in NIC-registered (fabric-writable) memory. The control server bounds what an
unauthenticated connection can cost (frame size, time, count per source and
in total) separately from authenticated ones. Both are described, with their
`MC_SECURE_P2D_*` limits, in
[`include/secure/secure_push.h`](../../include/secure/secure_push.h).

## Placement and stage timings

Sealed bytes leave through the NIC their ciphertext memory is registered on.
Each secure push service and each store client has a home NUMA node, by
default that of the GPU it serves, and registers its ciphertext memory (push
staging; the store client's segment, local buffer and staging) as that
node's memory, placed there, so every rank of a node keeps its own NIC,
memory and cores. Its crypto threads and pinned scratch are on that node too.
Stage timings (device copies, seal, transfer, open; for the push also the
commit round trip and the committer's waits) are kept as counters and
histograms (`SecurePushService::push_stats()`,
`SecurePyClient::store_stats()`), summarised in the log at most once per
interval, and per push or store call at `VLOG(1)`. The settings are in
[`include/secure/secure_push.h`](../../include/secure/secure_push.h)
(`MC_SECURE_P2D_NUMA_NODE`, `MC_SECURE_P2D_CPUS`,
`MC_SECURE_P2D_STATS_INTERVAL_S`) and
[`mooncake-store/include/secure/sealed_object.h`](../../../mooncake-store/include/secure/sealed_object.h)
(`MC_SECURE_STORE_NUMA_NODE`, `MC_SECURE_STORE_CPUS`,
`MC_SECURE_STORE_STATS_INTERVAL_S`).

## What secure mode refuses

- Metadata other than `P2PHANDSHAKE` (etcd, redis, HTTP): the engine aborts at
  start, since only the P2P handshake is authenticated.
- The master's HTTP metadata server.
- TENT (it does not go through the secure transport).
- Transfers whose local side is not registered memory, and READs into
  local-only (plaintext) memory. Plaintext memory (a vLLM KV cache, a user
  buffer) is never registered with the NIC; a WRITE from it becomes a secure
  push that completes only after the peer has verified and decrypted it.
- In the store's Python client, every call that moves object bytes and cannot
  be authenticated as a whole object: ranged reads/writes, sessions,
  `get_buffer` (and so the bytes-returning `get`), `put_from_with_metadata`,
  dummy/shm modes, offload. These return `INVALID_PARAMS`; use
  `put_from`/`get_into` and their batch forms. Metadata calls are forwarded.
- Store entry points that do not go through that decorator: the store C API
  (and so the Rust and Go bindings over it) creates no client, the standalone
  `mooncake_client` exits 78, and a `RealClient` set up anywhere but inside
  the decorator refuses setup
  ([`mooncake-store/include/secure/entry_guard.h`](../../../mooncake-store/include/secure/entry_guard.h)).
- Store RPCs and handshakes without a valid, fresh, unreplayed tag (answered
  with code 401 / dropped).
- RPC over RDMA (`MC_RPC_PROTOCOL=rdma`): a process in secure mode exits at
  its first RPC registration or call. Over YLT's ib sockets a connection's
  local endpoint is a QP number, not the listening port, so a request could
  not name the server it is for.

The master's admin and metrics HTTP server (`--metrics_port`: `/metrics`,
key and segment queries, `remove_all`, drain jobs, tenant quotas) is not
authenticated, so in secure mode it binds to loopback only, in the master, the
HA supervisor and the embedded master alike; `MC_SECURE_ADMIN_BIND` names
another address. The store client's HTTP server (health, metrics) is bound
the same way, so a kubelet `httpGet` probe against it (which connects to the
pod IP) fails in secure mode: probe with an `exec` command from inside the
pod, or set `MC_SECURE_ADMIN_BIND`. Reach them from inside the pod (`kubectl exec`, or a process
beside the master) or with `kubectl port-forward`, which needs no sidecar
([`mooncake-store/src/secure/rpc_auth.h`](../../../mooncake-store/src/secure/rpc_auth.h)).

## Threat model and limits

The adversary is any other user of the fabric: able to send to our
processes, to read and write fabric-registered memory it can address, and
to see and alter traffic, but without the key. Secure mode keeps plaintext
off the fabric and refuses unauthenticated *requests*. What it does not
(yet) cover:

- **Responses are not authenticated.** Store RPC responses (master to
  client, and a peer-snapshot seat's `Stat`/`Read` answers) carry no tag. An
  on-path attacker can forge them: a client can be sent wrong replica
  locations or metadata (object data stays safe: every object is sealed and
  bound to its key, so a wrong replica fails to open), and a master
  restoring a snapshot from a peer checks each chunk only against the CRC32C
  in the manifest it fetched the same way, so it could restore a forged
  index (wrong locations and sizes, i.e. misses and failed opens; not
  plaintext disclosure). The handshake's responses are tagged like its
  requests.
- **A forged "not found" can reset the store.** Because `Stat` answers are
  not authenticated, an on-path attacker who answers "not found" for every
  holder of the latest and fallback snapshots, for the whole reset grace
  period (`MOONCAKE_SNAPSHOT_PEER_RESET_GRACE_S`) while no leader is serving
  or warming up, makes a seat reset the cluster to empty (the OpLog,
  durable prefix, floor and snapshot pointers are deleted). The store is a
  cache, so this costs misses, not data; it is a denial of service.
- **Clients that dial a host name bind their RPC tags to `*:<port>`.** Such
  a tag is accepted by every server listening on that port that shares the
  key (within the skew window, once), so it can be replayed to another
  master or seat on the same port. Dial masters and seats by IP (our
  deployment does) to bind tags to one server.
- **The handshake hands out rkeys.** A peer that holds the key receives our
  segment descriptors, rkeys included, and with them fabric access to our
  registered memory; that memory holds only ciphertext, and nothing is
  trusted from it without opening it.
- **Push destinations (confused deputy).** A receiver opens a commit into
  any of its own local-only registered memory the (authenticated) commit
  names. Any process holding the key can therefore direct plaintext into
  any local-only buffer of a decode process, e.g. over another request's KV
  blocks. Arming specific destinations per transfer is not implemented.
- **One key for everything.** All processes share one key; a process that
  is compromised can impersonate any other.

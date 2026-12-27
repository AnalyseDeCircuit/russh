# OxideTerm russh Fork Patches

This repository maintains the russh fork previously vendored by OxideTerm. Before
upgrading it, compare the current tree against the exact upstream russh release
and preserve every OxideTerm-specific compatibility, transfer, and
secret-handling patch listed below.

## Exact Upstream Baseline

The current fork is based on russh `0.67.1`, upstream commit
`44cdd087752f990b02e32ed6558c39050d3bc715` (the `russh/` subtree).
The same commit is recorded in `.cargo_vcs_info.json`.

Do not use a nearby tag, crates.io archive, or current upstream `main` as the
comparison base. Before upgrading, diff this directory against that exact
commit, then classify each remaining difference using the sections below.

## 0.67.1 upgrade

The port starts from the 0.66.1 fork at `d35ab25` and the corresponding
upstream baseline `047b5ae8b3dfa49fa1d5dd4d01bf32c5aef8c57d`.
Upstream owns read-paced window accounting, channel admission and limits,
host-key continuity on rekey, GSSAPI reply sequencing, compression stream-end
rejection and server request filtering. Keep the upstream default channel
limit and do not re-enable fixed DH groups 15–18 by default.

The old client-only `ReceiveState`, priority wakeups, and deferred queue have
been removed. The client delivers directly into the upstream FIFO without
awaiting a free slot on the shared SSH loop. Ordinary packets keep their
owned bytes. Past capacity, consecutive data of the same kind coalesces up
to the packet size in zeroizing buffers; the receive window bounds bytes.
Control overflow is bounded separately, with room for exit status, EOF and
close even when the channel has one slot. Dropping a receiver releases the
backlog immediately. Only the upstream read events return window credit.

## Historical diff snapshots

The 2026-10-28 upgrade compares the fork at
`df41ee42819999db363e67309bbde0955a43e693` with the exact 0.63.0 and 0.65.0
packages. It retains the receive-flow-control and complete-compression-flush
fixes added after the original 0.63.0 inventory.

The previous fork was independently audited before the rebase against both
authoritative forms of the 0.61.2 baseline:

- the crates.io `russh-0.61.2.crate` archive, SHA-256
  `bbf893f64684e58da8a68d56a5e84d1cf0440226274c515770fe267707a7d0b0`;
- upstream commit `ff74d7332b717fe6caf56f63aa4decdcdfab8645`, which is also
  recorded in `.cargo_vcs_info.json`.

That pre-rebase tree was repository commit `0467d1fe0`. Compared with the
0.61.2 crates.io archive, it had 30 tracked differences: 23 modified paths and
7 added paths. The historical commit map remains useful for tracing why each
current contract exists.

### Historical Patch Map

| Behavior | Originating OxideTerm commits |
| --- | --- |
| Rebase to 0.61.2 while retaining RSA certificate and security fixes | `82172e5cc` |
| Keyboard-interactive ownership, auth redaction, private-key and DH cleanup | `90d841ea8`, `330098b8c` |
| RustCrypto dependency alignment with IronRDP | `d83174a83` |
| Safe negotiation additions and opt-in legacy compatibility | `00e68c8df`, `94323846b` |
| sntrup761/X25519 implementation and cross-platform dependency correction | `3f587c392`, `a06ebff0a`, `756d8c021`, `e201ab8dc` |
| Owned channel halves and zero-copy SFTP writes | `44b235741` |
| X11 admission, cookie redaction, and outgoing packet cleanup | `7d583e52e` |

Commit `3bbfb4baf` contains only mechanical clone cleanups in the final vendor
diff. It is not a patch contract and should not be replayed during an upgrade.

## Why OxideTerm Maintains This Fork

OxideTerm uses this fork for several independently required behaviors:

- correct RSA SHA-2 certificate authentication on strict OpenSSH servers;
- broader modern and opt-in legacy algorithm negotiation;
- sntrup761/X25519 hybrid key exchange on every supported desktop platform;
- owned channel writes and owned stream halves used by the SFTP pipeline;
- explicit zeroization and redaction of authentication, GSSAPI, and
  key-exchange data;
- application-enforced X11 channel admission and zeroizing X11 cookie
  transport;
- workspace-wide RustCrypto dependency compatibility with IronRDP.

The original compatibility issue was RSA SHA-2 authentication. Newer OpenSSH
deployments can reject legacy `ssh-rsa` SHA-1 signatures and only allow
`rsa-sha2-256` or `rsa-sha2-512`.

The affected paths are:

- direct RSA private-key authentication
- RSA authentication through SSH Agent
- OpenSSH user certificate authentication backed by an RSA key

The certificate path has the most important russh-side protocol issue: passing a
`HashAlg` to `authenticate_certificate_with` controls the signature hash, but
upstream russh 0.59 through 0.63 still encode the outer public-key algorithm
name as `ssh-rsa-cert-v01@openssh.com`. Strict OpenSSH checks that outer
algorithm name before it inspects the signature blob, so the request is rejected
even if the inner signature uses SHA-256 or SHA-512.

For RSA certificates the wire algorithm must be:

- `rsa-sha2-256-cert-v01@openssh.com` when signing with SHA-256
- `rsa-sha2-512-cert-v01@openssh.com` when signing with SHA-512

## Required Local Patches

Keep these patches when updating russh:

### RSA SHA-2 Certificates

- `src/client/encrypted.rs`
  - Use upstream 0.65.0's
    `cert.algorithm().with_hash_alg(hash_alg).to_certificate_type()` for external
    RSA certificate probes and signed requests. This replaces the fork helper
    and also works with the pinned `ssh-key` release candidate.
  - Pass the certificate `HashAlg` into `client_make_to_sign`.
  - Preserve the custom signer contract: certificate signers return the original
    `to_sign` buffer with an appended length-prefixed signature blob.

### Algorithm Negotiation

- `src/negotiation.rs`
  - Keep NIST P-256/P-384/P-521 ECDH algorithms in the default KEX fallback
    list without re-enabling SHA-1 DH fallbacks.
  - Keep both `aes256-gcm@openssh.com` and `aes128-gcm@openssh.com` in the safe
    default cipher list.
  - Keep `Preferred::legacy_compatibility()` separate from the safe default. It
    appends SHA-1 DH, AES-CBC, and SHA-1 MAC choices after modern algorithms so
    legacy mode does not weaken negotiation with modern peers.

### sntrup761/X25519 Hybrid KEX

- `src/kex/hybrid_sntrup761.rs`
  - Implement the OpenSSH-compatible sntrup761 plus X25519 hybrid exchange,
    including message lengths, SHA-512 exchange hashing, and combined-secret
    key derivation.
  - Follow the 0.63.0 Curve25519 hardening: use clamped X25519 multiplication
    and reject low-order peer points that produce an all-zero shared secret.
  - Zeroize the retained X25519 private value and combined-secret scratch.
  - Keep private KEX state redacted from `Debug` output.
- `src/kex/mod.rs`
  - Register both `sntrup761x25519-sha512` and
    `sntrup761x25519-sha512@openssh.com` against the same implementation.
- `src/negotiation.rs`
  - Offer ML-KEM first, both sntrup names next, and Curve25519 afterward. This
    preserves the existing ML-KEM preference while allowing sntrup-only peers.
- `Cargo.toml.orig` and the normalized `Cargo.toml`
  - Use the pure Rust `sntrup` crate rather than the older `sntrup761` crate.
    The latter selected an unsupported `sha2-asm` path on Windows; do not
    reintroduce platform `cfg` gates that make the advertised KEX unavailable
    only on Windows.
- `tests/test_sntrup_kex.rs`
  - Preserve full client/server handshakes for both the standard name and the
    OpenSSH alias, plus malformed-length, low-order point, and shared-secret
    coverage.

### Owned Channel Transport for SFTP

- `src/channels/channel_stream.rs`
  - Keep `ChannelStream::into_split()` and the owned `ChannelStreamReader` and
    `ChannelStreamWriter` halves. The reading half retains channel-close
    ownership.
- `src/channels/io/tx.rs`
  - Keep `ChannelTx::write_bytes(...)` and
    `ChannelStreamWriter::write_bytes(...)` so an owned `Bytes` allocation can
    be sliced across SSH window and maximum-packet boundaries without copying
    each fragment.
  - Preserve window reservation and notification ordering; registering the
    waiter before releasing the window lock prevents a lost adjustment wakeup.
  - Do not overlap the owned send path with a pending borrowed `AsyncWrite`
    send on the same channel.
  - Build on 0.65.0's additive `WindowSizeRef::grow(amount)` updates rather than
    resetting the remaining window; owned writers reserve credit concurrently.
- `src/channels/mod.rs`, `src/lib_inner.rs`, `src/channels/benchmark.rs`, and
  `benches/sftp_transport.rs`
  - Keep the public owned-half exports, zero-copy slice regression tests, and
    the optional benchmark comparing borrowed and owned transport paths.

### Dependency Compatibility

Keep `Cargo.toml.orig` as the unmodified upstream package manifest.
The standalone manifest uses `russh-cryptovec` 0.66.2, stable `ssh-encoding`
0.4.1 or newer within 0.4, and `ssh-key` 0.7.0 with opt-in Guomi support.
The standalone and OxideTerm workspace roots both patch `ssh-key` to
`269739ab40786ec2333a337ecc59b5ad4c215128`; Cargo ignores patches in dependencies.

### Secret Handling

- Secret handling patches
  - Redact auth methods and keyboard-interactive responses in `Debug` output.
  - Store queued password and keyboard-interactive responses in `Zeroizing`
    buffers.
  - Store GSSAPI continuation tokens, final tokens, MIC values, error tokens,
    and MIC input data in `Zeroizing` buffers. `GssapiStep`, `GssapiError`,
    internal replies, and client messages must use redacted `Debug` output.
  - Zeroize private-key file buffers and DH shared-secret mpints.
  - Redact DH private exponents and shared secrets while retaining safe public
    diagnostics.
  - Do not log passwords in russh examples.
  - Store queued X11 authentication cookies in a redacted `Zeroizing<String>`
    wrapper so `ChannelMsg` debug output and normal message drop cannot retain
    or expose the bearer credential.
  - Treat the shared outgoing packet queue as transient plaintext: never trace
    packet payload bytes, wipe each packet after encryption, and wipe pending
    bytes again when the encrypted session is dropped. The X11 wrapper alone is
    insufficient once its cookie has been encoded into the SSH packet buffer.
  - Wipe `PacketWriter::packet_buffer` after compressed packet construction,
    on construction failure, and on drop. Also wipe appended output scratch on
    packet-writing errors before truncating it.

### X11 Channel Admission

- `crates/oxideterm-ssh/src/transport/handler.rs`
  - Use the upstream 0.63.0 `ChannelOpenHandle` in
    `server_channel_open_x11`. Resolve the route and reserve capacity before
    accepting; reject unauthorized channels as `AdministrativelyProhibited`
    and capacity exhaustion as `ResourceShortage`.
  - Do not restore the old vendor-only
    `Handler::should_accept_x11_server_channel` hook. Upstream now delays
    protocol confirmation until the callback explicitly accepts the handle.
- `src/channels/mod.rs` and `src/server/encrypted.rs`
  - Keep `X11AuthenticationCookie` zeroizing and redacted while preserving the
    existing public `request_x11` call shape through `AsRef<str>`.

## Current Fork File Inventory

These paths classify the tracked behavior diff against upstream 0.67.1:

| Paths | Vendor behavior |
| --- | --- |
| `Cargo.lock`, `Cargo.toml`, `Cargo.toml.orig` | RustCrypto compatibility versions, pure-Rust `sntrup`, sntrup integration coverage, and the SFTP transport benchmark. |
| `examples/sftp_server.rs` | Stops the example from logging accepted passwords. |
| `src/auth.rs` | Zeroizes passwords and GSSAPI values and redacts auth diagnostics. |
| `src/client/mod.rs`, `src/client/encrypted.rs` | Zeroizes queued keyboard-interactive and GSSAPI data, redacts internal replies/messages (including new global-request payloads), and integrates client receive flow control. RSA SHA-2 certificate encoding now uses the upstream implementation. |
| `src/kex/dh/groups.rs`, `src/kex/dh/mod.rs` | Redacts DH private state and zeroizes encoded shared-secret material. |
| `src/kex/hybrid_sntrup.rs`, `src/kex/mod.rs`, `tests/test_sntrup_kex.rs` | Retains both sntrup names, secret cleanup, handshake and malformed-input coverage. |
| `src/kex/sm2.rs`, `src/cipher/`, `src/mac/mod.rs`, `src/keys/key.rs` | Opt-in openEuler SM2, SM3 and SM4 support and legacy negotiation. |
| `src/client/kex.rs`, `src/lib_inner.rs` | RSA host-key length diagnostics and compatibility with padded ECDSA signatures. |
| `src/keys/format/` | Read-only legacy PEM decryption and format regression tests. |
| `src/negotiation.rs` | Adds sntrup, NIST ECDH fallbacks, AES-128-GCM, and the separate legacy profile; updates the upstream unknown-KEX fixture now that sntrup is implemented. |
| `src/keys/mod.rs` | Zeroizes private-key file contents after parsing. |
| `src/channels/channel_stream.rs`, `src/channels/io/tx.rs`, `src/channels/mod.rs`, `src/lib_inner.rs` | Adds owned stream halves, an owned `Bytes` send path, and the redacted X11 cookie wrapper. |
| `src/channels/queue.rs`, `src/client/encrypted.rs`, `tests/test_backpressure.rs` | Nonblocking client delivery, ordered control messages, reader-drop cleanup and exact-byte pressure tests. |
| `src/channels/benchmark.rs`, `benches/sftp_transport.rs` | Measures borrowed writes against the owned SFTP transport path. |
| `src/server/encrypted.rs` | Keeps decoded X11 cookies zeroizing while passing them to the handler. |
| `src/session.rs`, `src/sshbuffer.rs` | Redacts and wipes outgoing plaintext packet queues, compressed packet scratch, failure paths, and drop paths. |
| `src/compression.rs` | Completes the partial flush after consuming all input, retaining a pre-existing output prefix. |
| `tests/auth_signer_failure.rs`, `tests/test_window_adjust.rs` | Corrects the published tests' stale public-key handler signatures to `VerifiedPublicKey`. |

The other tracked additions are not protocol patches:

- `.cargo-ok` and `LICENSE-APACHE` are package/vendor metadata;
- `OXIDETERM_PATCHES.md`, `FORK.md`, and `README.md` describe this fork;
- `.gitignore` excludes local build output;
- `.cargo_vcs_info.json` records the upstream commit with local formatting.

Small existing clone cleanups in `src/client/kex.rs`, `src/server/kex.rs`, and
`src/parsing.rs` remain; they do not change protocol behavior.

## 0.65.0 Upgrade

The upstream release now supplies the external RSA certificate algorithm fix,
signer-failure recovery, partial-authentication results, pre-auth keepalive
rearming, bounded EXT_INFO handling, additive send-window credit, packet-size
validation, and rekey staging/timers. These implementations are retained rather
than replaced with the old fork files. The fork's secret owners remain
`Zeroizing` containers, including when authentication is abandoned or succeeds.

The server authentication callback now takes `VerifiedPublicKey`; examples and
test servers are migrated. Removed upstream features `async-trait` and
`legacy-ed25519-pkcs8-parser` are not used by OxideTerm. The application toolchain
exceeds the new Rust 1.89 minimum.

## 0.63.0 Rebase Result

| Contract | Result |
| --- | --- |
| RSA SHA-2 user certificates | Reapplied because upstream host-certificate support does not fix external user-certificate algorithm names. |
| Safe and legacy algorithm offers | Reapplied with the new `host_key_certificates` field left at its secure default. |
| sntrup761/X25519 | Reapplied and updated to match 0.63.0 Curve25519 clamping and low-order validation. |
| Owned SFTP stream transport | Reapplied over the 0.63.0 notification/backpressure implementation. |
| Secret handling | Reapplied and extended to GSSAPI and the new compressed `PacketWriter` scratch buffer. |
| X11 admission | Migrated from the removed custom hook to upstream `ChannelOpenHandle`; cookie and packet wiping remain vendor patches. |
| RustCrypto compatibility | Stable upstream resolution was attempted and failed against IronRDP's exact family; only the demonstrated compatibility versions were restored. |
| Host certificates | The new callback type is integrated, but certificates remain unadvertised and explicitly rejected until OxideTerm implements CA, principal, validity, and revocation policy. |
| GSSAPI authentication | RFC 4462 protocol support is present and its data is protected; OxideTerm supplies Apple GSS, Unix GSSAPI, and Windows SSPI adapters in `oxideterm-ssh`. |

Mechanical cleanups such as replacing `cloned()` with `copied()` or removing
unnecessary clones are not vendor contracts. Re-evaluate those normally during
an upstream rebase instead of preserving them as mandatory patches.

## Historical client receive flow control (superseded by 0.67.1)

- `src/channels/receive.rs`, `channel_ref.rs`, `mod.rs`, and `io/rx.rs`
  defer delivery without awaiting a full channel mailbox. Unread data remains
  bounded by that channel's advertised receive window; control-message backlog
  has a separate channel-buffer bound. Adjacent data of the same type can be
  coalesced up to the configured packet size. Preserve data/control ordering.
- `src/client/encrypted.rs` debits the window on receipt without replenishing it
  immediately. The read half returns credit after handing data to the consumer.
  One stream-reader packet may remain in its existing partial-read buffer.
- `src/client/mod.rs` coalesces read notifications on the priority queue, flushes
  deferred delivery and emits window adjustments. Keep EOF/close behind prior
  data. A dropped read half returns unread credit so Handler-only consumers can
  continue. Preserve the existing adjust-window callback when credit is sent.
- `src/session.rs` checks consumed/replenished window arithmetic. In-flight
  packets for an already retired local channel must not terminate the transport.
  Server receive behavior is unchanged; its read halves have no client credit hook.
- The deferred queue wipes owned plaintext when discarded. No payload-bearing
  debug output is introduced. The application still owns its parser buffers and
  must stop consuming when recording capacity is exhausted.

Validation: existing backpressure, data-stream and maximum-packet integration
suites pass (six tests). The backpressure case now checks exact bytes both after
resuming reads and after dropping the read half. OxideTerm's real SSH fixture
also verifies forwarding and macOS OpenSSH SFTP reads on the same connection
while a terminal is paused, plus recording resume/input/cancel. This addresses
client receive pressure; arbitrary blocking Handler callbacks and outbound
channel pressure are outside this patch's claim.

Before publication, OxideTerm validation used a command-line path override to
this fork. Consumers must pin the commit containing this patch and verify the
resolved Git dependency after updating their lockfile. No throughput benchmark
was run for this patch.

## Verification

### 0.67.1 validation (macOS)

With `guomi,des,dsa,kex-sntrup` enabled, 294 library tests and 52 integration
tests passed. The ignored DH timing test was not run. The examples compiled.
After adding immediate release of queued data on reader drop, the five queue
tests and eight read-paced window and backpressure tests passed.

### 0.65.0 validation (2026-10-28, macOS ARM64)

- `cargo test --locked --lib --tests`: 265 passed.
- `cargo check --locked --examples`: passed.
- `cargo test --locked --doc`: 3 passed, 8 ignored upstream examples.
- OxideTerm workspace/all-targets check passed with this checkout supplied as
  the russh path override. SSH, SFTP, and forwarding suites passed (236 tests);
  terminal SSH-worker tests passed (21, with the manual benchmark ignored).
- The real OpenSSH matrix passed for RSA SHA-256 and SHA-512 with both plain
  agent keys and RSA user certificates; each case verified shell command output.
- Formatting and diff checks passed. Windows/Linux native execution and Nix
  builds were not run on this host.

The SFTP transport microbenchmark used the same release profile, 1 s warm-up,
2 s measurement and 20 samples before and after the upgrade. Values below are
median per-transfer times; this benchmark measures in-memory queue/window
handoff, not encrypted network throughput.

| Path / payload | 0.63.0 | 0.65.0 |
| --- | ---: | ---: |
| Borrowed / 32 KiB | 591.30 ns | 585.53 ns |
| Borrowed / 128 KiB | 1908.84 ns | 1909.94 ns |
| Borrowed / 256 KiB | 3522.31 ns | 3575.90 ns |
| Owned / 32 KiB | 106.74 ns | 107.92 ns |
| Owned / 128 KiB | 106.62 ns | 108.39 ns |
| Owned / 256 KiB | 105.77 ns | 107.10 ns |

Owned handoff increased by about 1–2 ns. Criterion classified the 128/256 KiB
owned cases as small regressions; the additive send-window fix is retained for
correct credit accounting. Borrowed cases had no statistically significant
change. An initial post-upgrade run overlapped terminal regression work; the
table uses the subsequent isolated run.

### Commands

After changing this fork, run the relevant russh tests here:

```sh
cargo test -p russh
cargo test -p russh x11_cookie_debug_is_redacted
cargo test -p russh --test test_sntrup_kex
git diff --check
```

Then update OxideTerm's pinned Git revision and run integration coverage in the
OxideTerm checkout:

```sh
cargo tree -i russh
cargo test -p oxideterm-ssh
cargo test -p oxideterm-sftp
cargo test -p oxideterm-forwarding
cargo check -p oxideterm-gpui-app
git diff --check
```

For transfer-path changes, also run the focused owned-channel tests and optional
benchmark:

```sh
cargo test -p russh channel_tx_write_bytes_preserves_owned_slices
cargo bench -p russh --features _bench --bench sftp_transport
```

The current OxideTerm fixture exercises the production authentication adapter
against local OpenSSH, with an isolated agent socket and synthetic RSA keys.
Run it when changing certificate algorithm names, signer packet construction,
or RSA agent behavior:

```sh
cd ../OxideTerm
cargo test -p oxideterm-ssh --test upstream_proxy_e2e local_sshd_rsa_sha2_agent_and_certificate_matrix -- --ignored --test-threads=1
```

The matrix verifies command output after authentication in four cases:

- agent auth against an `rsa-sha2-256`-only server
- agent auth against an `rsa-sha2-512`-only server
- certificate auth against an `rsa-sha2-256`-only server
- certificate auth against an `rsa-sha2-512`-only server

Mock tests are not enough for this bug because the failures are caused by the
actual SSH wire algorithm name and signature packet shape.

## Upgrade Checklist

When updating russh:

1. Diff the current tree against the exact upstream commit recorded in
   `.cargo_vcs_info.json` and its corresponding crates.io package.
2. Import the proposed release as a clean baseline and update
   `.cargo_vcs_info.json`; do not replay raw hunks before checking for upstream
   equivalents.
3. Reapply the behavior contracts in the complete file inventory. Prefer a new
   upstream implementation when it preserves the same ownership, performance,
   compatibility, and secret-handling guarantees.
4. Migrate upstream breaking APIs in OxideTerm, russh-sftp examples, and real
   forwarding tests before changing unrelated application code.
5. Resolve the full workspace dependency graph before adding version overrides.
   Keep only conflicts demonstrated by Cargo and regenerate both lockfiles.
6. Keep `Cargo.toml.orig` and the normalized `Cargo.toml` synchronized.
7. Verify the safe default algorithm order and the opt-in legacy profile
   separately. Never enable SHA-1 or CBC algorithms in `Preferred::DEFAULT`.
8. Verify both sntrup names on Windows, macOS, Linux x64, and Linux ARM64. A
   target-specific dependency regression must not silently remove an algorithm
   that remains advertised elsewhere.
9. Audit every new authentication or packet-buffer variant for redaction and
   zeroization before connecting it to application or platform providers.
10. Regenerate this exact diff inventory and run the full verification set
   before publishing an installer or
   updater manifest that contains the rebased SSH stack.

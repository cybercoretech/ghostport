# Security Policy

## Threat model

What GhostPort's design actually defends against, and what it doesn't
— read this before deploying it somewhere that matters.

### What's defended

- **Man-in-the-middle.** `Noise_KK_25519_ChaChaPoly_BLAKE2s`
  (`crates/ghostport-core/src/noise.rs`) — both peers already know each other's pinned static
  public key ahead of time. An attacker without the matching private
  key cannot complete the handshake at all; there's no separate
  "verify identity after the fact" step for them to bypass. This is
  enforced by the cryptography itself, not a policy check. A server
  with several pinned peers (`crates/ghostport-core/src/peermatch.rs`) tries each allowed
  key against an incoming handshake in turn — an unrecognized key
  still can't complete the handshake against *any* of them, the same
  guarantee extended to a list instead of one fixed key.
- **Eavesdropping / traffic tampering.** Every byte relayed between
  peers — including the small control-channel messages
  (`Ping`/`Pong`/`OpenStream`) — travels only inside the
  Noise-encrypted tunnel. `snowstorm`'s ChaCha20-Poly1305 transport
  gives both confidentiality and integrity per message; nothing is
  sent in the clear after the handshake completes.
- **Unauthenticated connection-flood DoS.** Every handshake attempt
  costs real CPU (X25519 + ChaCha20-Poly1305 setup) before the pinned
  key can even be checked. Every handshake site has a 10s timeout, and
  `crates/ghostport-core/src/ratelimit.rs` rejects an attempt before it ever starts a
  handshake once a source IP or the global concurrency budget is
  exhausted. Since v0.1.2 an attempt that **authenticates a pinned peer
  is forgiven** (un-counted) once its handshake completes, so the
  per-IP budget (10 a minute) only fills with failed or unauthenticated
  attempts. Every tunnelled stream is its own handshake, so before this
  a busy legitimate peer (for example an AgentForge remote worker, one
  stream per request) was cut off after 10 streams a minute. Only that
  one attempt is forgiven: failed attempts from the same address, such
  as an attacker behind the same NAT, still count in full.
  Since v0.2.0 an address also gets 10 more for each peer with a live
  control session from it, so several peers behind one router don't trip
  the limit. Anyone else sharing that address gets the same room.
- **A stuck/malicious connection blocking the real peer.** The control
  listener no longer handshakes inline in its single accept loop — a
  connection that opens a socket and never sends a byte can no longer
  block every other connection (including the real peer's reconnect)
  for the length of the timeout.

- **One peer using another peer's link.** A data tunnel may only name
  links in its own peer's `links`, and since v0.1.3 a waiting
  reverse-mode connection can only be claimed for the link it arrived
  on. Before that, a pinned peer with a reverse link of its own could
  claim another peer's waiting connection.
- **A dead or replayed control session blocking the real peer.** Since
  v0.1.3 a silent control session is dropped after 45s, and a
  reconnecting peer replaces its own old session as soon as it sends a
  valid message. A replayed handshake can't send one, so it can't
  displace a working session.

### What's NOT defended (by design, or by necessity)

- **A compromised private key file.** `identity.key` is locked to
  `0600` on disk (self-healing on every save), but GhostPort has no
  mechanism to detect or respond to a stolen key — if an attacker
  obtains it, they can complete the handshake as that peer. Treat key
  compromise the same as an SSH private key compromise: regenerate and
  re-pin on both sides.
- **A transcription error in the pinned `peer_public_key`.**
  Historically this surfaced only as an opaque "wrong key?" handshake
  failure. `ghostport keygen`/`ghostport check` print a SHA-256
  fingerprint for exactly this reason — verify it against the peer
  out-of-band (voice call, chat) before trusting a config, the same
  ritual as an SSH host key.
- **Per-peer rate limiting.** A server can pin several peers (`peers`
  in its config), each restricted to its own `links`, but the
  connection-flood limiter (`crates/ghostport-core/src/ratelimit.rs`)
  is shared across all of them, not tracked separately per identity.
- **A removed peer, until you reload.** Editing the config file does
  nothing by itself. `ghostport reload` (v0.3.0 and later) cuts a removed
  peer's connections at once; check that it reports the change. A server
  with UDP links refuses to reload peer changes and needs a restart.

### `ghostport-udp` (optional `udp` feature)

A separate plugin crate (`crates/ghostport-udp`), included in the
downloads from v0.3.0 and off by default when building from source.
It opens no port unless a link uses `transport = "udp"`. Forward-mode
only. Reuses the same `Noise_KK` handshake and pinned-key
guarantee above — it is not a separate protocol with its own,
un-reviewed cryptography.

**Defended**: the same MITM/eavesdropping/tampering guarantees as TCP
(still `Noise_KK`, still ChaCha20-Poly1305 transport, via
`snowstorm::NoiseSocket` instead of `NoiseStream`); the same connection-
flood rate limiting (`ratelimit::HandshakeLimiter`, reused as-is,
keyed by source IP); and — since a hardening pass on this same crate —
a bounded wait (`STREAM_HELLO_TIMEOUT`, 10s) for a session to identify
its link after the handshake, so a session that never follows up (a
crashed peer, or a replayed handshake message from a spoofed source
address) is abandoned instead of leaking a task and a slot in the
session table forever.

**NOT defended**:

- **Real replay-window enforcement.** `snowstorm`'s `PacketVerifier`
  hook exists for this and is wired in, but currently a no-op. A
  replayed handshake message can still make the server spend a
  `STREAM_HELLO_TIMEOUT` window of work on a session that will never
  complete — bounded now (see above), not eliminated.
- **NAT-rebind session migration.** A session is identified by source
  address; if a client's address changes mid-session (e.g. a WiFi
  roam), the old session simply times out (`SESSION_IDLE_TIMEOUT`,
  60s) and a fresh handshake starts. No continuity across the change.
- **Rekeying.** A session's transport key lives for the session's
  whole lifetime; long-lived flows aren't rekeyed.
- **Reverse-mode UDP.** Not implemented at all yet — rejected outright
  by `Config::validate`, not silently unsupported.
- **The host it runs on.** GhostPort assumes the machine it runs on
  isn't already compromised — it doesn't defend against a local
  attacker with access to the running process or its config/key files.
  `systemd/ghostport.service`'s sandboxing (`ProtectSystem=strict`, an
  empty `CapabilityBoundingSet`, etc. — see README's systemd section)
  narrows what a *compromised ghostport process* could do to the rest
  of the system; it isn't protection for ghostport against a
  host-level compromise that happens some other way.

## Supported deployment model

One server, one or more independently-pinned clients, each restricted
to its own subset of links. Still not a general multi-tenant system:
there's no per-peer rate-limit isolation
(Phase 1's limiter is shared across every peer on a server). This model works for "a handful of
machines/people you personally trust and administer," not for
onboarding untrusted or self-service users — if you're evaluating this
for something closer to that, the threat model above hasn't been
validated for it.

## Reporting a vulnerability

Email **[security@cybercoretech.net](mailto:security@cybercoretech.net)**. Include:

- the affected file/commit and a minimal repro or PoC
- what you'd expect to happen instead
- how you'd rate the impact (your best guess is fine)

Expect an acknowledgement within a few days. Please don't include
exploit details in a public GitHub issue or PR until a fix has
shipped.

## Supported versions

Only the [latest release](https://github.com/cybercoretech/ghostport/releases/latest)
is supported. v0.1.2 and earlier have a known security hole on servers
with two or more clients, fixed in v0.1.3.

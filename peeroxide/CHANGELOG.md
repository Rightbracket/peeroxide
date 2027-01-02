# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- A swarm connection sends a keep-alive 5 s after its last write, as Node's Hyperswarm does, so one whose remote vanished while idle ends and frees its `max_peers` slot. It is sent while the application waits in `peer.stream.read()` or runs a `Mux` over the stream, and after `into_split` only when the application calls `write_keep_alive_when_idle`; a connection held without either keeps its slot (see the `peeroxide-dht` changelog). `peer.stream.set_keep_alive(..)` changes the interval or turns it off. Item 2 of issue #62.

### Changed

- While no peer in the dial queue can have a `max_peers` slot, the swarm does not sort or read the queue, as Node's hyperswarm stops its dial loop at once; the slots in use are counted from the dials in flight and the peers joined by hand, not from every peer the swarm knows. A queued peer that connects in while no queued peer has a slot stays queued, as in Node's hyperswarm, and so is dialled in turn once that connection ends, instead of only when its topic's next lookup finds it again.

### Fixed

- When a swarm has no free `max_peers` slot, a new peer that connects to it is admitted by closing the connection the swarm accepted longest ago whose peer has not yet connected: a staged holepunch first, then a connection being set up. A holepunch that is running is not closed, and no one host runs more than 4 at once; a handshake that finds no room stages no puncher. A dial waiting for a slot takes one freed for a new client before that client does.
- A handshake or holepunch round the swarm's server does not answer, such as one it cannot read, gets no response at all, as from Node's hyperswarm server (see the `peeroxide-dht` changelog). It was sent an empty response.
- A dial sends its handshake again after 1 s with no answer, up to 3 times, as Node's hyperswarm does, so a handshake a busy server sheds or the network loses no longer costs the dial 10 s and a failure (see the `peeroxide-dht` changelog).
- A firewalled swarm server now stages each client's holepunch socket, and samples its NAT, in a task of its own, so its loop keeps serving other peers meanwhile. At most 16 are staged at once and up to 256 handshakes wait their turn, in order; one that has waited more than 2 s, or that comes when 256 already wait, is refused with no reply. A copy of a handshake that is still being staged gets the same reply as the first copy. A staging that is running is not closed to make room for a later handshake that needs a puncher, which waits for one to end; a new peer that needs none still closes the oldest. Once 1,024 requests are unread, the server answers each new handshake, and each round for a session it has not staged, with no reply without reading it, while rounds for staged sessions still run; once 4,096 are unread it drops each further request unread, with no response.
- The swarm's holepunch server answers `ERROR_TRY_LATER` when the node's one randomized-punch slot is taken, instead of opening more sockets (see the `peeroxide-dht` changelog). Thanks to @ianfollett, whose pull request #82 first addressed the problem.
- A peer found on a topic while every `max_peers` slot is taken waits in the dial queue and is dialled once a slot frees, as Node's hyperswarm queues every peer it finds. It was dropped, and dialled only once the topic's next lookup, about ten minutes later, found it again.
- Peers joined by hand at one priority are dialled in the order they were joined, as Node's hyperswarm dials them. One queued again after a failed dial could go behind peers joined after it, and one found on a topic before it was joined could go ahead of peers joined before it. Joining a peer again keeps its place.
- Of the peers found on topics that share the highest priority, the one dialled next is picked at random, as Node's hyperswarm takes one from its queue (`shuffled-priority-queue`). They were dialled in the order they were found.
- Destroying a swarm stops the connections it accepted and is still setting up, as Node's hyperdht does when its server closes: their streams are destroyed, so their peers are told at once, and a setup pairing through a blind relay lets go of the relay. Such a setup ran on after `destroy()` until it finished or gave up, up to 20 s later, or 50 s through a relay, holding its socket meanwhile. A connection already set up is still delivered to the connection receiver.
- Destroying a swarm closes its staged and running holepunches too, as Node's hyperdht does: their 10 s timers stop, their punchers close, and their streams are destroyed. A holepunch the swarm gives up at any other time, for room, on its timeout, or when its punch lands for a peer already connected or with no room left, destroys its stream the same way, so a client whose punch had landed is told instead of left waiting.
- `SwarmHandle::destroy()` returns once the swarm has shut down and its DHT node is destroyed, as Node's `destroy()` resolves once its server and DHT node are closed. It returned as soon as the swarm had been asked to stop.
- The swarm forgets a peer found on a topic once it is not connected, being dialled, queued, waiting for a retry or joined with `join_peer`, as Node's hyperswarm does (`shouldGC` leaves topics out): after its fourth failed dial, for example, while the topic stays joined. The topic's next lookup finds it again, as before. It was kept until the topic was left. Leaving a topic takes the peers found only on it, and not joined with `join_peer`, out of the dial queue and their retries at once, instead of when the queue was next looked at or the retry was due. `PeerInfo::should_gc` is unchanged.

## [1.8.3](https://github.com/Rightbracket/peeroxide/compare/peeroxide-v1.8.2...peeroxide-v1.8.3) - 2026-11-23

### Other

- fix errors and fill gaps found in the 1.7.4 → 1.8.1 audit ([#73](https://github.com/Rightbracket/peeroxide/pull/73))

## [1.8.2](https://github.com/Rightbracket/peeroxide/compare/peeroxide-v1.8.1...peeroxide-v1.8.2) - 2026-11-23

### Fixed

- *(dht)* only a target's own key may take or drop its handshake routing ([#69](https://github.com/Rightbracket/peeroxide/pull/69)) ([#70](https://github.com/Rightbracket/peeroxide/pull/70))

## [1.8.1](https://github.com/Rightbracket/peeroxide/compare/peeroxide-v1.8.0...peeroxide-v1.8.1) - 2026-11-22

### Other

- Retry a failed discovery refresh soon, and recover a DHT node that started offline ([#56](https://github.com/Rightbracket/peeroxide/pull/56)) ([#66](https://github.com/Rightbracket/peeroxide/pull/66))

### Fixed

- **A swarm that joins a topic before any DHT node is reachable is now announced, and finds its peers, within seconds of one becoming reachable** (#56), where it waited for the next refresh, 10 to 12 minutes later. A refresh whose announce or lookup failed, or that no DHT node confirmed or answered, is now tried again after 1 s, doubling to at most 60 s, and as soon as the routing table, if it was empty, gains a node; then refreshes go back to every 10 minutes. A client's lookup that works after failing, or that started with no DHT node known, is followed by three more, 5, 15 and 45 s apart, so that it also finds a server that could not reach the DHT either and announces a little later. An announce that reached no node counted as a success. Leaving a topic now also cancels a refresh in progress, so that it starts no further announce; requests already handed to the DHT may still be sent or retried. Node's hyperswarm also waits the full interval after a failed refresh, unless dht-rpc reports the network back online. `flush` still returns once each topic's first refresh is over, whether it worked or not. Needs the `peeroxide-dht` fix below. Reported by Joachim Schiele ([@qknight](https://github.com/qknight)).

## [1.8.0](https://github.com/Rightbracket/peeroxide/compare/peeroxide-v1.7.4...peeroxide-v1.8.0) - 2026-11-22

### Other

- Fix four security advisories (remote DoS), and add join_peer ([#61](https://github.com/Rightbracket/peeroxide/pull/61))
- Memory/throughput presets: write buffer limit, StreamLimits, swarm presets and memory budget ([#50](https://github.com/Rightbracket/peeroxide/pull/50)) ([#52](https://github.com/Rightbracket/peeroxide/pull/52))
- Default 8 MiB read buffer limit for untrusted streams; fix mid-stream limit stall and Protomux deadlock ([#44](https://github.com/Rightbracket/peeroxide/pull/44))
- *(libudx)* make streams faster than Node.js (udx-native) ([#36](https://github.com/Rightbracket/peeroxide/pull/36))

### Added

- `SwarmConfig::read_buffer_limit`: the most each connection's stream holds for its reader. See Changed.
- **Memory presets for a swarm** (#50): `SwarmConfig::constrained()` (256 KiB each way, 16 peers, an 8 MiB budget) for embedded devices, `mobile()` (1 MiB, 32 peers, 64 MiB) for phones, `balanced()` (the default: 8 MiB, 64 peers) and `throughput()` (32 MiB, 64 peers) for servers. Each sets only those fields. A connection moves at most about 0.94 × the limit ÷ the round trip: over 100 ms, about 2.5, 9.9, 79 and 311 MB/s. See "Choosing limits" in the crate docs.
- `SwarmConfig::memory_budget`: the most all connections' stream buffers hold together. Each connection's stream gets, each way, the lower of its limit and `budget / (2 × max_peers)`, and never less than `MIN_STREAM_LIMIT` (64 KiB); `SwarmConfig::connection_limits` tells what. A blind relay's control connection gets `MIN_STREAM_LIMIT` under a budget. The share is fixed by `max_peers`; sharing it among the peers connected at the moment is #51.
- `SwarmConfig::write_buffer_limit`: the most each connection's stream holds written and not yet acknowledged. See Changed.
- Re-exports `StreamLimits` from `peeroxide-dht`.
- **`SwarmHandle::join_peer` and `leave_peer`**, as Node's `joinPeer` and `leavePeer`: connect to a peer by its public key, without a topic, and stay connected. A peer joined this way is dialled ahead of the peers found on topics, so that anyone announcing keys on a topic, which topics allow, cannot keep the swarm from it while their dials fail. It is tried again however often a dial fails, and connected to again when its connection closes, until `leave_peer`. Unlike in Node, it takes one of the `max_peers` slots, and waits for one when all are taken; while the swarm has such peers, its own dials of peers found on topics are held to a share of `max_peers`, as in Node (half with one, a third with two or three, a quarter with more), and leave a slot for each that is not connected. Reported by Joachim Schiele ([@qknight](https://github.com/qknight)). `flush` on a swarm with no topic joined now returns at once, where it waited for good.

### Changed

- **A swarm's connections are given a write buffer limit of 8 MiB by default** (#50), with the read buffer limit (see the next entry). Without one, a connection's stream held every packet it sent until it was acknowledged, as much as the remote's window allowed: a remote that advertised a large window decided how much memory the connection's writes took. Against a remote on Node.js, which advertises 4 MiB, or one on this crate with the default 8 MiB, it changes nothing. `SwarmConfig::write_buffer_limit = None` restores the old behaviour.
- **A swarm's connections are given a read buffer limit of 8 MiB by default** (#38), the ones it makes and the ones it accepts. Without one, a remote could have a connection hold whatever it sent until the reader took it: across the 64 connections a swarm takes by default, the limit bounds the streams' read buffers at 512 MiB. A message being received can take up to 16 MiB more on each connection, which the limit does not cover (see `peeroxide-dht`). A reader that keeps up is not slowed down, since the window 8 MiB leaves, about 8.4 MB, is wider than the 4 MiB a stream without a limit advertises. A remote on Node.js gives up on a connection whose reader stops reading for about thirteen seconds while it is full. `SwarmConfig::read_buffer_limit = None` restores the old behaviour.
- A write to a connection's stream returns once the message is queued for sending, where it returned once the remote had acknowledged it, two round trips later (see `peeroxide-dht` and `libudx`). `shutdown` on the stream returns once everything written has been acknowledged.

### Fixed

- The swarm, the relay service and `peeroxide-dht`'s connections take their stream ids from one counter (`peeroxide_dht::hyperdht::alloc_stream_id`). Each had its own, from 1, while their streams share the DHT server socket, so a node that both accepted and dialled could give two live streams one id; the newer took the id over and the older connection broke. `libudx` now refuses an id in use on a socket, which would have made that a failed connection.
- **A swarm no longer holds more connections than `max_peers`.** Dials in progress and staged passive holepunches now take a slot when they start, where only established connections did: a swarm at `max_peers - 1` that dialled `max_parallel` peers at once (three by default) kept all of them, and one with `max_peers = 1` that found three peers on a topic held three connections. A connection with a peer that this swarm is already dialling, or holepunching, may take that attempt's slot, so two swarms with one free slot each still connect to each other. This keeps the `memory_budget` (#50), which is shared out over `max_peers`, a bound.

### Security

- **A dial has a deadline.** Each of its steps has one now (see `peeroxide-dht`: the stream's setup 20 s, a relay 15 s from its connection to its pairing), and the whole of it 90 s, past which it counts as failed and is tried again later. A peer that answered the handshake and then went quiet held one of the `max_parallel` dials, and a `max_peers` slot, for good.
- **A peer whose dial failed is dialled again.** It waited out its back-off and was then never dialled, by its retry or by discovery finding it again: the wait was never marked over. A failed dial is tried again after Node's delays: 5 s after the first failure, 15 s after the second and third (1 s, 5 s and 15 s for a peer that held a connection), where they waited 15 s after the first and 10 minutes after the second and third. As in Node, retries stop after the fourth failed attempt, and a peer that discovery finds again starts over; a retry that comes due while the swarm is full waits in the queue for room. A queued peer that has since connected, been banned or lost the last topic it was found on is no longer dialled.
- **A swarm releases the slot of a connection that is closed** ([GHSA-48wj-x5q3-ggfq](https://github.com/Rightbracket/peeroxide/security/advisories/GHSA-48wj-x5q3-ggfq)). A connection took one of the `max_peers` slots and kept it for the life of the swarm: slots were released only when a connection failed to be set up. After `max_peers` connections in all, reconnections included, a server ignored every new handshake and a client stopped dialling the peers it found, and a peer that disconnected could never connect again with the same key. Anyone could bring this about on purpose with `max_peers` key pairs. A connection now holds its slot until its stream closes, as Node's hyperswarm frees one on the stream's `close`: dropped and done delivering what was written to it, ended both ways, destroyed by either end, or given up on after its remote stopped answering, whichever part of the connection the application keeps (see `libudx`'s `UdxStreamHandle`). A connection closed with data the application has not read yet holds its slot until that data is read or the stream dropped, so that `memory_budget` still bounds what connections hold. A stream dropped with data not yet acknowledged holds the slot while it delivers it, up to 30 s past the last acknowledgement; destroying the stream (`conn.peer.stream.get_ref().handle().destroy()`), which drops what it had yet to send or be read, frees it at once. A connection that has been set up holds its slot until it is delivered to the application too, so connections waiting on a full channel stay within `max_peers`. When two swarms dial each other at once, the connection that loses the tie-break is now destroyed on both sides, as Node's hyperswarm destroys a duplicate (`ERR_DUPLICATE`): the one already delivered to the application was left open and no longer counted, so the swarm could hold one more connection than `max_peers` for as long as it lived. Destroying the replaced connection drops what it held for the application, as Node's does, so it is released at once; it counts against `max_peers` until then. A dialled connection the connection channel has no room for waits for room, its slot held, where it was dropped; one the channel can never take is destroyed, so that its remote lets go of it. The swarm goes on dialling the peers it has queued after keeping an existing connection. A slot is released only by the connection that took it, so dropping a connection that a newer one with the same peer replaced leaves the newer one's slot alone. A connection the server side accepted now also has a deadline to be set up: 20 s, past the time a stream's transport takes to give up on a lost packet, or 50 s through a blind relay, where opening and pairing at the relay have 15 s and the connection to the relay is destroyed if the connection does not come of it. Before, a peer that completed a handshake and then never opened the stream, or acknowledged the server's packets and sent nothing more, held its slot for good. Reported by Joachim Schiele (@qknight).


## [1.7.4](https://github.com/Rightbracket/peeroxide/compare/peeroxide-v1.7.3...peeroxide-v1.7.4) - 2026-11-02

### Fixed

- *(swarm)* let Node.js clients connect to a firewalled peeroxide server ([#31](https://github.com/Rightbracket/peeroxide/pull/31))

### Fixed

- Node.js Hyperswarm clients can now connect to a firewalled peeroxide server. Before, every attempt timed out (`passive holepunch timed out` here, `HOLEPUNCH_ABORTED` on the Node side). The server side of the handshake now matches Node hyperdht `lib/server.js` on three points:
  - **Duplicate PEER_HANDSHAKE.** A Node client sends one Noise message through up to two relays in parallel and acts on the first reply. Each copy now gets the same reply, cached by a hash of the Noise message for 20 s. Before, each copy got a fresh Noise responder, and the second replaced the first's holepunch session. The cache holds at most 1024 replies (oldest evicted first), expires them in insertion order and on a periodic sweep, and skips handshakes the server rejects (already connected, at `max_peers`, no UDX info), staging no passive holepunch for them when the swarm is full (and releasing one staged for an already-connected peer), so a flood of distinct handshakes cannot grow it or stall the swarm.
  - **Holepunch relays.** The reply's `holepunch.relays[].peer_address` is now our own address as each relay saw it (`HyperDhtHandle::current_relays()`). Before, it held the client's address, so the relay sent the client's PEER_HOLEPUNCH back to the client.
  - **Open or direct clients.** A client that says it is `FIREWALL_OPEN`, or that reached us without a relay, is now dialled by the server: its stream connects to the client's address, so the server sends the first packet and opens its own NAT mapping, as Node's `hs.onsocket(...)` does. A firewalled server still advertises `holepunch { id, relays }` to such a client, as Node does, so an open Node client waits for that dial instead of dialling the firewalled server itself. Before, the open client was given a passive holepunch it never performs.

## [1.7.3](https://github.com/Rightbracket/peeroxide/compare/peeroxide-v1.7.2...peeroxide-v1.7.3) - 2026-07-12

### Other

- full documentation audit (rustdoc + mdBook) ([#28](https://github.com/Rightbracket/peeroxide/pull/28))

## [1.7.2](https://github.com/Rightbracket/peeroxide/compare/peeroxide-v1.3.1...peeroxide-v1.7.2) - 2026-07-12

### Other

- NAT holepunch hardening + blind-relay server implementation ([#27](https://github.com/Rightbracket/peeroxide/pull/27))

### Fixed

- Fixed a cross-crate UDX stream-id collision in `swarm.rs`'s `create_server_relay_connection`: it reused a `local_stream_id` allocated from `peeroxide`'s own stream-id counter for the blind-relay data stream, but the control connection to the relay (established via `peeroxide-dht`'s `connect_to`) allocates from a separate counter — both starting at 1 independently, they could collide on the same socket and silently clobber the control channel's UDX demux registration. Now uses the new `peeroxide_dht::hyperdht::alloc_stream_id()` to allocate from the same counter `connect_to` uses.

## [1.3.0](https://github.com/Rightbracket/peeroxide/compare/peeroxide-v1.2.0...peeroxide-v1.3.0) - 2026-05-14

### Other

- peeroxide-cli 0.2.0: chat subsystem, init command, dd v2 tree protocol, progress UX ([#15](https://github.com/Rightbracket/peeroxide/pull/15))

### Changed

- Bumped `peeroxide-dht` dependency from 1.2.0 to 1.3.0. This update adds new public wire-byte counter accessors to `HyperDhtHandle` and `DhtHandle`. See `peeroxide-dht/CHANGELOG.md` for the full list of new additive symbols.

## [1.2.0](https://github.com/Rightbracket/peeroxide/compare/peeroxide-v1.1.0...peeroxide-v1.2.0) - 2026-04-30

### Added

- `SwarmHandle::dht()` — exposes the underlying `HyperDhtHandle` for low-level DHT operations such as mutable/immutable record storage and manual peer lookup.
- `SwarmHandle::key_pair()` — exposes the Ed25519 key pair identifying this swarm node, for use with DHT mutable records or other identity operations.
- Re-exported `HyperDhtHandle`, `MutablePutResult`, `MutableGetResult`, and `ImmutablePutResult` from the `peeroxide` crate root, so callers no longer need to depend on `peeroxide-dht` directly for common DHT storage types.

### Changed

- Swarm nodes now self-announce under `hash(publicKey)` during each discovery refresh. This populates `ForwardEntry` records on the nodes closest to the peer's public key, enabling `PEER_HANDSHAKE` routing to work correctly — matching the behaviour of the Node.js reference implementation.
- Server registrations are now cleaned up properly on `leave()` (when the last server topic is left), on `destroy()`, and when the swarm handle is dropped. Previously, `ForwardEntry` records for the local server could persist in the router until TTL expiry.
- Incoming server connections now reuse the DHT's bound listen socket for the UDX stream, rather than creating a new socket. This ensures streams arrive on the same port that remote peers have on record, fixing connection establishment in NAT environments.
- Handshake replies no longer echo the client's address back in `peer_address`; the field is now correctly set to `None` in the reply, matching the wire protocol.

## [1.1.0](https://github.com/Rightbracket/peeroxide/compare/peeroxide-v1.0.1...peeroxide-v1.1.0) - 2026-04-28

### Other

- Add #[non_exhaustive] to public structs and enums ([#10](https://github.com/Rightbracket/peeroxide/pull/10))

## [1.0.1](https://github.com/Rightbracket/peeroxide/compare/peeroxide-v1.0.0...peeroxide-v1.0.1) - 2026-04-26

### Other

- Add doc comments to all public API items and enforce deny(missing_docs) ([#2](https://github.com/Rightbracket/peeroxide/pull/2))

## [1.0.0] - 2025-04-25

Initial release. Pure Rust implementation of the Hyperswarm P2P networking
stack, wire-compatible with the existing Node.js network.

### Added

- Topic-based peer discovery and connection management (Hyperswarm port)
- `SwarmConfig` with configurable max peers, firewall callback, backoff, and jitter
- `spawn()` returns `(JoinHandle, SwarmHandle, Receiver<SwarmConnection>)`
- `SwarmHandle`: `join()`, `leave()`, `status()`, `destroy()`
- Connection deduplication by remote public key
- Peer state machine with priority scoring and exponential retry backoff
- `SwarmConfig::with_public_bootstrap()` for connecting to the live HyperDHT network
- `discovery_key()` helper for topic hashing

### Tested

- 24 unit tests passing
- 3 integration tests passing
- All tests verified against Node.js Hyperswarm reference behaviour

### Dependencies

- `peeroxide-dht` — HyperDHT implementation
- `libudx` — reliable UDP transport
- `tokio` — async runtime
- `tracing`, `thiserror` — logging and error handling
- `rand` — ephemeral keypair generation

### Compatibility

- Wire-compatible with Node.js Hyperswarm
- Rust edition 2024, MSRV 1.85
- Dual-licensed: MIT OR Apache-2.0

[1.0.0]: https://github.com/Rightbracket/peeroxide/releases/tag/v1.0.0

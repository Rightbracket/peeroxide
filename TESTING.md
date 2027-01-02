# Peeroxide Testing

## Prerequisites

| Tool      | Min Version | Purpose                          |
|-----------|-------------|----------------------------------|
| Rust      | 1.85        | Workspace builds (edition 2024)  |
| Node.js   | 20+         | Golden fixture generation, live interop peers |
| npm       | 9+          | Install Node.js test dependencies |
| Docker    | 20+         | NAT simulation tests (hole-punching) |

### First-time setup

```bash
# Install Node.js test dependencies
npm ci --prefix tests/node
```

## Quick Reference

```bash
# Run all library unit tests (about 700: libudx, peeroxide-dht, peeroxide)
cargo test --workspace --lib

# Run all golden fixture tests (no Node.js runtime needed)
cargo test --workspace --test '*golden*'

# Run all live interop tests (requires Node.js)
cargo test --workspace --test '*interop*' -- --exclude '*golden*'

# Run everything
cargo test --workspace

# Live public-network gate (requires internet; ignored by default).
# This and `cargo test --workspace` are the two suites that must pass (see CONTRIBUTING.md)
cargo test -p peeroxide-cli --test live_commands -- --ignored

# Further live network tests for the DHT layer
cargo test -p peeroxide-dht --test live_bootstrap -- --ignored
cargo test -p peeroxide-dht --test live_announce_lookup -- --ignored

# Clippy (must pass clean)
cargo clippy --workspace --all-targets -- -D warnings
```

## Receive Benchmark

`.github/workflows/bench.yml` compares the receive path of two revisions of `libudx` on Linux, macOS and Windows. It runs on demand from the Actions tab (`workflow_dispatch`, with the two revisions as inputs), or on a pull request once the `benchmark` label is added to it, comparing the pull request with its base. Each job writes a table to the run's summary and uploads the raw results.

To run it locally, build `libudx/examples/rxbench.rs` from both revisions (copy the example into the older one if it predates it), then:

```bash
python3 .github/scripts/rxbench.py <base rxbench binary> <head rxbench binary> --runs 10
```

Over loopback the sender mostly sets the pace, so the receiver's processor time per megabyte is the better measure of what receiving costs.

## Other Measurement Tools

| Tool | What it measures |
|---|---|
| `cargo run --release -p libudx --example transfer -- recv\|send ...` | Throughput of one `libudx` stream between two programs; either end can be a Node.js `udx-native` program |
| `cargo run --release -p peeroxide-dht --example secret_transfer -- recv\|send ...` | Throughput of a `SecretStream` over UDX, as a DHT connection carries; the receiver takes a read buffer limit |
| `cargo run --release -p libudx --example pathbench -- recv\|send ...` | Bytes received over time, for charting how round trip, jitter and loss shape throughput |
| `python3 .github/scripts/pathsweep.py` | Runs `pathbench` (or `.github/scripts/pathbench.js` for `udx-native`) across emulated paths (netem) and writes a CSV. Needs Linux and root; elsewhere use `.github/scripts/pathsweep.Dockerfile` |

Each example's `//!` header documents its arguments; `pathsweep.py`'s docstring documents its options and the container invocation.

## Platforms

CI (`.github/workflows/ci.yml`) runs `cargo test --workspace` and clippy on Linux, macOS and Windows; Windows runs with `--no-fail-fast`. Some transport code is compiled only on some systems, so a change can pass on one and fail on another. Chat tests isolate their state with `PEEROXIDE_HOME` (Windows ignores `HOME`); use the `.chat_home(dir)` helper in `peeroxide-cli/tests/chat_integration.rs` for new ones.

## Gate Scripts

Each test suite has a canonical gate script under `tests/`.
These scripts regenerate fixtures, run all tests for that suite, and exit
non-zero on any failure.

```bash
bash tests/run_compact_encoding.sh
bash tests/run_libudx.sh
bash tests/run_dht_rpc.sh
bash tests/run_hyperdht.sh
bash tests/run_encrypted_connections.sh
bash tests/run_hole_punching.sh
bash tests/run_relay.sh
bash tests/run_hyperswarm.sh
```

## Test Suites

### Foundation (compact-encoding)

| Suite | Command | Type | Count |
|-------|---------|------|-------|
| Unit tests | `cargo test -p peeroxide-dht --lib compact_encoding` | Unit | 52 |
| Golden fixtures | `cargo test -p peeroxide-dht --test golden_interop` | Golden | 24 |

**Fixtures**: `tests/interop/golden-fixtures.json`
**Generator**: `node tests/node/generate-golden.js`

Passing result: all 24 golden tests pass, byte-identical encoding/decoding against Node.js `compact-encoding`.

### libudx

| Suite | Command | Type | Count |
|-------|---------|------|-------|
| Unit tests | `cargo test -p libudx --lib` | Unit | 233 |
| Live interop | `cargo test -p libudx --test udx_interop` | Live | 1 |

**Node helper**: `tests/node/udx-echo-server.js` (spawned automatically by test)

Passing result: Rust UDX stream sends data to a Node.js `udx-native` echo server and receives it back identically. Bidirectional.

### DHT-RPC

| Suite | Command | Type | Count |
|-------|---------|------|-------|
| Unit tests | `cargo test -p peeroxide-dht --lib` (rpc/messages/etc) | Unit | ~40 |
| Golden fixtures | `cargo test -p peeroxide-dht --test dht_golden_interop` | Golden | 3 |
| Live interop | `cargo test -p peeroxide-dht --test dht_interop` | Live | 1 |

**Fixtures**: `tests/interop/dht-rpc-fixtures.json`
**Generator**: `node tests/node/generate-dht-golden.js`
**Node helper**: `tests/node/dht-rpc-server.js` (spawned automatically)

Passing result: wire encoding matches Node.js `dht-rpc`, Rust node bootstraps against a JS node and successfully pings it.

### HyperDHT Operations

| Suite | Command | Type | Count |
|-------|---------|------|-------|
| Golden fixtures | `cargo test -p peeroxide-dht --test hyperdht_golden_interop` | Golden | 7 |
| Live interop | `cargo test -p peeroxide-dht --test hyperdht_interop` | Live | 1 |
| Wildcard first node | `cargo test -p peeroxide-dht --test wildcard_bootstrap` | Integration | 6 |
| Bootstrap fallback | `cargo test -p peeroxide-dht --test bootstrap_fallback` | Integration | 1 |
| Stalled stream setup | `cargo test -p peeroxide-dht --test stalled_stream_setup` | Integration | 1 |
| Handshake resend | `cargo test -p peeroxide-dht --test handshake_retry` | Live | 2 |

**Fixtures**: `tests/interop/hyperdht-fixtures.json`
**Generator**: `node tests/node/generate-hyperdht-golden.js`
**Node helpers**: `tests/node/hyperdht-peer.js`, `tests/node/hyperdht-unanswering-server.js` (spawned automatically)

Passing result: HyperDHT message encoding matches Node.js `hyperdht`, cross-language announce/lookup discovers peers.

- `wildcard_bootstrap`: the first persistent node of a DHT, bound to a wildcard host with nothing to bootstrap from, can't learn its node id alone (#55). Covers `public_host`, learning the id from later replies, and rejecting an invalid public host.
- `bootstrap_fallback`: a node that reached no bootstrap node at start fills its routing table once one is reachable, as Node's `Query._open` does (#56).
- `stalled_stream_setup`: a connect to a peer that answers the handshake but never completes the stream setup fails within the 20 s setup deadline.
- `handshake_retry`: a dial to a Node.js `hyperdht` server that leaves the first handshake it reads unanswered, as a server shedding load does, sends the same handshake again within 3 s (Node's client waits 1 s), and connects; once straight to the server with `connect_to`, and once through a testnet node holding the server's announce with `connect`.

### Encrypted Connections

| Suite | Command | Type | Count |
|-------|---------|------|-------|
| Unit tests | `cargo test -p peeroxide-dht --lib noise secretstream secret_stream` | Unit | 47 |
| Golden fixtures | `cargo test -p peeroxide-dht --test noise_golden_interop` | Golden | 5 |
| Live interop | `cargo test -p peeroxide-dht --test secret_stream_interop` | Live | 1 |

**Fixtures**: `tests/interop/noise-fixtures.json`
**Generator**: `node tests/node/generate-noise-golden.js`
**Node helper**: `tests/node/secret-stream-server.js` (spawned automatically by live interop test)

Passing result: Ed25519 DH, Noise XX handshake, and secretstream encryption/decryption all produce byte-identical output to Node.js `noise-handshake` + `sodium-secretstream`. Live interop confirms Rust initiator can establish encrypted bidirectional communication with Node.js `@hyperswarm/secret-stream` responder.

### Hole-Punching

| Suite | Command | Type | Count |
|-------|---------|------|-------|
| Unit tests (nat) | `cargo test -p peeroxide-dht --lib nat` | Unit | 23 |
| Unit tests (socket_pool) | `cargo test -p peeroxide-dht --lib socket_pool` | Unit | 8 |
| Unit tests (router) | `cargo test -p peeroxide-dht --lib router` | Unit | 27 |
| Unit tests (holepuncher) | `cargo test -p peeroxide-dht --lib holepuncher` | Unit | 23 |
| Unit tests (noise_wrap) | `cargo test -p peeroxide-dht --lib noise_wrap` | Unit | 6 |
| Unit tests (secure_payload) | `cargo test -p peeroxide-dht --lib secure_payload` | Unit | 11 |
| Unit tests (run_server handshake state) | `cargo test -p peeroxide-dht --lib server_session` | Unit | 31 |
| Unit tests (dial's final round) | `cargo test -p peeroxide-dht --lib dial_final_reply` | Unit | 14 |
| Golden fixtures (IK) | `cargo test -p peeroxide-dht --test noise_ik_golden_interop` | Golden | 3 |
| Golden fixtures (secure_payload) | `cargo test -p peeroxide-dht --test secure_payload_golden_interop` | Golden | 3 |
| Integration (2-node handshake) | `cargo test -p peeroxide-dht --test hyperdht_connect_interop` | Live | 1 |
| Integration (`run_server` through a relay) | `cargo test -p peeroxide-dht --test run_server_relayed` | Live | 7 |
| Docker NAT simulation | `bash tests/docker/run-nat-test.sh` | Docker | (manual) |

**Fixtures**: `tests/interop/noise-ik-fixtures.json`, `tests/interop/secure-payload-fixtures.json`
**Generator**: `node tests/node/generate-noise-ik-golden.js` (secure-payload fixtures are pre-generated)

Passing result: Noise IK handshake, NoiseWrap, holepunch secret derivation, and secure payload encrypt/decrypt all produce byte-identical output to Node.js. Two Rust HyperDHT nodes complete a full Noise IK handshake via PEER_HANDSHAKE command, and a client completes one with `run_server` through a relay node, a Rust one and a Node.js one, whose answer to the client's holepunch round reaches it back through the relay. A handshake or round `run_server` has no answer for, sent directly or by a relay, one a server drops unanswered, and a request the node's router drops, such as one with no value or one that does not decode, get no response at all, as from Node's router, while a client's handshake for a target the node has no route to is answered with closer nodes; once nothing reads a node's server events, a direct handshake for its server is answered with closer nodes, while one with no noise or naming a relay, and a relayed handshake or round, get no response. `run_server` holds a handshake's state for 10 s and at most 1024 handshakes at once, the oldest dropped first, answers a copy of a held handshake's client message, resent or through another relay or straight to it, with the first reply in the mode for the way it came, holding no handshake for the copy, and answers a PEER_HOLEPUNCH round only for a held handshake, named by the id its reply gave, and only within its window, a puncher's staging included. A handshake's rounds share one puncher, at most 32 are open at once, punches that outlive their handshake included, and when all are open a new handshake's round closes the puncher staged longest ago that is not punching; punchers are staged beside the loop that answers requests, so a client whose puncher is staged has its punching round answered though more new handshakes' first rounds than can be staged at once came before it, and a puncher staged while requests wait to be read is given to its handshake before they are all read; at most 1024 rounds wait for their punchers and one past that is answered at once with no reply; a handshake, or a round for a handshake with no puncher yet, read while 1024 or more requests wait behind it gets no reply, and a round for a handshake that has its puncher is still answered until 4096 wait behind it, past which every request gets no reply; a randomized punch refused while another holds the node's slot, or until 20 s after the last ended, is answered `ERROR_TRY_LATER`, which reaches a client through a relay; at most 4 punches run at once for any one host, counting both the host that sent a punch's round and the client host it names, a round past that is answered `ERROR_TRY_LATER`, even when every open puncher is punching, and as a handshake's first round it closes no other client's staged puncher, and a host punches again once its punches end; once a punch has ended or could not start, its handshake gets no answer. Against a loopback server that answers its probe rounds, a dial punches only when the reply to its final round decodes, decrypts, carries no error, says the server is punching and gives an address to punch at; it ends at once, sending no probe and leaving the node's randomized-punch slot free, when that reply carries no value, does not decrypt, says the server is not punching or gives no address. A dial whose own NAT and the server's both give each destination a new port (random-class) ends on the server's first probe reply, even one that lists no address, giving up as Node's `HOLEPUNCH_DOUBLE_RANDOMIZED_NATS` does: it sends no more probe rounds, never asks the server to punch, tells it the holepunch is aborted and leaves the slot free; a final reply that first makes the pair random-class ends the dial the same way, freeing the slot it reserved with no interval; a dial whose own NAT is random-class and the server's consistent still punches, from birthday sockets. Each probe reply gives the dial's NAT sampler the dialing node's own address as the relay saw it (the reply's `to`), as Node's `probeRound` does: when two DHT nodes and the relay all see the dialing node at one public address, a dial sends one probe round with its NAT unknown, then its punching round saying it is consistent. A dial whose probe rounds end with the server's firewall still unknown, or with its own NAT unclassified because no node answered its NAT sampling, ends after those rounds, as Node's `HOLEPUNCH_PROBE_TIMEOUT` does: it never asks the server to punch and tells it the holepunch is aborted. NAT simulation tests require Docker with Linux containers.

### Relay

| Suite | Command | Type | Count |
|-------|---------|------|-------|
| Unit tests (protomux) | `cargo test -p peeroxide-dht --lib protomux` | Unit | 46 |
| Unit tests (blind_relay) | `cargo test -p peeroxide-dht --lib blind_relay` | Unit | 34 |
| Unit tests (establish_stream)| `cargo test -p peeroxide-dht --lib establish_stream` | Unit | 3 |
| Golden fixtures (protomux) | `cargo test -p peeroxide-dht --test protomux_golden_interop` | Golden | 7 |
| Golden fixtures (blind-relay)| `cargo test -p peeroxide-dht --test blind_relay_golden_interop`| Golden | 3 |
| Live interop (protomux) | `cargo test -p peeroxide-dht --test protomux_interop` | Live | 1 |

**Fixtures**: `tests/interop/protomux-fixtures.json`, `tests/interop/blind-relay-fixtures.json`
**Generator**: `node tests/node/generate-protomux-golden.js`, `node tests/node/generate-blind-relay-golden.js`
**Node helper**: `tests/node/protomux-interop-peer.js` (spawned automatically)

Passing result: Protomux framing and blind-relay control messages are byte-identical to Node.js. Protomux actor correctly handles channel multiplexing, pairing, and unpairing. Live interop confirms Rust and Node.js can multiplex data over a SecretStream using Protomux. A channel whose app leaves more than its budget (32 MiB by default, `MuxOptions::channel_budget`) unread is closed alone, over a split stream and an unsplit one, while another channel keeps working; an app that reads keeps its channel.

### Hyperswarm

| Suite | Command | Type | Count |
|-------|---------|------|-------|
| Unit tests (peeroxide) | `cargo test -p peeroxide --lib` | Unit | 53 |
| Live interop | `cargo test -p peeroxide --test hyperswarm_interop` | Live | 4 |
| Server handshake | `cargo test -p peeroxide --test server_handshake_dedup` | Integration | 6 |
| Inbound slots | `cargo test -p peeroxide --test inbound_slots` | Integration | 15 |
| Staging off the loop | `cargo test -p peeroxide --test staging_off_loop` | Integration | 9 |
| Connection dedup | `cargo test -p peeroxide --test dedup` | Integration | 1 |
| Peer cap | `cargo test -p peeroxide --test max_peers` | Integration | 8 |
| Join by key | `cargo test -p peeroxide --test join_peer` | Integration | 1 |
| Dial retry | `cargo test -p peeroxide --test retry` | Integration | 1 |
| Discovery retry | `cargo test -p peeroxide --test discovery_retry` | Integration | 2 |
| Impostor announce | `cargo test -p peeroxide --test impostor_announce` | Integration | 2 |

**Node helper**: `tests/node/hyperswarm-server.js` (spawned automatically by live interop test). Flags: `--remote-client` (the Node client skips the same-host LAN shortcut and reports `FIREWALL_UNKNOWN`, as a client behind a NAT on another network would; one more DHT node is started so it can classify its NAT) `--open-client` (the Node client's DHT node is reachable, like a peer with a public address, but ephemeral, so it reaches the server through relays) and `--direct-client` (persistent, reporting `FIREWALL_UNKNOWN` and skipping the LAN shortcut: on this small testnet it stores the server's announce and sends its handshake straight to the server; through a relay it would have to holepunch). A `stats` command returns the Node DHT's punch counters (`punches.open` / `consistent` / `random`), which the tests use to check which side dialled.

Passing result:
- `hyperswarm_cross_language_connect`: Rust Hyperswarm client connects to a Node.js `hyperswarm` server over the DHT. Full flow: DHT bootstrap → topic announce/lookup → PEER_HANDSHAKE → skip-holepunching (same-host) → UDX stream → SecretStream encrypted channel → receive "hello from node". Verifies end-to-end interoperability of the complete Hyperswarm stack.
- `hyperswarm_node_client_holepunches_to_rust_server`: a firewalled Node.js client connects to a firewalled Rust server. The test first waits for the server to classify itself as firewalled (`CONSISTENT`/`RANDOM`). The client sends one PEER_HANDSHAKE through two relays in parallel, then holepunches through the relays the server advertised (Node's punch counters confirm a holepunch and no direct dial); data flows both ways.
- `hyperswarm_open_node_client_connects_to_rust_server`: a reachable Node.js client reaches the firewalled Rust server through relays, sees an advertised holepunch, and waits for the server to dial it, as a Node server would. Node's punch counters confirm the client neither dialled nor holepunched; on loopback a client dial would also succeed, so this is what shows the server dialled.
- `hyperswarm_direct_node_client_connects_to_rust_server`: a persistent Node.js client that reports `FIREWALL_UNKNOWN` and skips the LAN shortcut sends its handshake straight to the Rust server (no relay); both sides dial and data flows both ways. Node's punch counters confirm no holepunch, which a relayed attempt would have needed.
- `server_handshake_dedup::duplicate_peer_handshake_gets_the_same_reply`: a Rust client sends the same PEER_HANDSHAKE twice straight to a swarm server and gets byte-identical replies.
- `server_handshake_dedup::duplicate_through_two_relays_keeps_the_staged_holepunch`: the same PEER_HANDSHAKE reaches a firewalled swarm server through two of its relays. Both copies get the same reply, and a PEER_HOLEPUNCH for the first reply's id is still answered, so the second copy did not replace the staged holepunch session.
- `server_handshake_dedup::handshake_at_max_peers_is_not_cached_or_staged`: a firewalled server with `max_peers = 0` answers each relayed copy with a fresh reply (nothing cached) and stages no holepunch.
- `server_handshake_dedup::handshake_from_connected_peer_releases_its_staged_holepunch`: a new relayed handshake from an already-connected peer is staged (the server only learns the peer's key from Noise), then released: its reply is not cached and a PEER_HOLEPUNCH for its id gets no answer.
- `server_handshake_dedup::swarm_server_answers_try_later_while_the_nodes_slot_is_taken`: through a real relay, a firewalled swarm server answers a punching round from a random-class client with `ERROR_TRY_LATER` while another punch holds its node's one randomized-punch slot, and admits the round once that punch is dropped.
- `swarm::tests` (unit): a swarm forgets a peer found on a topic after its fourth failed dial, the topic still joined, and keeps it while it waits for each retry before that, as Node's hyperswarm (`shouldGC` leaves topics out); leaving a topic takes the peers found only on it out of the dial queue, their retries and the swarm's peers, and keeps a peer also on another topic or joined by hand. Each drives the swarm's own handlers with real dials that fail.
- `dedup`: two swarms that dial each other at once end up with one live connection; the duplicate is destroyed on both sides, as Node's hyperswarm does (`ERR_DUPLICATE`).
- `staging_off_loop`: a firewalled swarm server stages each client's passive puncher (socket bound, NAT sampled with DHT pings) in a task, at most 16 at once, with up to 256 handshakes waiting their turn in order and any past that refused without a reply. The testnet's sampling nodes are stopped once the server has its relays, so each staging lasts about 1 s, the DHT's own deadline for a ping sent through its socket. While a burst of handshakes is staging, a swarm command and a holepunch round of an earlier client are answered in well under a staging (`the_server_serves_while_a_burst_of_handshakes_is_staged`); a copy of a handshake sent through the second relay while the first is staging gets the same Noise reply and the session it names answers a round (`a_copy_of_a_handshake_being_staged_gets_the_same_reply`); and a handshake past the places and the queue is answered at once with no reply while those before it still wait, read off the reply channels of handshakes handed to the swarm's event queue directly (`a_handshake_past_the_queue_is_answered_at_once_with_no_reply`); and with 4,106 events sent before the swarm's first await, the first 10 are dropped unread, the next 3,072 refused unread and the last 1,024 handled (`unread_events_are_refused_from_1024_and_dropped_from_4096`); a staging that is running is not closed by the handshakes after it, which wait, and that close no more than half of the punchers just staged for the clients answered before them (`a_staging_that_is_running_is_not_closed_by_the_handshakes_after_it`), but is closed, the oldest first, when a client admitted on a full server needs its place (`a_client_admitted_on_a_full_server_closes_the_oldest_staging`). A dial of a peer joined by its key waits while a staging holds the last slot and starts when the staging ends with no connection (`a_dial_waits_for_a_running_staging_and_goes_ahead_when_it_ends_with_no_connection`), and the handshakes that waited are staged in their turn and answered. With no puncher staged, handshakes queued behind stagings close setups that stalled for room and are staged (`stalled_setups_do_not_keep_queued_handshakes_from_a_place`), and a dial waiting for a slot takes one a staging frees before a handshake queued behind it does (`a_waiting_dial_takes_a_freed_slot_before_a_queued_handshake`). The unit tests `staging_lane_*` cover the lane's bounds, order and expiry, and `server_events_are_shed_in_two_tiers_by_backlog` the two thresholds of the shedding of unread requests.
- `inbound_slots`: a firewalled swarm server at `max_peers` admits a new client by closing the accepted attempt made longest ago whose peer has not connected. A staged puncher that is not yet punching is closed before a connection being set up (`a_staged_puncher_is_closed_before_a_connection_being_set_up`, `staged_handshakes_do_not_keep_a_new_client_out`), and of the connections being set up the oldest is closed and its client's stream destroyed (`the_oldest_connection_being_set_up_is_closed_and_destroyed_for_its_client`, `connections_being_set_up_do_not_keep_a_new_client_out`). A running punch is never closed, and a handshake that finds every slot punching is offered no puncher (`running_punches_are_not_closed_to_make_room`). One host runs at most 4 punches, and a fifth punching round gets `ERROR_TRY_LATER` (`one_host_runs_a_share_of_the_punches`). A handshake whose UDX id does not fit, or that finds no room, closes no attempt and starts no connection (`a_handshake_that_cannot_be_staged_closes_no_attempt`, `a_handshake_refused_for_room_starts_no_connection`). A handshake that stages no puncher from a peer already connected closes no attempt (`an_already_connected_peer_closes_no_attempt`), and on such a path a peer the swarm is dialling is accepted on its last slot (`a_peer_the_swarm_is_dialling_is_accepted_on_its_last_slot`), and a peer waiting for a slot is dialled while clients keep arriving (`a_waiting_dial_is_not_starved_by_arriving_clients`). On a handshake that stages no puncher, a queued peer that connects in while its handshake makes room is not dialled as well (`a_queued_peer_that_connects_in_is_not_dialled_as_well`). Destroying the swarm stops the connections it is still setting up, as Node's hyperdht does when its server closes: a client's stream is destroyed at once, not when its setup gives up (`destroying_the_swarm_closes_a_connection_being_set_up_for_its_client`), and a setup pairing through a blind relay lets go of the relay's pairing and session (`destroying_the_swarm_lets_go_of_a_relay_it_is_pairing_through`). A peer found on a topic while its own staged holepunch holds the last slot is dialled at once, while that holepunch is still staged (`a_found_peer_whose_own_punch_holds_the_last_slot_is_dialled`).
- `max_peers`: a swarm never holds more connections than `max_peers`, however many peers it dials at once, so a `memory_budget` shared out over `max_peers` holds. A peer found on a topic while every slot is taken waits in the dial queue and is dialled once a slot frees, as Node's hyperswarm queues every peer it finds (`a_peer_found_while_every_slot_is_taken_is_dialled_once_one_frees`).
- `join_peer`: a peer joined by its key is connected to without a topic, and reconnected when the connection closes.
- `retry`: a peer whose dial failed is dialled again once its backoff is over.
- `discovery_retry`: a swarm that joins a topic while no DHT node is reachable is announced and found within seconds of one becoming reachable, not at the next 10-minute refresh (#56).
- `impostor_announce`: only the holder of a key may take or drop the DHT's handshake routing and peer record for that key's target; another key announcing or unannouncing under it must not make the server unreachable (#69).
- `server_handshake_dedup::rust_client_connects_directly_to_firewalled_server`: a Rust client sends its handshake straight to a firewalled swarm server; the server dials it and data flows both ways (guards Rust to Rust direct connections against the server-side dial).

### Live Network Validation

| Suite | Command | Type | Count |
|-------|---------|------|-------|
| CLI live commands (gate) | `cargo test -p peeroxide-cli --test live_commands -- --ignored` | Live | 6 |
| Live bootstrap | `cargo test -p peeroxide-dht --test live_bootstrap -- --ignored` | Live | 1 |
| Live announce/lookup | `cargo test -p peeroxide-dht --test live_announce_lookup -- --ignored` | Live | 2 |

`test_live_cp_send_recv_no_lan` runs `cp send` and `cp recv` on one host with the LAN shortcut off, so they must connect through a holepunch over the public DHT, and passes when the file arrives intact. Both peers share the host's NAT. On a network whose NAT gives each destination a new port, as some VPN exits do, no holepunch can join them, Node's included; there the test passes when each punch is given up at once, by the receiver as Node's `hyperdht` does or by the sender first, never waiting out a punch deadline, and the receiver ends on its own timeout; it then prints a note that no holepunch was proven. It takes that branch only when the relays report the sender at more than one port. `peeroxide ping` shows which kind of NAT a network has, and the Docker NAT simulation proves a holepunch between two separate NATs on any network.

**Node helper**: `tests/node/hyperdht-live-peer.js` (spawned by cross-language test)

### Cross-Machine Connection (Manual Examples)

| Tool | Command | Description |
|------|---------|-------------|
| Relay soak | `RUST_LOG=info cargo run --example relay_soak -p peeroxide-dht` | Long-running DHT node logging relay traffic |
| Rust announce | `cargo run --example swarm_announce -p peeroxide [-- <topic>]` | Announce + echo server |
| Rust join | `cargo run --example swarm_join -p peeroxide -- <topic> [msg]` | Join + send + receive echo |
| Node announce | `node tests/node/hyperswarm-announce.js [topic]` | Node.js announce counterpart |
| Node join | `node tests/node/hyperswarm-join.js <topic> [msg]` | Node.js join counterpart |

**Cross-machine test procedure:**
1. Machine A: `cargo run --example swarm_announce -p peeroxide` — note the printed topic hex
2. Machine B: `cargo run --example swarm_join -p peeroxide -- <topic>` — should connect and echo
3. Or use Node.js on either side for cross-language testing

### UDX Relay + Encrypted Relay Tests

| Suite | Command | Type | Count |
|-------|---------|------|-------|
| UDX relay bidirectional | `cargo test -p libudx --test stream_relay` | Integration | 1 |
| Encrypted relay (same-host) | `cargo test -p peeroxide-dht --test relay_encrypted` | Integration | 1 |

**UDX relay test** (`stream_relay`): Creates 4 streams on one UdxRuntime. Two relay streams forward packets between two peer streams using `UdxStream::relay_to()`. Verifies bidirectional data flow through the relay.

**Encrypted relay test** (`relay_encrypted`): Full end-to-end proof of the blind-relay mechanism on a single machine:
1. Noise IK handshake in-memory → derive session keys
2. UDX relay on localhost (3 separate UdxRuntimes: relay, peer_a, peer_b)
3. `SecretStream::from_session()` wraps relayed UDX streams with the Noise session keys
4. Bidirectional encrypted messages + 10-message burst test
5. Proves the relay never sees plaintext (blind relay principle)

This is the exact mechanism used by Hyperswarm's blind-relay in production — `udx_stream_relay_to()` for kernel-level packet forwarding + SecretStream for end-to-end encryption.

### libudx Native Rust Rewrite

Pure Rust UDX protocol implementation replacing C FFI bindings. All tests now run against the native backend (no feature flags needed).

| Suite | Command | Type | Count |
|-------|---------|------|-------|
| Wire format | `cargo test -p libudx --test wire_format` | Unit | 8 |
| Socket | `cargo test -p libudx --test socket` | Unit | 5 |
| Stream lifecycle | `cargo test -p libudx --test stream_lifecycle` | Integration | 23 |
| Stream interop | `cargo test -p libudx --test stream_interop` | Live | 3 |
| Async stream | `cargo test -p libudx --test async_stream` | Integration | 7 |
| Multiplexing | `cargo test -p libudx --test multiplexing` | Integration | 4 |
| Relay | `cargo test -p libudx --test relay` | Integration | 5 |
| Throughput | `cargo test -p libudx --test throughput` | Performance | 3 |
| Error cases | `cargo test -p libudx --test errors` | Unit | 8 |
| Wire compatibility | `cargo test -p libudx --test wire_compat` | Live | 6 |
| UDX relay bidir | `cargo test -p libudx --test stream_relay` | Integration | 1 |
| UDX interop | `cargo test -p libudx --test udx_interop` | Live | 1 |
| Firewall hook | `cargo test -p libudx --test firewall_hook` | Integration | 16 |
| MTU probing | `cargo test -p libudx --test mtu_probing` | Integration | 5 |
| Network simulation | `cargo test -p libudx --test network_sim` | Integration | 15 |

**Total**: 343 tests (233 unit + 110 integration)

**Shared utilities**: `libudx/tests/common/mod.rs` — `create_runtime()`, `create_bound_socket()`, `create_connected_pair()`, `random_payload()`, `verify_payload()`, `with_timeout()`

**Node.js helpers**:
- `tests/node/udx-echo-server.js` — single-stream echo server
- `tests/node/udx-echo-server-multi.js` — multi-stream echo server
- `tests/node/udx-wire-capture.js` — raw UDP packet capture
- `tests/node/udx-large-transfer.js` — large transfer helper (echo, receive_and_hash, send_and_receive modes)

**Wire format reference**: `libudx/tests/fixtures/wire-format-reference.json` — captured DATA + END packets from Node.js udx-native

**Encrypted stream coverage**: The planned `async_stream_with_secret_stream` and `relay_with_encrypted_stream` tests were not implemented in the libudx crate because SecretStream lives in peeroxide-dht and cannot be a dev-dependency of libudx (circular dependency). Equivalent coverage exists in:
- `peeroxide-dht/tests/relay_encrypted.rs` — SecretStream over UDX relay (bidirectional encrypted messages + 10-message burst)
- `peeroxide-dht/tests/secret_stream_interop.rs` — SecretStream with Node.js over TCP (same AsyncRead/AsyncWrite interface)

**Sub-milestones**:
- Regression test suite against FFI baseline
- Wire format + UDP socket (native)
- Runtime + Stream + AsyncStream foundation
- Reliability (ACK, retransmit, SACK, RTO)
- BBR congestion control
- MTU constants + relay forwarding
- Error handling + cross-language verification
- Remove FFI, native-only backend

Passing result: all libudx tests pass against the pure Rust native UDX implementation. Wire compatibility verified against Node.js `udx-native` via 6 wire-compat tests + 4 interop tests.

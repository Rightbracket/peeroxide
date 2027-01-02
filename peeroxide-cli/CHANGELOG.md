# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.3.7](https://github.com/Rightbracket/peeroxide/compare/peeroxide-cli-v0.3.6...peeroxide-cli-v0.3.7) - 2027-01-02

### Fixed

- *(cli)* let dd get recover a chunk that fails late
- *(dht)* give up a dial between two random-class NATs, as Node does
- *(cli)* let each cp recv lookup for the sender run to its end
- *(dht)* commit announce and puts at once, as Node does, and fail when no node stored
- *(deps)* update curve25519-dalek and serde_json for RustSec advisories

### Other

- *(cli)* stop the dd get JSON test timing out under full workspace runs
- *(cli)* give the live dd round trip its own put and get limits

### Fixed

- **`cp recv` no longer misses a sender whose lookup takes more than 5 seconds.** While it waited for a sender, `cp recv` left the topic and joined it again every 5 seconds, and the swarm connects to what a lookup found only once the lookup ends, so a lookup still running at 5 seconds was thrown away with what it found. On the public DHT a lookup takes about 4 to 8 seconds: 10 of 24 timed lookups took longer than 5, and when every lookup in a row did, the receiver gave up with `sender not found within <N>s timeout` although the sender was announced. `cp recv` now lets each lookup finish, and starts the next once it has ended and at least 5 seconds have passed since it began.
- **`dd put` publishes each chunk faster, and counts a chunk no node stored as a failed put.** It stored data chunks with the library's `immutable_put`, and index chunks and every chunk of a `--v1` put with `mutable_put`; both queried with an automatic commit and wrote to the closest nodes one at a time. On the public DHT a 1 MB `dd put` took 347 s to print its pickup key before, and 101 s after; the `dd get` that failed after 489 s with 609,778 of 1,048,576 bytes finished in 222 s with every byte. The library's put now returns an error when no node stored a value, so `dd put` counts a chunk that no node took as a degraded put, which narrows its publishing concurrency, where it counted it as stored before. `dd put --v1` stops at the first `mutable_put` no node stored: it now exits 1 with `publish failed: mutable_put failed: no node stored the value` where it used to print a pickup key ([#77](https://github.com/Rightbracket/peeroxide/issues/77), [#78](https://github.com/Rightbracket/peeroxide/issues/78)).
- **`dd get` recovers a chunk that fails after every other chunk has arrived, and a failed index chunk.** The fetch loop ended as soon as no fetch was running, so a last data chunk that timed out was never requested again, and the get ended with "only N of M data chunks received"; a failed index chunk ended it at once. The loop now keeps going while a chunk has failed and publishes a need-list immediately, and a failed index chunk is requested through the need-list as the range of data positions it covers. A get with no progress now ends 30 s after `--timeout`, not at it. Each need-list round restarts the `--timeout` no-progress window, so a get can run past `--timeout` while it asks again; it gives up with an error after 3 rounds in a row with no chunk received. The receiver now publishes every round under a new seq, and a sender serves any need-list whose seq is newer than the last it served, so a repeat request for the same missing chunks is answered. The need-list encoding is unchanged, so 0.3.6 senders and receivers still work with this version; a 0.3.6 sender still ignores a repeat request for the same set. ([#76](https://github.com/Rightbracket/peeroxide/issues/76))

### Security

- **The `peeroxide` binary is built with fixed releases of `curve25519-dalek` and `serde_json`.** `Cargo.lock`, which the release binaries and `cargo install --locked` use, now pins `curve25519-dalek` 4.1.4 ([RUSTSEC-2026-0620](https://rustsec.org/advisories/RUSTSEC-2026-0620.html)) and `serde_json` 1.0.158 ([RUSTSEC-2026-0649](https://rustsec.org/advisories/RUSTSEC-2026-0649.html), [RUSTSEC-2026-0650](https://rustsec.org/advisories/RUSTSEC-2026-0650.html), [RUSTSEC-2026-0659](https://rustsec.org/advisories/RUSTSEC-2026-0659.html)), where it pinned 4.1.3 and 1.0.149. `Cargo.toml` also requires `curve25519-dalek` 4.1.4 or later, as `peeroxide-dht` does. The released binaries were not exposed. The `curve25519-dalek` bug is in its AVX-512 backend, which 4.1.3 builds only with a nightly Rust compiler for x86_64, and the release binaries are built with stable Rust; a binary built from source with nightly Rust and run on a CPU with AVX-512 IFMA and VL could compute a wrong result in the Noise handshake's key exchange or in a signature check against a key the remote chose. The `serde_json` bugs need its `raw_value` feature, which nothing here enables, or a map with `bool` keys, which nothing here parses.

## [0.3.6](https://github.com/Rightbracket/peeroxide/compare/peeroxide-cli-v0.3.5...peeroxide-cli-v0.3.6) - 2026-11-23

### Other

- fix errors and fill gaps found in the 1.7.4 → 1.8.1 audit ([#73](https://github.com/Rightbracket/peeroxide/pull/73))

## [0.3.5](https://github.com/Rightbracket/peeroxide/compare/peeroxide-cli-v0.3.4...peeroxide-cli-v0.3.5) - 2026-11-23

### Other

- updated the following local packages: libudx, peeroxide-dht, peeroxide

## [0.3.4](https://github.com/Rightbracket/peeroxide/compare/peeroxide-cli-v0.3.3...peeroxide-cli-v0.3.4) - 2026-11-22

### Other

- Give the first wildcard-bound DHT node a valid node id ([#55](https://github.com/Rightbracket/peeroxide/pull/55)) ([#65](https://github.com/Rightbracket/peeroxide/pull/65))
- PEEROXIDE_HOME so chat tests isolate on Windows; test the whole workspace on Windows ([#46](https://github.com/Rightbracket/peeroxide/pull/46)) ([#63](https://github.com/Rightbracket/peeroxide/pull/63))

### Added

- `chat` keeps its profiles and known-users file under `$PEEROXIDE_HOME/.config/peeroxide/chat/` when `PEEROXIDE_HOME` is set and not empty (#46). Without it nothing changes: the home directory is used, which on Windows is the user's profile folder whatever `HOME` says. The chat tests set it, so on Windows they no longer share, and collide in, the runner's own profile.
- `node --public-host <IPV4>` and `relay --public-host <IPV4>` (`node.public_host` in the config file): the public IPv4 address other nodes reach the node on, from which its node id is derived (#55). The first node of a DHT bound to `0.0.0.0` needs it; without it, `node` or `relay` with no bootstrap nodes on a wildcard host prints a warning, as other nodes won't use it until it learns its address. See `peeroxide-dht`.

### Fixed

- On Windows, `dd get --output` wrote a file padded with zeros to a whole number of 998-byte chunks (#46). It shrank the file to its real size while the file was still memory-mapped, which Windows refuses, and the error was ignored. It now unmaps the file first, and fails if the file cannot be shrunk.

## [0.3.3](https://github.com/Rightbracket/peeroxide/compare/peeroxide-cli-v0.3.2...peeroxide-cli-v0.3.3) - 2026-11-22

### Other

- Memory/throughput presets: write buffer limit, StreamLimits, swarm presets and memory budget ([#50](https://github.com/Rightbracket/peeroxide/pull/50)) ([#52](https://github.com/Rightbracket/peeroxide/pull/52))
- Default 8 MiB read buffer limit for untrusted streams; fix mid-stream limit stall and Protomux deadlock ([#44](https://github.com/Rightbracket/peeroxide/pull/44))
- *(libudx)* make streams faster than Node.js (udx-native) ([#36](https://github.com/Rightbracket/peeroxide/pull/36))

### Changed

- Every connection is given a write buffer limit of 8 MiB, the new `peeroxide` default (#50): a sender holds no more than that written and not yet acknowledged, whatever window its remote advertises.
- `cp` gives each connection a read buffer limit of 8 MiB, on both ends (#38). A receiver whose disk is slower than the network holds its sender back, rather than holding what the sender sends in memory, and a peer cannot make a connection's stream buffer more than that. A message being received can take up to 16 MiB more, which the limit does not cover. A Node.js sender gives up if the receiver stops reading for about thirteen seconds while the buffer is full.
- `cp` no longer waits two round trips for each 64 KB chunk it sends to be acknowledged before it sends the next (see `peeroxide-dht` and `libudx`). Its progress bar counts what has been queued for sending, which runs ahead of what has arrived by up to the stream's send buffer; `cp` still ends only once the receiver has acknowledged everything.

### Fixed

- The test `test_mtime_reload` waits between its two writes of the file. Under WSL2 they fell within one tick of the file system's clock, which left the file's modification time as it was, and the test failed there in 196 of 200 runs.

## [0.3.2](https://github.com/Rightbracket/peeroxide/compare/peeroxide-cli-v0.3.1...peeroxide-cli-v0.3.2) - 2026-11-02

### Fixed

- *(swarm)* let Node.js clients connect to a firewalled peeroxide server ([#31](https://github.com/Rightbracket/peeroxide/pull/31))

## [0.3.1](https://github.com/Rightbracket/peeroxide/compare/peeroxide-cli-v0.3.0...peeroxide-cli-v0.3.1) - 2026-07-12

### Other

- full documentation audit (rustdoc + mdBook) ([#28](https://github.com/Rightbracket/peeroxide/pull/28))

### Fixed

- `--idle-session-timeout`/`--relay-idle-session-timeout` help text incorrectly claimed idle-session sweeping was "not yet enforced" — stale since idle-session-timeout enforcement shipped in `peeroxide-dht` 1.7.0. Corrected the help text to describe actual current behavior.

## [0.3.0](https://github.com/Rightbracket/peeroxide/compare/peeroxide-cli-v0.2.1...peeroxide-cli-v0.3.0) - 2026-07-12

### Other

- NAT holepunch hardening + blind-relay server implementation ([#27](https://github.com/Rightbracket/peeroxide/pull/27))

### Added

- New `peeroxide relay` subcommand: run a standalone blind-relay server (no topic discovery or DHT-node duties beyond serving relay requests).
- `peeroxide node --relay`: opt-in courtesy blind-relay alongside normal DHT routing duties. Both surfaces expose `--max-sessions`/`--max-pairings-per-session`/session-timeout flags backed by the same `peeroxide-dht::relay_service` engine.

### Changed

- Updated `peeroxide_dht::io::WireCounters` construction sites in the deaddrop progress reporter to use the new `WireCounters::from_counters(bytes_sent, bytes_received)` constructor, replacing struct-literal construction after `WireCounters` gained `#[non_exhaustive]` in `peeroxide-dht`.

## [0.2.1](https://github.com/Rightbracket/peeroxide/compare/peeroxide-cli-v0.2.0...peeroxide-cli-v0.2.1) - 2026-05-14

### Other

- CI release automation fix

## [0.2.0] - 2026-05-13

### Added

- `peeroxide chat` — pseudonymous end-to-end-encrypted P2P chat over the DHT. Subcommands: `join`, `dm`, `inbox`, `whoami`, `profiles {list, create, delete}`, `friends {list, add, remove, refresh}`, `nexus`. Public channels by name, private channels via `--group <salt>` or `--keyfile`; DMs derived from both participants' identity pubkeys plus an ECDH-augmented message key. Interactive TUI with a pinned status bar, multi-line input, slash commands, and a background inbox monitor; line mode is selected automatically when either stdio side is piped. Full reference and protocol spec: `docs/src/chat/`.
- `peeroxide init` — config bootstrap (default mode) and man-page installation (`--man-pages [PATH]`). New flags: `--force`, `--update`, `--public`, `--bootstrap <ADDR>` (repeatable), `--man-pages [PATH]`.
- Tree-indexed `dd` protocol v2 shipped under wire byte `0x02`. Receiver fetches the index tree breadth-first in parallel. Soft depth cap of 4 supports up to ~27 GB at the default 998-byte chunk size.
- `dd put` and `dd get` now display a progress bar by default when stderr is a TTY (indicatif-driven). New flags:
  - `--no-progress` — suppress the progress bar
  - `--json` — emit structured `start`/`progress`/`result`/`ack`/`done` events as JSON Lines on stdout (schema documented in `docs/src/dd/operations.md`)

  `dd get --json` requires `--output FILE`; without it, flag parsing fails with a clear error (stdout would otherwise conflict with the JSON event stream).
- `dd` progress display includes cumulative DHT wire bytes (sent / received) via the new `peeroxide-dht` 1.3.0 `HyperDhtHandle::wire_stats()` / `wire_counters()` API (additive — see `peeroxide-dht/CHANGELOG.md` for the full new symbol set). Shown in the bar, periodic log, and JSON events.
- New global `-v` / `--verbose` count flag (warn / info / debug; `RUST_LOG` overrides).
- New global `--no-public` flag that excludes the default public HyperDHT bootstrap nodes.
- Per-`mutable_put` timeout of 30 seconds in the `dd` v2 sender. Stall watchdog kicks AIMD concurrency off the floor if no put resolves for 30 seconds.
- `peeroxide-init(1)` and `peeroxide-chat(1)` man pages.
- New mdBook chapters: `docs/src/chat/` (overview, user-guide, interactive-tui, wire-format, protocol, reference), `docs/src/init/overview.md`, `docs/src/concepts/dht-primitives.md` (covers `immutable_put`/`mutable_put`/`announce`/`lookup`, rendezvous pattern, TTL, and 1002-byte size budget).
- `docs/ascii_art.txt` banner asset embedded into `peeroxide --version` via clap `long_version`, into the crate README, and into the mdBook introduction. `-V` continues to print the bare semver for scripts.
- Prebuilt `peeroxide` binaries distributed via the [`rightbracket/peeroxide` Homebrew tap](https://github.com/Rightbracket/homebrew-peeroxide) for macOS (universal Apple Silicon + Intel), Linux x86_64 (glibc), and Linux aarch64 (glibc). No Rust toolchain required; `brew install rightbracket/peeroxide/peeroxide` auto-taps and installs.

### Changed

- Renamed `deaddrop` command to `dd` (short for "Dead Drop").
- Renamed `deaddrop leave` subcommand to `dd put`.
- Renamed `deaddrop pickup` subcommand to `dd get`.
- `dd put` defaults to v2 protocol; pass `--v1` to force the legacy single-chain protocol.
- `dd get` auto-dispatches between v1 (`0x01`) and v2 (`0x02`) based on the root record's first byte.
- Bootstrap resolution: CLI `--bootstrap` overrides the config file's `network.bootstrap` (not additive). After base-list selection, `--public` adds defaults, an empty list auto-fills with defaults, and `--no-public` removes defaults.
- The legacy per-chunk status output emitted to stderr during the initial publish/fetch phase (`published chunk N/M`, `fetched data N/M`, `reassembled X bytes`, etc.) is replaced by the new progress UI (bar, periodic log, or JSON events). Scripts that parsed this output should migrate to `--json` mode.
  **Preserved:** Refresh, ack (`[ack] pickup #N detected`), "ack sent", "done", "written to PATH", and other lifecycle messages on stderr are not affected and continue to print as before.
- In `--json` mode, all structured events (including the pickup key for `dd put`) go to stdout (per `docs/AGENTS.md` convention). The pickup key is delivered as `{"type":"result","pickup_key":"..."}` rather than a bare stdout line. JSON consumers should parse `{"type":"result"}` events.
- Consolidated `peeroxide chat` man pages into a single `peeroxide-chat(1)` covering every subcommand and group. Total man-page count is 9 (one per top-level command).
- All man pages have refreshed long-about prose, examples, exit status, and see-also entries.
- Rewritten `docs/src/dd/` chapters covering both v1 and v2.

### Fixed

- Shared sticky `Shutdown` primitive across `dd put`. First SIGINT/SIGTERM cancels gracefully; second exits with code 130.
- `dd` v2 need-list watcher now publishes only attempted-and-failed chunk ranges, not all missing positions.

### Removed

- `peeroxide config init` — replaced by `peeroxide init`.
- The legacy `--generate-man <DIR>` flag — replaced by `peeroxide init --man-pages [PATH]`.
- The legacy `--firewalled` global flag — replaced by `--no-public`.

## [0.1.0] - 2026-04-29

### Added

- `peeroxide node` — run a long-lived DHT bootstrap node with configurable port, host, stats interval, and record limits
- `peeroxide lookup` — query the DHT for peers on a topic with `--json` NDJSON output and `--with-data` support
- `peeroxide announce` — announce presence on a topic with `--ping` echo responder, `--data` attachment, `--duration` limit, and `--seed` keypair
- `peeroxide ping` — diagnose reachability by address, public key, or topic with `--connect` full handshake, `--count`/`--interval` probes, and `--json` output
- `peeroxide cp send` / `peeroxide cp recv` — streaming file transfer over encrypted P2P connections with atomic writes, progress reporting, `--keep-alive`, `--force`, and stdin/stdout support
- `peeroxide deaddrop leave` / `peeroxide deaddrop pickup` — anonymous store-and-forward messaging via DHT mutable records with passphrase encryption, CRC32c integrity, and chunked payloads
- `peeroxide config init` — generate a default TOML configuration file
- TOML configuration system with `~/.config/peeroxide/config.toml`, `$PEEROXIDE_CONFIG` env var, and CLI flag overrides
- `--generate-man <DIR>` flag to produce roff man pages with rich descriptions, examples, exit status, and cross-references
- AIMD adaptive concurrency for deaddrop publish (responds to commit timeouts)
- SIGINT/SIGTERM graceful shutdown across all long-running commands
- Comprehensive test suite: 24 unit tests, 9 local integration tests, 4 live network tests

### Known Limitations

- Performance has not been optimized yet, particularly deaddrop throughput. This is an initial release to get something tangible out for people to play with — expect significant speed improvements in future versions.

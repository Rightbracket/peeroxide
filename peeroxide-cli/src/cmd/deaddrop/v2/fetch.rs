//! v2 receiver: BFS fetch over the index tree with mmap output (`--output`)
//! or streaming stdout output.
//!
//! Spec: see *Fetch Protocol (Receiver)* in `DEADDROP_V2.md (and `docs/src/dd/`)`.

#![allow(dead_code)]

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use peeroxide::KeyPair;
use peeroxide_dht::hyperdht::HyperDhtHandle;
use tokio::sync::{Mutex, Semaphore};
use tokio::task::JoinSet;

use crate::cmd::deaddrop::progress::reporter::ProgressReporter;
use crate::cmd::deaddrop::progress::state::ProgressState;

use super::super::GetArgs;
use super::keys::{ack_topic, need_topic};
use super::need::{coalesce_missing_ranges, encode_need_list, merge_need_entries, NeedEntry};
use super::stream::StreamSink;
use super::tree::{compute_layout, data_chunk_count};
use super::wire::{
    decode_data_chunk, decode_non_root_index, decode_root_index, NEED_LIST_ENTRY_CAP,
    NON_ROOT_INDEX_SLOT_CAP,
};
use super::PARALLEL_FETCH_CAP;

/// Per-task fetch result variants.
enum TaskOutcome {
    Index {
        pk: [u8; 32],
        remaining_depth: u32,
        base: u64,
        end: u64,
        result: Result<Vec<u8>, String>,
    },
    Data {
        position: u64,
        result: Result<Vec<u8>, String>,
    },
}

/// A non-root index chunk whose fetch timed out. It covers data positions
/// `[base, end)`, which is what the need-list asks the sender for.
struct FailedIndex {
    pk: [u8; 32],
    remaining_depth: u32,
    base: u64,
    end: u64,
}

/// Need-list rounds allowed in a row with no chunk decoded in between. Each
/// round gives the retried fetches a fresh `chunk_timeout`, so this bounds
/// how long a get waits on a sender that never answers.
const MAX_NEED_ROUNDS_WITHOUT_PROGRESS: u32 = 3;

/// Time past the no-progress window before it closes: a fetch's last DHT
/// query starts at the fetch's own deadline and takes a whole query to end.
const NO_PROGRESS_GRACE: Duration = Duration::from_secs(30);

/// Per-data-position state. Drives need-list publishing: only `Failed`
/// positions are advertised, so the sender is not asked to re-publish
/// chunks the receiver hasn't actually attempted yet.
#[derive(Clone, Debug)]
enum ChunkState {
    /// No fetch has been scheduled — the parent index chunk hasn't been
    /// decoded yet, so we don't know the chunk's address.
    Unscheduled,
    /// A fetch task is running (or queued behind the parallel-fetch
    /// semaphore) for this address.
    InFlight { address: [u8; 32] },
    /// The fetch task returned an error. Re-spawned by the next need-list
    /// cycle, which runs at once when no other fetch is still in flight.
    Failed { address: [u8; 32] },
    /// The chunk has been successfully decoded and written.
    Done,
}

/// Output destination strategy.
enum OutputSink {
    /// Memory-mapped output file (write-by-position). The mapping is rounded
    /// up to whole chunks; `file_size` is the length to truncate to.
    File {
        mmap: memmap2::MmapMut,
        file_size: u64,
        temp_path: std::path::PathBuf,
        final_path: std::path::PathBuf,
    },
    /// Empty output file: no mmap, just create-and-rename at finalize.
    EmptyFile {
        temp_path: std::path::PathBuf,
        final_path: std::path::PathBuf,
    },
    /// Streaming stdout via reorder buffer.
    Stdout(StreamSink),
    /// Empty stdout: write nothing.
    EmptyStdout,
}

impl OutputSink {
    /// Accept a data chunk's payload at its file-order position.
    /// Returns Err if I/O fails.
    fn accept(&mut self, position: u64, payload: &[u8]) -> Result<(), String> {
        match self {
            OutputSink::File { mmap, .. } => {
                use super::wire::DATA_PAYLOAD_MAX;
                let offset = (position * DATA_PAYLOAD_MAX as u64) as usize;
                if offset + payload.len() > mmap.len() {
                    return Err(format!(
                        "chunk at position {position} extends past mmap end"
                    ));
                }
                mmap[offset..offset + payload.len()].copy_from_slice(payload);
                Ok(())
            }
            OutputSink::Stdout(sink) => {
                let to_emit = sink.accept(position, payload.to_vec());
                use std::io::Write;
                let mut out = std::io::stdout().lock();
                for bytes in to_emit {
                    out.write_all(&bytes)
                        .map_err(|e| format!("stdout write failed: {e}"))?;
                }
                out.flush().map_err(|e| format!("stdout flush failed: {e}"))?;
                Ok(())
            }
            OutputSink::EmptyFile { .. } | OutputSink::EmptyStdout => {
                // Nothing to write — empty-file callers shouldn't pass any chunks
                // (N=0 means no data layer). Be permissive: just no-op.
                Ok(())
            }
        }
    }

    /// Finalize the output (flush mmap, truncate, atomic rename; or no-op for
    /// stdout). If it fails after the temp file was written, the temp file is
    /// removed.
    fn finalize(self) -> Result<(), String> {
        match self {
            OutputSink::File {
                mmap,
                file_size,
                temp_path,
                final_path,
            } => {
                let result = (|| {
                    mmap.flush().map_err(|e| format!("mmap flush failed: {e}"))?;
                    // Unmap before truncating: Windows refuses to shrink a
                    // file that still has a mapped view.
                    drop(mmap);
                    std::fs::OpenOptions::new()
                        .write(true)
                        .open(&temp_path)
                        .and_then(|file| file.set_len(file_size))
                        .map_err(|e| format!("failed to truncate temp file: {e}"))?;
                    std::fs::rename(&temp_path, &final_path)
                        .map_err(|e| format!("rename to {final_path:?} failed: {e}"))
                })();
                if result.is_err() {
                    let _ = std::fs::remove_file(&temp_path);
                }
                result
            }
            OutputSink::EmptyFile {
                temp_path,
                final_path,
            } => {
                // Create an empty file at temp_path, then rename. Remove it
                // only if we wrote it, so a failed write deletes nothing.
                std::fs::write(&temp_path, [])
                    .map_err(|e| format!("failed to write empty temp file: {e}"))?;
                std::fs::rename(&temp_path, &final_path).map_err(|e| {
                    let _ = std::fs::remove_file(&temp_path);
                    format!("rename to {final_path:?} failed: {e}")
                })
            }
            OutputSink::Stdout(sink) => {
                use std::io::Write;
                let _ = sink; // ensure consumed
                std::io::stdout()
                    .flush()
                    .map_err(|e| format!("stdout flush failed: {e}"))?;
                Ok(())
            }
            OutputSink::EmptyStdout => Ok(()),
        }
    }

    /// Discard the output without committing (used on error before finalize).
    fn discard(self) {
        match self {
            OutputSink::File {
                mmap, temp_path, ..
            } => {
                drop(mmap);
                let _ = std::fs::remove_file(&temp_path);
            }
            OutputSink::EmptyFile { temp_path, .. } => {
                let _ = std::fs::remove_file(&temp_path);
            }
            OutputSink::Stdout(_) | OutputSink::EmptyStdout => {}
        }
    }
}

/// Build the appropriate `OutputSink` for the user's request.
fn open_output_sink(args: &GetArgs, file_size: u64) -> Result<OutputSink, String> {
    use super::wire::DATA_PAYLOAD_MAX;
    if let Some(path) = args.output.as_ref() {
        let path = std::path::PathBuf::from(path);
        let dir = path.parent().unwrap_or_else(|| std::path::Path::new(".")).to_path_buf();
        let temp_name = format!(".peeroxide-pickup-{}", std::process::id());
        let temp_path = dir.join(temp_name);

        if file_size == 0 {
            return Ok(OutputSink::EmptyFile {
                temp_path,
                final_path: path,
            });
        }

        // Allocate output file. We size it to N * DATA_PAYLOAD_MAX so that
        // each chunk writes to its position * 998 byte offset; the last
        // chunk may overshoot file_size by up to 998 bytes. `finalize`
        // truncates to file_size before rename.
        let n = data_chunk_count(file_size);
        let alloc_size = (n.saturating_mul(DATA_PAYLOAD_MAX as u64)).max(file_size);

        let file = std::fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(true)
            .open(&temp_path)
            .map_err(|e| format!("failed to open temp file {temp_path:?}: {e}"))?;
        file.set_len(alloc_size)
            .map_err(|e| format!("failed to size temp file: {e}"))?;
        let mmap = unsafe {
            memmap2::MmapMut::map_mut(&file).map_err(|e| format!("mmap failed: {e}"))?
        };
        drop(file); // mmap holds the underlying mapping
        Ok(OutputSink::File {
            mmap,
            file_size,
            temp_path,
            final_path: path,
        })
    } else if file_size == 0 {
        Ok(OutputSink::EmptyStdout)
    } else {
        let n = data_chunk_count(file_size);
        Ok(OutputSink::Stdout(StreamSink::new(n)))
    }
}

/// Fetch a single mutable record with exponential backoff, bounded by `deadline`.
async fn fetch_mutable_with_retry(
    handle: &HyperDhtHandle,
    pk: &[u8; 32],
    deadline: tokio::time::Instant,
) -> Result<Vec<u8>, String> {
    let mut backoff = Duration::from_millis(500);
    let max_backoff = Duration::from_secs(15);
    loop {
        match handle.mutable_get(pk, 0).await {
            Ok(Some(r)) => return Ok(r.value),
            Ok(None) => {}
            Err(e) => {
                let now = tokio::time::Instant::now();
                if now >= deadline {
                    return Err(format!("mutable_get failed: {e}"));
                }
            }
        }
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return Err("timeout".to_string());
        }
        let sleep = backoff.min(deadline.saturating_duration_since(now));
        tokio::time::sleep(sleep).await;
        backoff = (backoff * 2).min(max_backoff);
    }
}

/// Fetch a single immutable record (data chunk) with exponential backoff.
async fn fetch_immutable_with_retry(
    handle: &HyperDhtHandle,
    address: &[u8; 32],
    deadline: tokio::time::Instant,
) -> Result<Vec<u8>, String> {
    let mut backoff = Duration::from_millis(500);
    let max_backoff = Duration::from_secs(15);
    loop {
        match handle.immutable_get(*address).await {
            Ok(Some(bytes)) => return Ok(bytes),
            Ok(None) => {}
            Err(e) => {
                let now = tokio::time::Instant::now();
                if now >= deadline {
                    return Err(format!("immutable_get failed: {e}"));
                }
            }
        }
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return Err("timeout".to_string());
        }
        let sleep = backoff.min(deadline.saturating_duration_since(now));
        tokio::time::sleep(sleep).await;
        backoff = (backoff * 2).min(max_backoff);
    }
}

/// Receiver-side need-list keepalive: announces the receiver's ephemeral
/// keypair on the need topic on a refresh cycle while the get is in
/// progress.
async fn run_need_announcer(
    handle: HyperDhtHandle,
    need_topic_key: [u8; 32],
    need_kp: KeyPair,
    shutdown: Arc<tokio::sync::Notify>,
) {
    let interval = Duration::from_secs(60);
    loop {
        tokio::select! {
            _ = shutdown.notified() => break,
            _ = async {
                if let Err(e) = handle.announce(need_topic_key, &need_kp, &[]).await {
                    eprintln!("  warning: need-topic announce failed: {e}");
                }
                tokio::time::sleep(interval).await;
            } => {}
        }
    }
}

/// Top-level GET entry point. Already given the fetched root chunk bytes
/// from `mod.rs::run_get` (which had to read the version byte to dispatch).
#[allow(clippy::too_many_arguments)]
pub async fn get_from_root(
    root_data: Vec<u8>,
    root_pk: [u8; 32],
    handle: HyperDhtHandle,
    task_handle: tokio::task::JoinHandle<
        Result<(), peeroxide_dht::hyperdht::HyperDhtError>,
    >,
    args: &GetArgs,
    progress: Arc<ProgressState>,
    reporter: ProgressReporter,
) -> i32 {
    if args.timeout == 0 {
        eprintln!("error: --timeout must be greater than 0");
        return cleanup(handle, task_handle, reporter, None, 1).await;
    }

    // 1. Decode the root index chunk.
    let root = match decode_root_index(&root_data) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("error: invalid root index chunk: {e}");
            return cleanup(handle, task_handle, reporter, None, 1).await;
        }
    };
    let layout = compute_layout(root.file_size);
    let n = layout.data_chunk_count;
    let tree_depth = layout.depth;

    // Sanity: root.slots should match the canonical layer 0 (data direct) or
    // top-non-root layer (root's children) shape.
    let expected_root_slots: u64 = if tree_depth == 0 {
        n
    } else {
        *layout.layer_counts.last().unwrap()
    };
    if root.slots.len() as u64 != expected_root_slots {
        eprintln!(
            "error: root slot count mismatch: got {}, expected {} (file_size={}, depth={})",
            root.slots.len(),
            expected_root_slots,
            root.file_size,
            tree_depth
        );
        return cleanup(handle, task_handle, reporter, None, 1).await;
    }

    // 2. Update progress state with totals.
    let total_index_chunks = super::tree::total_non_root_index_chunks(root.file_size) + 1;
    progress.set_length(root.file_size, total_index_chunks as u32, n as u32);
    progress.inc_index(); // root accounted for

    // 3. Open output sink.
    let mut output = match open_output_sink(args, root.file_size) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("error: {e}");
            return cleanup(handle, task_handle, reporter, None, 1).await;
        }
    };

    // 4. BFS fetch.
    //
    // `chunk_timeout` is a *sliding* no-progress window: if no chunk has been
    // successfully decoded, and no need-list round has been published, for
    // this long, the operation aborts. It's *not* a wall-clock budget for
    // the whole download — a steady-progressing fetch can run as long as it
    // needs to, and up to `MAX_NEED_ROUNDS_WITHOUT_PROGRESS` need-list
    // rounds each restart the window.
    //
    // Per-fetch-task deadlines are anchored at spawn time (see
    // `schedule_children_from_index`), so each individual `mutable_get` /
    // `immutable_get` retry loop has up to `chunk_timeout` to land its
    // chunk. Combined with the outer sliding window, this gives:
    //   - Any single chunk: up to chunk_timeout from when its task started.
    //   - Whole operation: aborts only when no progress is being made
    //     anywhere for chunk_timeout (plus `NO_PROGRESS_GRACE`), after the
    //     need-list rounds have run.
    let chunk_timeout = Duration::from_secs(args.timeout);
    let sem = Arc::new(Semaphore::new(PARALLEL_FETCH_CAP));
    let mut tasks: JoinSet<TaskOutcome> = JoinSet::new();
    let seen_index = Arc::new(Mutex::new(HashSet::<[u8; 32]>::new()));
    seen_index.lock().await.insert(root_pk);

    // Per-data-position state. Drives need-list publishing and re-spawn
    // of failed fetches; see `ChunkState` for the state machine.
    let mut chunk_states: Vec<ChunkState> = vec![ChunkState::Unscheduled; n as usize];

    // Schedule all of root's children first (or root data slots if depth 0).
    schedule_children_from_index(
        &handle,
        &mut tasks,
        sem.clone(),
        root.slots.clone(),
        tree_depth,
        0,
        n,
        chunk_timeout,
        &mut chunk_states,
    )
    .await;

    // 5. Setup need-list keepalive.
    let need_kp = KeyPair::generate();
    let need_topic_key = need_topic(&root_pk);
    let need_shutdown = Arc::new(tokio::sync::Notify::new());
    let need_announce_handle = tokio::spawn(run_need_announcer(
        handle.clone(),
        need_topic_key,
        need_kp.clone(),
        need_shutdown.clone(),
    ));
    let mut need_seq: u64 = 0;
    let mut last_need_publish = tokio::time::Instant::now();
    let need_publish_interval = Duration::from_secs(20);

    // Sliding no-progress window: restarted by every successful index/data
    // decode and by every need-list round (`last_round_at`). The drain loop
    // aborts only when the later of the two is `chunk_timeout` plus
    // `NO_PROGRESS_GRACE` old, and never while a need-list round is due.
    let mut last_progress_at = tokio::time::Instant::now();

    // Index chunks and data positions whose fetch failed; retried by the
    // need-list cycle. `failed_data` counts the `Failed` entries of
    // `chunk_states` so the loop need not scan them on every pass.
    let mut failed_indexes: Vec<FailedIndex> = Vec::new();
    let mut failed_data: usize = 0;
    // Need-list rounds since a chunk last decoded; capped at
    // `MAX_NEED_ROUNDS_WITHOUT_PROGRESS`. A round also restarts the
    // no-progress window, so the window never ends a get that is still
    // asking the sender.
    let mut rounds_without_progress: u32 = 0;
    let mut last_round_at = tokio::time::Instant::now();

    // 6. Drain results.
    let mut had_error = false;
    loop {
        // A failed chunk keeps the loop alive even with no task running: the
        // need-list cycle below re-spawns it, until the round cap.
        let retry_pending = rounds_without_progress < MAX_NEED_ROUNDS_WITHOUT_PROGRESS
            && (failed_data > 0 || !failed_indexes.is_empty());
        if tasks.is_empty() && !retry_pending {
            break;
        }
        let outcome = if tasks.is_empty() {
            None
        } else {
            match tokio::time::timeout(Duration::from_secs(1), tasks.join_next()).await {
                Ok(Some(joined)) => match joined {
                    Ok(o) => Some(o),
                    Err(e) => {
                        eprintln!("  warning: fetch task panicked: {e}");
                        None
                    }
                },
                Ok(None) => None,
                Err(_) => None,
            }
        };

        if let Some(outcome) = outcome {
            match outcome {
                TaskOutcome::Index {
                    pk,
                    remaining_depth,
                    base,
                    end,
                    result,
                } => match result {
                    Ok(bytes) => {
                        match decode_non_root_index(&bytes) {
                            Ok(slots) => {
                                progress.inc_index();
                                last_progress_at = tokio::time::Instant::now();
                                rounds_without_progress = 0;
                                let mut seen = seen_index.lock().await;
                                // No-op for loop detection; we already
                                // de-duplicate at schedule time below.
                                let _ = &mut *seen;
                                drop(seen);
                                schedule_children_from_index(
                                    &handle,
                                    &mut tasks,
                                    sem.clone(),
                                    slots,
                                    remaining_depth,
                                    base,
                                    end,
                                    chunk_timeout,
                                    &mut chunk_states,
                                )
                                .await;
                            }
                            Err(e) => {
                                eprintln!(
                                    "error: invalid non-root index at base={base}: {e}"
                                );
                                had_error = true;
                                break;
                            }
                        }
                    }
                    Err(e) => {
                        eprintln!(
                            "  warning: failed to fetch index chunk covering positions {base}..{end}: {e}"
                        );
                        failed_indexes.push(FailedIndex {
                            pk,
                            remaining_depth,
                            base,
                            end,
                        });
                    }
                },
                TaskOutcome::Data { position, result } => match result {
                    Ok(bytes) => match decode_data_chunk(&bytes) {
                        Ok(payload) => {
                            // Drop late duplicates if this position was
                            // re-spawned and an earlier task also returned.
                            if matches!(chunk_states[position as usize], ChunkState::Done) {
                                continue;
                            }
                            // Trim payload for the last chunk if necessary.
                            let trim_len = if (position + 1) * super::wire::DATA_PAYLOAD_MAX as u64
                                > root.file_size
                            {
                                let already = position * super::wire::DATA_PAYLOAD_MAX as u64;
                                (root.file_size - already) as usize
                            } else {
                                payload.len()
                            };
                            let trimmed = &payload[..trim_len.min(payload.len())];
                            if let Err(e) = output.accept(position, trimmed) {
                                eprintln!("error: {e}");
                                had_error = true;
                                break;
                            }
                            progress.inc_data(trimmed.len() as u64);
                            last_progress_at = tokio::time::Instant::now();
                            rounds_without_progress = 0;
                            chunk_states[position as usize] = ChunkState::Done;
                        }
                        Err(e) => {
                            eprintln!("error: invalid data chunk at position {position}: {e}");
                            had_error = true;
                            break;
                        }
                    },
                    Err(e) => {
                        eprintln!(
                            "  warning: failed to fetch data chunk at position {position}: {e}"
                        );
                        // Transition InFlight → Failed so the next need-list
                        // cycle advertises it and re-spawns a fetch.
                        if let ChunkState::InFlight { address } =
                            chunk_states[position as usize]
                        {
                            chunk_states[position as usize] =
                                ChunkState::Failed { address };
                            failed_data += 1;
                        }
                    }
                },
            }
        }

        // Publish a need-list for chunks the receiver has actually
        // attempted and confirmed missing (Failed data positions and the
        // ranges of Failed index chunks). Chunks that haven't been
        // scheduled yet, or whose fetch is still in flight, are
        // deliberately excluded — we don't want to ask the sender to
        // re-publish what the normal DHT get path may still deliver. The
        // 20s cadence is a batching window so a burst of failures gets
        // coalesced into one need-list update; when the last task has just
        // failed nothing else could trigger a cycle, so it runs at once.
        let round_allowed = rounds_without_progress < MAX_NEED_ROUNDS_WITHOUT_PROGRESS
            && (failed_data > 0 || !failed_indexes.is_empty());
        let cycle_due = tokio::time::Instant::now() - last_need_publish >= need_publish_interval;
        if round_allowed && (tasks.is_empty() || cycle_due) {
            {
                let failed_positions: Vec<u32> = chunk_states
                    .iter()
                    .enumerate()
                    .filter_map(|(p, s)| match s {
                        ChunkState::Failed { .. } => Some(p as u32),
                        _ => None,
                    })
                    .collect();
                let mut entries = coalesce_missing_ranges(&failed_positions);
                entries.extend(
                    failed_indexes
                        .iter()
                        .map(|f| NeedEntry::new(f.base as u32, f.end as u32)),
                );
                let mut entries = merge_need_entries(entries);
                entries.truncate(NEED_LIST_ENTRY_CAP);
                // A new seq on every round, even for an unchanged set: the
                // encoding stays as 0.3.6 has it, and the sender serves a
                // need-list it has already answered when its seq is newer.
                need_seq += 1;
                let _ = handle
                    .mutable_put(&need_kp, &encode_need_list(&entries), need_seq)
                    .await;
                rounds_without_progress += 1;
                last_round_at = tokio::time::Instant::now();
                failed_data = 0;
                // Re-spawn the failed fetches: with the need-list now
                // published, the sender will republish the missing chunks,
                // and the new task gets a fresh chunk_timeout window to
                // pick them up.
                for f in failed_indexes.drain(..) {
                    spawn_index_fetch(
                        &handle,
                        &mut tasks,
                        sem.clone(),
                        f.pk,
                        f.remaining_depth,
                        f.base,
                        f.end,
                        chunk_timeout,
                    );
                }
                for (pos, state) in chunk_states.iter_mut().enumerate() {
                    if let ChunkState::Failed { address } = *state {
                        let h = handle.clone();
                        let permit_sem = sem.clone();
                        tasks.spawn(async move {
                            let _permit = permit_sem.acquire_owned().await.unwrap();
                            let task_deadline =
                                tokio::time::Instant::now() + chunk_timeout;
                            let result =
                                fetch_immutable_with_retry(&h, &address, task_deadline)
                                    .await;
                            TaskOutcome::Data {
                                position: pos as u64,
                                result,
                            }
                        });
                        *state = ChunkState::InFlight { address };
                    }
                }
            }
        }
        if cycle_due {
            last_need_publish = tokio::time::Instant::now();
        }

        // Sliding-window timeout: abort only if no chunk has decoded and no
        // need-list round has been published in the last `chunk_timeout`
        // seconds. Steady-progressing downloads can run as long as they
        // need. The grace covers a fetch whose last DHT query starts at its
        // own deadline, which is when the window would otherwise close
        // ahead of its failure and the round that retries it.
        let window_start = last_progress_at.max(last_round_at);
        if !round_allowed
            && tokio::time::Instant::now() - window_start >= chunk_timeout + NO_PROGRESS_GRACE
        {
            eprintln!(
                "error: no progress for {}s; aborting",
                (chunk_timeout + NO_PROGRESS_GRACE).as_secs()
            );
            had_error = true;
            break;
        }
    }

    // 7. Finalize.
    need_shutdown.notify_one();
    let _ = need_announce_handle.await;

    if had_error {
        output.discard();
        return cleanup(handle, task_handle, reporter, Some(need_kp), 1).await;
    }

    // Verify all data positions arrived.
    let done_count = chunk_states
        .iter()
        .filter(|s| matches!(s, ChunkState::Done))
        .count() as u64;
    if done_count != n {
        eprintln!(
            "error: only {} of {} data chunks received",
            done_count, n
        );
        output.discard();
        return cleanup(handle, task_handle, reporter, Some(need_kp), 1).await;
    }

    // CRC verification: read back from output (only meaningful for File mode;
    // streaming stdout has emitted bytes already).
    if let Err(e) = verify_crc(&output, root.file_size, root.crc32c) {
        eprintln!("error: {e}");
        output.discard();
        return cleanup(handle, task_handle, reporter, Some(need_kp), 1).await;
    }

    if let Err(e) = output.finalize() {
        eprintln!("error: {e}");
        return cleanup(handle, task_handle, reporter, Some(need_kp), 1).await;
    }

    // Send empty need-list as the done sentinel, plus an ack.
    need_seq += 1;
    let _ = handle.mutable_put(&need_kp, &[], need_seq).await;
    if !args.no_ack {
        let ack = ack_topic(&root_pk);
        let ack_kp = KeyPair::generate();
        let _ = handle.announce(ack, &ack_kp, &[]).await;
    }

    cleanup(handle, task_handle, reporter, Some(need_kp), 0).await
}

#[allow(clippy::too_many_arguments)]
fn spawn_index_fetch(
    handle: &HyperDhtHandle,
    tasks: &mut JoinSet<TaskOutcome>,
    sem: Arc<Semaphore>,
    pk: [u8; 32],
    remaining_depth: u32,
    base: u64,
    end: u64,
    chunk_timeout: Duration,
) {
    let h = handle.clone();
    tasks.spawn(async move {
        let _permit = sem.acquire_owned().await.unwrap();
        let task_deadline = tokio::time::Instant::now() + chunk_timeout;
        let result = fetch_mutable_with_retry(&h, &pk, task_deadline).await;
        TaskOutcome::Index {
            pk,
            remaining_depth,
            base,
            end,
            result,
        }
    });
}

#[allow(clippy::too_many_arguments)]
async fn schedule_children_from_index(
    handle: &HyperDhtHandle,
    tasks: &mut JoinSet<TaskOutcome>,
    sem: Arc<Semaphore>,
    slots: Vec<[u8; 32]>,
    remaining_depth: u32,
    base: u64,
    end: u64,
    chunk_timeout: Duration,
    chunk_states: &mut [ChunkState],
) {
    if remaining_depth == 0 {
        // Slots are data hashes. Position[i] = base + i.
        for (i, address) in slots.into_iter().enumerate() {
            let pos = base + i as u64;
            if pos >= end {
                break;
            }
            chunk_states[pos as usize] = ChunkState::InFlight { address };
            let h = handle.clone();
            let permit_sem = sem.clone();
            tasks.spawn(async move {
                let _permit = permit_sem.acquire_owned().await.unwrap();
                // Per-task deadline anchored at when the task actually
                // starts running, so chunks scheduled mid-fetch get a
                // full budget rather than inheriting the original
                // operation-start deadline.
                let task_deadline = tokio::time::Instant::now() + chunk_timeout;
                let result = fetch_immutable_with_retry(&h, &address, task_deadline).await;
                TaskOutcome::Data {
                    position: pos,
                    result,
                }
            });
        }
        return;
    }

    // Slots are child index pubkeys. Each child covers a subtree.
    // Subtree size at remaining_depth r = NON_ROOT_INDEX_SLOT_CAP^r.
    let child_remaining = remaining_depth - 1;
    let mut subtree_size: u64 = 1;
    for _ in 0..=child_remaining {
        subtree_size = subtree_size.saturating_mul(NON_ROOT_INDEX_SLOT_CAP as u64);
    }

    let mut child_base = base;
    for (i, child_pk) in slots.into_iter().enumerate() {
        if child_base >= end {
            break;
        }
        // Last child of a parent may have a smaller range (due to N being
        // less than the full canonical capacity at this layer). Compute
        // the child's end as min(child_base + subtree_size, end).
        let child_end = (child_base + subtree_size).min(end);
        spawn_index_fetch(
            handle,
            tasks,
            sem.clone(),
            child_pk,
            child_remaining,
            child_base,
            child_end,
            chunk_timeout,
        );
        child_base = child_end;
        let _ = i; // suppress unused
    }
}

/// CRC-verify the reassembled output. For File mode, reads the mmap; for
/// Stdout mode, this is a no-op (bytes are downstream already). For empty
/// outputs, verifies that `expected_crc` matches `crc32c(&[])`.
fn verify_crc(output: &OutputSink, file_size: u64, expected_crc: u32) -> Result<(), String> {
    match output {
        OutputSink::File { mmap, .. } => {
            let bytes = &mmap[..file_size as usize];
            let computed = crc32c::crc32c(bytes);
            if computed != expected_crc {
                return Err(format!(
                    "CRC mismatch: expected {expected_crc:08x}, got {computed:08x}"
                ));
            }
        }
        OutputSink::EmptyFile { .. } | OutputSink::EmptyStdout => {
            let computed = crc32c::crc32c(&[]);
            if computed != expected_crc {
                return Err(format!(
                    "CRC mismatch on empty file: expected {expected_crc:08x}, got {computed:08x}"
                ));
            }
        }
        OutputSink::Stdout(_) => {
            // Streaming has already emitted; CRC mismatch is best-effort.
            // We don't recompute (would require buffering the entire file).
        }
    }
    Ok(())
}

/// Cleanup helper: drains DHT handle, awaits the runtime task, finishes the
/// reporter, and returns the exit code.
async fn cleanup(
    handle: HyperDhtHandle,
    task_handle: tokio::task::JoinHandle<
        Result<(), peeroxide_dht::hyperdht::HyperDhtError>,
    >,
    reporter: ProgressReporter,
    _need_kp: Option<KeyPair>,
    code: i32,
) -> i32 {
    reporter.finish().await;
    let _ = handle.destroy().await;
    let _ = task_handle.await;
    code
}

#[cfg(test)]
mod tests {
    // Most fetch.rs logic requires a running DHT; integration tests cover
    // the end-to-end roundtrip in `peeroxide-cli/tests/local_commands.rs`.
    use super::*;

    #[test]
    fn finalize_truncates_mapped_file_to_its_size() {
        let dir = tempfile::tempdir().unwrap();
        let temp_path = dir.path().join("temp");
        let final_path = dir.path().join("out");
        let payload = b"payload shorter than one chunk";

        let file = std::fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(true)
            .open(&temp_path)
            .unwrap();
        file.set_len(super::super::wire::DATA_PAYLOAD_MAX as u64).unwrap();
        let mut mmap = unsafe { memmap2::MmapMut::map_mut(&file).unwrap() };
        drop(file);
        mmap[..payload.len()].copy_from_slice(payload);

        OutputSink::File {
            mmap,
            file_size: payload.len() as u64,
            temp_path: temp_path.clone(),
            final_path: final_path.clone(),
        }
        .finalize()
        .unwrap();

        assert_eq!(std::fs::read(&final_path).unwrap(), payload);
        assert!(!temp_path.exists());
    }

    #[test]
    fn finalize_removes_temp_file_when_rename_fails() {
        let dir = tempfile::tempdir().unwrap();
        let temp_path = dir.path().join("temp");
        // A non-empty directory cannot be replaced by a file on any platform.
        let final_path = dir.path().join("out");
        std::fs::create_dir(&final_path).unwrap();
        std::fs::write(final_path.join("keep"), b"x").unwrap();

        let err = OutputSink::EmptyFile {
            temp_path: temp_path.clone(),
            final_path: final_path.clone(),
        }
        .finalize()
        .unwrap_err();

        assert!(err.contains("rename"), "{err}");
        assert!(!temp_path.exists());
        assert!(final_path.join("keep").exists());
    }

    // Issue #76: the tests below run `get_from_root` against an in-process
    // testnet in which one chunk is missing until the receiver's need-list
    // asks for it, the way a sender that republishes on request behaves.
    use libudx::UdxRuntime;
    use peeroxide_dht::hyperdht::{self, HyperDhtConfig, HyperDhtError, ServerEvent};
    use peeroxide_dht::rpc::DhtConfig;

    use super::super::build::build_tree_from_bytes;
    use super::super::need::decode_need_list;
    use super::super::publish::start_sender_loop;
    use super::super::wire::DATA_PAYLOAD_MAX;
    use crate::cmd::deaddrop::progress::state::Phase;

    struct Node {
        rt: UdxRuntime,
        task: tokio::task::JoinHandle<Result<(), HyperDhtError>>,
        handle: HyperDhtHandle,
        _rx: tokio::sync::mpsc::UnboundedReceiver<ServerEvent>,
    }

    async fn spawn_node(bootstrap_port: Option<u16>) -> Node {
        let rt = UdxRuntime::new().unwrap();
        let mut dht = DhtConfig::default();
        dht.bootstrap = bootstrap_port
            .map(|p| vec![format!("127.0.0.1:{p}")])
            .unwrap_or_default();
        dht.port = 0;
        dht.host = "127.0.0.1".to_string();
        dht.firewalled = false;
        let mut cfg = HyperDhtConfig::default();
        cfg.dht = dht;
        let (task, handle, rx) = hyperdht::spawn(&rt, cfg).await.unwrap();
        if bootstrap_port.is_some() {
            handle.bootstrapped().await.unwrap();
        }
        Node { rt, task, handle, _rx: rx }
    }

    /// The one record the testnet holds back until a need-list asks for it.
    enum Withheld {
        /// Data chunk at this file position.
        Data(usize),
        /// Leaf index chunk at this index; it covers 31 data positions.
        Leaf(usize),
    }

    /// Runs one `get_from_root` of `file` (a drop of 70 data chunks or fewer)
    /// and returns its exit code and the output bytes, if any. The withheld
    /// record is published only once a need-list of seq >= `serve_from_seq`
    /// covers it, or, when that is `None`, by the real sender loop.
    async fn get_with_withheld(
        file: &[u8],
        withheld: Withheld,
        serve_from_seq: Option<u64>,
        timeout: u64,
    ) -> (i32, Option<Vec<u8>>) {
        let boot = spawn_node(None).await;
        let port = boot.handle.local_port().await.unwrap();
        let _storage_a = spawn_node(Some(port)).await;
        let _storage_b = spawn_node(Some(port)).await;
        let sender = spawn_node(Some(port)).await;
        let receiver = spawn_node(Some(port)).await;
        tokio::time::sleep(Duration::from_secs(2)).await;

        let tree = Arc::new(build_tree_from_bytes(&[7u8; 32], file).unwrap());
        let root_pk = tree.root_keypair.public_key;
        sender
            .handle
            .mutable_put(&tree.root_keypair, &tree.root_encoded, 1)
            .await
            .unwrap();
        let withheld_leaf = match withheld {
            Withheld::Leaf(i) => Some(i),
            Withheld::Data(_) => None,
        };
        for (i, chunk) in tree.index_chunks.iter().enumerate() {
            if withheld_leaf == Some(i) {
                continue;
            }
            sender
                .handle
                .mutable_put(&chunk.keypair, &chunk.encoded, 1)
                .await
                .unwrap();
        }
        let withheld_data = match withheld {
            Withheld::Data(p) => Some(p),
            Withheld::Leaf(_) => None,
        };
        for (i, chunk) in tree.data_chunks.iter().enumerate() {
            if withheld_data == Some(i) {
                continue;
            }
            sender.handle.immutable_put(&chunk.encoded).await.unwrap();
        }

        // First data position the withheld record covers.
        let probe = match withheld {
            Withheld::Data(p) => p,
            Withheld::Leaf(i) => i * NON_ROOT_INDEX_SLOT_CAP,
        };
        let restore_data = withheld_data.map(|p| tree.data_chunks[p].encoded.clone());
        let restore_leaf = withheld_leaf.map(|i| {
            (tree.index_chunks[i].keypair.clone(), tree.index_chunks[i].encoded.clone())
        });
        // With no `serve_from_seq` the sender is the real `dd put` loop
        // (dispatcher and need-watcher) instead of the stand-in responder.
        let sender_state = ProgressState::new_with_wire(
            Phase::Put,
            0x02,
            Arc::from("out"),
            sender.handle.wire_counters(),
        );
        let sender_reporter = ProgressReporter::from_args(sender_state, true, false);
        let real_sender = serve_from_seq.is_none().then(|| {
            start_sender_loop(
                sender.handle.clone(),
                tree.clone(),
                sender_reporter.operation_factory(),
            )
        });
        let responder_handle = sender.handle.clone();
        let topic = need_topic(&root_pk);
        let responder = tokio::spawn(async move {
            let Some(serve_from_seq) = serve_from_seq else {
                return;
            };
            loop {
                tokio::time::sleep(Duration::from_millis(200)).await;
                let Ok(found) = responder_handle.lookup(topic).await else {
                    continue;
                };
                for result in found {
                    for peer in result.peers {
                        let Ok(Some(mv)) = responder_handle.mutable_get(&peer.public_key, 0).await
                        else {
                            continue;
                        };
                        let Ok(entries) = decode_need_list(&mv.value) else {
                            continue;
                        };
                        let covers = entries
                            .iter()
                            .any(|e| (e.start as usize) <= probe && probe < e.end as usize);
                        if mv.seq < serve_from_seq || !covers {
                            continue;
                        }
                        if let Some(bytes) = &restore_data {
                            responder_handle.immutable_put(bytes).await.unwrap();
                        }
                        if let Some((kp, bytes)) = &restore_leaf {
                            responder_handle.mutable_put(kp, bytes, 1).await.unwrap();
                        }
                        return;
                    }
                }
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out");
        let args = GetArgs {
            key: None,
            passphrase: None,
            interactive_passphrase: false,
            no_progress: true,
            output: Some(out.to_string_lossy().into_owned()),
            json: false,
            timeout,
            no_ack: true,
        };
        let state = ProgressState::new_with_wire(
            Phase::Get,
            0x02,
            Arc::from("out"),
            receiver.handle.wire_counters(),
        );
        let reporter = ProgressReporter::from_args(state.clone(), true, false);
        let Node { rt: _receiver_rt, task, handle, .. } = receiver;
        let code = tokio::time::timeout(
            Duration::from_secs(90),
            get_from_root(tree.root_encoded.clone(), root_pk, handle, task, &args, state, reporter),
        )
        .await
        .expect("get_from_root hung");
        responder.abort();
        if let Some(shutdown) = real_sender {
            shutdown.cancel();
        }
        (code, std::fs::read(&out).ok())
    }

    fn drop_of(chunks: usize) -> Vec<u8> {
        (0..chunks * DATA_PAYLOAD_MAX).map(|i| (i % 251) as u8).collect()
    }

    /// Issue #76: the last data chunk fails while every other chunk is
    /// done, so no task is left to drive the need-list cycle.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn last_data_chunk_failing_late_is_recovered_through_the_need_list() {
        let file = drop_of(5);
        let (code, out) = get_with_withheld(&file, Withheld::Data(2), Some(1), 4).await;
        assert_eq!(code, 0, "get should recover the missing chunk");
        assert_eq!(out.as_deref(), Some(file.as_slice()));
    }

    /// Issue #76: the sender answers only a need-list whose seq it has not
    /// served, so an unchanged missing set must go out again under a new seq.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn repeat_request_for_the_same_missing_set_is_published_with_a_new_seq() {
        let file = drop_of(5);
        let (code, out) = get_with_withheld(&file, Withheld::Data(2), Some(2), 4).await;
        assert_eq!(code, 0, "the second need-list should bring the chunk back");
        assert_eq!(out.as_deref(), Some(file.as_slice()));
    }

    /// Issue #76 review: a get whose missing chunk no sender ever
    /// republishes gives up after the need-list rounds instead of asking for
    /// ever.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn get_ends_with_an_error_when_nobody_answers_the_need_list() {
        let file = drop_of(5);
        let started = tokio::time::Instant::now();
        let (code, out) = get_with_withheld(&file, Withheld::Data(2), Some(u64::MAX), 2).await;
        assert_eq!(code, 1);
        assert_eq!(out, None, "an incomplete output must not be left behind");
        assert!(started.elapsed() < Duration::from_secs(60), "{:?}", started.elapsed());
    }

    /// Issue #76: a failed index chunk is retried through the need-list
    /// instead of ending the fetch.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn failed_index_chunk_is_recovered_through_the_need_list() {
        let file = drop_of(70);
        let (code, out) = get_with_withheld(&file, Withheld::Leaf(1), Some(1), 4).await;
        assert_eq!(code, 0, "get should recover the missing index chunk");
        assert_eq!(out.as_deref(), Some(file.as_slice()));
    }

    /// Issue #76 with the real `dd put` sender loop (dispatcher and
    /// `run_need_watcher`): it polls the need topic every few seconds and
    /// republishes the chunk the receiver asked for, so the get recovers a
    /// data chunk and a leaf index chunk that were missing at first.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn real_sender_republishes_a_last_chunk_the_get_asked_for() {
        let file = drop_of(5);
        let (code, out) = get_with_withheld(&file, Withheld::Data(2), None, 8).await;
        assert_eq!(code, 0, "the real sender should answer the need-list");
        assert_eq!(out.as_deref(), Some(file.as_slice()));

        let file = drop_of(70);
        let (code, out) = get_with_withheld(&file, Withheld::Leaf(1), None, 8).await;
        assert_eq!(code, 0, "the real sender should republish the leaf index chunk");
        assert_eq!(out.as_deref(), Some(file.as_slice()));
    }
}

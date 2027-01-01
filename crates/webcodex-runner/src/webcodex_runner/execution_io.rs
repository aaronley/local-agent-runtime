//! Runner-owned output draining, bounded process-tree convergence and validation evidence.
//! Native process ownership remains in `webcodex-process`; this module does not own Jobs.
use super::config::ShellConfig;
use super::output_text::{OutputTextDecoder, OutputTextSource};
use super::shell::{configured_validation_job_command, PreparedShellProfile};
use super::shutdown::lock_unpoison;
use std::io::Read;
use std::path::Path;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};
use webcodex_core::runner_protocol::{
    validation_infrastructure_failure_code, ShellJobTestCountEvidence, ShellJobValidationStep,
    VALIDATION_STEP_WAIT_FAILED_CODE,
};
use webcodex_process::{GracefulTermination, ManagedChild};

#[derive(Debug)]
pub(crate) enum OutputChunk {
    Stdout(String),
    Stderr(String),
}

pub(crate) fn spawn_reader<R: Read + Send + 'static>(
    reader: R,
    tx: mpsc::SyncSender<OutputChunk>,
    stdout: bool,
    source: OutputTextSource,
) -> std::thread::JoinHandle<bool> {
    // SSH and non-Windows local callers retain their existing drain-to-EOF contract.
    spawn_reader_inner(reader, tx, stdout, source, false)
}

#[cfg(windows)]
pub(crate) fn spawn_windows_worker_reader<R: Read + Send + 'static>(
    reader: R,
    tx: mpsc::SyncSender<OutputChunk>,
    stdout: bool,
    source: OutputTextSource,
) -> std::thread::JoinHandle<bool> {
    spawn_reader_inner(reader, tx, stdout, source, true)
}

fn spawn_reader_inner<R: Read + Send + 'static>(
    mut reader: R,
    tx: mpsc::SyncSender<OutputChunk>,
    stdout: bool,
    source: OutputTextSource,
    stop_on_disconnect: bool,
) -> std::thread::JoinHandle<bool> {
    std::thread::spawn(move || {
        // A bounded channel plus fixed-size reads prevents a fast child (or
        // one enormous line) from retaining unbounded output in the runner
        // while a transport send is slow.
        let mut buf = [0_u8; 8 * 1024];
        let mut decoder = OutputTextDecoder::new(source);
        loop {
            match reader.read(&mut buf) {
                Ok(0) => {
                    let text = decoder.push(&[], true);
                    if !text.is_empty() {
                        let sent = if stdout {
                            tx.send(OutputChunk::Stdout(text))
                        } else {
                            tx.send(OutputChunk::Stderr(text))
                        };
                        if sent.is_err() && stop_on_disconnect {
                            return false;
                        }
                    }
                    return true;
                }
                Ok(read) => {
                    let text = decoder.push(&buf[..read], false);
                    if !text.is_empty() {
                        let sent = if stdout {
                            tx.send(OutputChunk::Stdout(text))
                        } else {
                            tx.send(OutputChunk::Stderr(text))
                        };
                        // Once the consumer is gone, there is no owner for
                        // further output. Stop reading rather than draining a
                        // potentially unbounded producer after terminalization.
                        if sent.is_err() && stop_on_disconnect {
                            return false;
                        }
                    }
                }
                Err(_) => {
                    let text = decoder.push(&[], true);
                    if !text.is_empty() {
                        let _ = if stdout {
                            tx.send(OutputChunk::Stdout(text))
                        } else {
                            tx.send(OutputChunk::Stderr(text))
                        };
                    }
                    return false;
                }
            }
        }
    })
}

pub(crate) fn drain_output_chunks(
    rx: &mpsc::Receiver<OutputChunk>,
    stdout: &mut String,
    stderr: &mut String,
) {
    while let Ok(chunk) = rx.try_recv() {
        match chunk {
            OutputChunk::Stdout(text) => stdout.push_str(&text),
            OutputChunk::Stderr(text) => stderr.push_str(&text),
        }
    }
}

// The Windows Local Shell Worker shares this capacity and batch ceiling.
// A producer can refill the channel while it is being consumed. Never
// interpret a bounded channel as a bound on a drain-until-empty loop.
#[cfg(windows)]
pub(crate) const WINDOWS_WORKER_OUTPUT_BATCH: usize = 64;

#[cfg(windows)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WorkerOutputBatchEnd {
    Empty,
    Disconnected,
    Limit,
    Interrupted,
}

#[cfg(windows)]
pub(crate) fn drain_windows_worker_output_batch(
    rx: &mpsc::Receiver<OutputChunk>,
    mut should_yield: impl FnMut() -> bool,
) -> (String, String, WorkerOutputBatchEnd) {
    let mut stdout = String::new();
    let mut stderr = String::new();
    for _ in 0..WINDOWS_WORKER_OUTPUT_BATCH {
        if should_yield() {
            return (stdout, stderr, WorkerOutputBatchEnd::Interrupted);
        }
        match rx.try_recv() {
            Ok(OutputChunk::Stdout(text)) => stdout.push_str(&text),
            Ok(OutputChunk::Stderr(text)) => stderr.push_str(&text),
            Err(mpsc::TryRecvError::Empty) => return (stdout, stderr, WorkerOutputBatchEnd::Empty),
            Err(mpsc::TryRecvError::Disconnected) => {
                return (stdout, stderr, WorkerOutputBatchEnd::Disconnected)
            }
        }
    }
    (stdout, stderr, WorkerOutputBatchEnd::Limit)
}

/// Local Windows terminal drain: publish bounded batches rather than
/// accumulate an arbitrarily large tail. Only a disconnected, fully drained
/// channel plus joined EOF readers confirms output. At the original absolute
/// deadline, do not consume a new batch or silently claim complete output.
#[cfg(windows)]
pub(crate) fn drain_windows_worker_readers_until(
    readers: Vec<std::thread::JoinHandle<bool>>,
    rx: &mpsc::Receiver<OutputChunk>,
    deadline: Instant,
    publish: impl FnMut(String, String),
) -> ReaderDrainOutcome {
    drain_windows_worker_readers_with(readers, rx, deadline, publish, Instant::now)
}

#[cfg(windows)]
fn drain_windows_worker_readers_with(
    mut readers: Vec<std::thread::JoinHandle<bool>>,
    rx: &mpsc::Receiver<OutputChunk>,
    deadline: Instant,
    mut publish: impl FnMut(String, String),
    mut now: impl FnMut() -> Instant,
) -> ReaderDrainOutcome {
    let mut result = ReaderDrainOutcome::default();
    loop {
        let (out, err, end) = drain_windows_worker_output_batch(rx, || now() >= deadline);
        if !out.is_empty() || !err.is_empty() {
            publish(out, err);
        }
        let mut index = 0;
        while index < readers.len() {
            if readers[index].is_finished() {
                if !matches!(readers.swap_remove(index).join(), Ok(true)) {
                    result.failed += 1;
                }
            } else {
                index += 1;
            }
        }
        if end == WorkerOutputBatchEnd::Disconnected && readers.is_empty() && now() < deadline {
            return result;
        }
        let remaining = deadline.saturating_duration_since(now());
        if remaining.is_zero() || end == WorkerOutputBatchEnd::Interrupted {
            result.detached = readers.len();
            result.output_unconfirmed = true;
            return result;
        }
        if end != WorkerOutputBatchEnd::Limit {
            std::thread::sleep(Duration::from_millis(10).min(remaining));
        }
    }
}

#[cfg(all(test, windows))]
mod r4_tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn r4_normal_poll_yields_on_batch_limit_stop_and_deadline() {
        let (tx, rx) = mpsc::sync_channel(WINDOWS_WORKER_OUTPUT_BATCH);
        for _ in 0..WINDOWS_WORKER_OUTPUT_BATCH {
            tx.send(OutputChunk::Stdout("a".repeat(8192))).unwrap();
        }
        let mut checks = 0;
        let (out, err, end) = drain_windows_worker_output_batch(&rx, || {
            checks += 1;
            false
        });
        assert_eq!(end, WorkerOutputBatchEnd::Limit);
        assert_eq!(checks, 64);
        assert_eq!(out.len(), 64 * 8192);
        assert!(err.is_empty());
        for _ in 0..64 {
            tx.send(OutputChunk::Stderr("b".into())).unwrap();
        }
        for stop_after in [0, 3] {
            let mut checks = 0;
            let (_, err, end) = drain_windows_worker_output_batch(&rx, || {
                let stop = checks >= stop_after;
                checks += 1;
                stop
            });
            assert_eq!(end, WorkerOutputBatchEnd::Interrupted);
            assert_eq!(err.len(), stop_after);
        }
        drop(tx);
        let (_, err, end) = drain_windows_worker_output_batch(&rx, || false);
        assert_eq!(err.len(), 61);
        assert_eq!(end, WorkerOutputBatchEnd::Disconnected);
    }

    #[test]
    fn r4_original_refill_at_expired_deadline_consumes_nothing() {
        // R3 dimensions: 64 initial chunks, 4 x 512 finite producers, 8KiB.
        // They are deliberately ready to refill, but no new reads are admitted.
        for sample in 0..5 {
            let (tx, rx) = mpsc::sync_channel(WINDOWS_WORKER_OUTPUT_BATCH);
            for _ in 0..64 {
                tx.send(OutputChunk::Stdout("a".repeat(8192))).unwrap();
            }
            let (ready_tx, ready_rx) = mpsc::channel();
            let (done_tx, done_rx) = mpsc::channel();
            let mut producers = Vec::new();
            for _ in 0..4 {
                let (tx, ready, done) = (tx.clone(), ready_tx.clone(), done_tx.clone());
                producers.push(std::thread::spawn(move || {
                    ready.send(()).unwrap();
                    for _ in 0..512 {
                        if tx.send(OutputChunk::Stdout("b".repeat(8192))).is_err() {
                            break;
                        }
                    }
                    done.send(()).unwrap();
                    true
                }));
            }
            drop(tx);
            drop(ready_tx);
            drop(done_tx);
            for _ in 0..4 {
                ready_rx.recv_timeout(Duration::from_secs(1)).unwrap();
            }
            let mut bytes = 0;
            let result =
                drain_windows_worker_readers_until(producers, &rx, Instant::now(), |out, err| {
                    bytes += out.len() + err.len()
                });
            assert_eq!(bytes, 0);
            assert!(result.output_unconfirmed);
            assert_eq!(result.detached, 4);
            drop(rx);
            for _ in 0..4 {
                done_rx.recv_timeout(Duration::from_secs(1)).unwrap();
            }
            println!("R4_REFILL sample={sample} bytes={bytes} output_unconfirmed=true");
        }
    }

    #[test]
    fn r4_deadline_during_terminal_batch_preserves_published_data_and_fails_closed() {
        let (tx, rx) = mpsc::sync_channel(64);
        for _ in 0..64 {
            tx.send(OutputChunk::Stdout("a".into())).unwrap();
        }
        let clock = Cell::new(Instant::now());
        let deadline = clock.get() + Duration::from_secs(1);
        let mut published = 0;
        let result = drain_windows_worker_readers_with(
            vec![],
            &rx,
            deadline,
            |out, err| {
                published += out.len() + err.len();
                // Refill during the publish and move the clock to the deadline.
                for _ in 0..64 {
                    tx.send(OutputChunk::Stderr("b".into())).unwrap();
                }
                clock.set(deadline);
            },
            || clock.get(),
        );
        assert_eq!(published, 64);
        assert!(result.output_unconfirmed);
        let (_, err, end) = drain_windows_worker_output_batch(&rx, || false);
        assert_eq!(err.len(), 64);
        assert_eq!(end, WorkerOutputBatchEnd::Limit);
    }

    #[test]
    fn r4_normal_terminal_tail_is_lossless_and_batch_bounded() {
        let (tx, rx) = mpsc::sync_channel(64);
        let a = tx.clone();
        let b = tx.clone();
        drop(tx);
        let stdout = std::thread::spawn(move || {
            for _ in 0..137 {
                a.send(OutputChunk::Stdout("a".repeat(8192))).unwrap();
            }
            a.send(OutputChunk::Stdout("\ntest result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s\n".into())).unwrap();
            true
        });
        let stderr = std::thread::spawn(move || {
            for _ in 0..75 {
                b.send(OutputChunk::Stderr("b".repeat(8192))).unwrap();
            }
            b.send(OutputChunk::Stderr("end\n".into())).unwrap();
            true
        });
        let mut out_bytes = 0;
        let mut err_bytes = 0;
        let mut last_stdout = false;
        let mut last_stderr = false;
        let mut batches = 0;
        let summary = "\ntest result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s\n";
        let mut accumulator =
            Some(webcodex_core::cargo_test_count::CargoTestRunMetadataAccumulator::default());
        let result = drain_windows_worker_readers_until(
            vec![stdout, stderr],
            &rx,
            Instant::now() + Duration::from_secs(1),
            |out, err| {
                assert!(out.len() + err.len() <= 64 * 8192);
                batches += 1;
                out_bytes += out.len();
                err_bytes += err.len();
                last_stdout |= out.ends_with(summary);
                last_stderr |= err.ends_with("end\n");
                observe_cargo_test_count_chunks(&mut accumulator, &out, &err);
            },
        );
        assert_eq!(result, ReaderDrainOutcome::default());
        assert_eq!(out_bytes, 137 * 8192 + summary.len());
        assert_eq!(err_bytes, 75 * 8192 + 4);
        assert!(last_stdout && last_stderr && batches >= 4);
        let evidence = finish_cargo_test_count_evidence(accumulator).unwrap();
        assert_eq!(evidence.tests_run_count, Some(3));
        assert!(evidence.status.count_is_proven());
        println!("R4_NORMAL batches={batches} stdout_bytes={out_bytes} stderr_bytes={err_bytes} tests_run_count=3");
    }

    #[test]
    fn r4_terminal_real_reader_eof_read_error_and_panic() {
        struct Broken;
        impl Read for Broken {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("fixture"))
            }
        }
        let (tx, rx) = mpsc::sync_channel(64);
        let eof = spawn_reader(
            std::io::Cursor::new(b"tail\n"),
            tx.clone(),
            true,
            OutputTextSource::LocalProcess,
        );
        let broken = spawn_reader(Broken, tx, false, OutputTextSource::LocalProcess);
        let panicked = std::thread::spawn(|| -> bool { panic!("fixture panic") });
        let mut captured = String::new();
        let result = drain_windows_worker_readers_until(
            vec![eof, broken, panicked],
            &rx,
            Instant::now() + Duration::from_secs(1),
            |out, _| captured.push_str(&out),
        );
        assert_eq!(captured, "tail\n");
        assert_eq!(result.failed, 2);
        assert_eq!(result.detached, 0);
        assert!(!result.output_unconfirmed);
    }

    #[test]
    fn worker_reader_stops_when_output_consumer_disconnects() {
        struct OneRead(bool);
        impl Read for OneRead {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                assert!(!self.0, "reader must not read again after send failure");
                self.0 = true;
                // Long enough to emit text before EOF, including with UTF-8
                // detection buffering.
                buf.fill(b'x');
                Ok(buf.len())
            }
        }
        let (tx, rx) = mpsc::sync_channel(1);
        drop(rx);
        let reader =
            spawn_windows_worker_reader(OneRead(false), tx, true, OutputTextSource::LocalProcess);
        assert_eq!(reader.join().unwrap(), false);
    }

    #[test]
    fn legacy_shared_reader_drains_to_eof_after_consumer_disconnect() {
        struct FiniteReader(Arc<std::sync::atomic::AtomicUsize>);
        impl Read for FiniteReader {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                let n = self.0.fetch_add(1, Ordering::SeqCst);
                if n == 2 {
                    return Ok(0);
                }
                assert!(n < 2);
                buf.fill(b'x');
                Ok(buf.len())
            }
        }
        for source in [OutputTextSource::LocalProcess, OutputTextSource::RemoteSsh] {
            let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let (tx, rx) = mpsc::sync_channel(1);
            drop(rx);
            let reader = spawn_reader(FiniteReader(count.clone()), tx, true, source);
            assert!(reader.join().unwrap());
            assert_eq!(count.load(Ordering::SeqCst), 3);
        }
    }

    #[test]
    fn r4_terminal_does_not_treat_empty_open_channel_as_eof() {
        let (tx, rx) = mpsc::sync_channel(64);
        let clock = Cell::new(Instant::now());
        let deadline = clock.get() + Duration::from_secs(1);
        let ticks = Cell::new(0);
        let result = drain_windows_worker_readers_with(
            vec![],
            &rx,
            deadline,
            |_, _| panic!("unexpected data"),
            || {
                let n = ticks.get();
                ticks.set(n + 1);
                if n == 0 {
                    clock.get()
                } else {
                    deadline
                }
            },
        );
        assert!(result.output_unconfirmed);
        drop(tx);
    }
}

/// Drain the bounded output channel while joining reader threads until
/// `deadline`. Draining and joining must progress together: a reader can be
/// blocked in `SyncSender::send` after the child exits, so waiting for the
/// reader before draining the channel creates a terminal-output race and can
/// drop the final validation summary. Returns the number of readers detached
/// after the existing bounded cleanup deadline.
pub(crate) fn drain_and_join_reader_threads_until(
    readers: Vec<std::thread::JoinHandle<bool>>,
    rx: &mpsc::Receiver<OutputChunk>,
    stdout: &mut String,
    stderr: &mut String,
    deadline: Instant,
) -> usize {
    drain_reader_outcome_until(readers, rx, stdout, stderr, deadline).detached
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct ReaderDrainOutcome {
    pub(crate) detached: usize,
    pub(crate) failed: usize,
    #[cfg(windows)]
    pub(crate) output_unconfirmed: bool,
}

/// Separate observed EOF from read errors, panic and detached threads.
pub(crate) fn drain_reader_outcome_until(
    mut readers: Vec<std::thread::JoinHandle<bool>>,
    rx: &mpsc::Receiver<OutputChunk>,
    stdout: &mut String,
    stderr: &mut String,
    deadline: Instant,
) -> ReaderDrainOutcome {
    let mut result = ReaderDrainOutcome::default();
    loop {
        drain_output_chunks(rx, stdout, stderr);
        let mut index = 0;
        while index < readers.len() {
            if readers[index].is_finished() {
                let reader = readers.swap_remove(index);
                if !matches!(reader.join(), Ok(true)) {
                    result.failed += 1;
                }
            } else {
                index += 1;
            }
        }
        if readers.is_empty() {
            // A finished reader may have sent its final chunk just before the
            // join became observable.
            drain_output_chunks(rx, stdout, stderr);
            return result;
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            // Dropping a JoinHandle detaches it. The output channel is bounded,
            // so an abnormal pipe holder cannot retain unbounded runner memory
            // or block process shutdown.
            drain_output_chunks(rx, stdout, stderr);
            result.detached = readers.len();
            return result;
        }
        std::thread::sleep(Duration::from_millis(10).min(remaining));
    }
}

pub(crate) fn wait_failure_error(validation: bool, error: &std::io::Error) -> String {
    if validation {
        VALIDATION_STEP_WAIT_FAILED_CODE.to_string()
    } else {
        format!("failed to wait job: {error}")
    }
}

pub(crate) fn validation_failed_step(
    status: &str,
    error: Option<&str>,
    step_name: &str,
) -> Option<String> {
    (status == "failed"
        && error
            .and_then(validation_infrastructure_failure_code)
            .is_none())
    .then(|| step_name.to_string())
}

pub(crate) fn validation_module_available(
    shell: &ShellConfig,
    profile: Option<&PreparedShellProfile>,
    cwd: &Path,
    step: &ShellJobValidationStep,
    shutdown: Option<&AtomicBool>,
) -> bool {
    if step.program != "python" {
        return true;
    }
    let Some(module) = step
        .args
        .windows(2)
        .find(|p| p[0] == "-m")
        .map(|p| p[1].as_str())
    else {
        return false;
    };
    const PROBE: &str =
        "import importlib.util,sys;sys.exit(0 if importlib.util.find_spec(sys.argv[1]) else 42)";
    let args = ["-I", "-c", PROBE, module].map(str::to_string);
    let Ok(mut command) =
        configured_validation_job_command(shell, profile, &step.program, &args, cwd)
    else {
        return false;
    };
    command
        .current_dir(cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let Ok(child) =
        crate::webcodex_runner::config::spawn_background_with_default_policy(&mut command)
    else {
        return false;
    };
    let child = Arc::new(Mutex::new(child));
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let wait_result = {
            let mut child = lock_unpoison(&child);
            child.try_wait()
        };
        match wait_result {
            Ok(Some(status)) => {
                let success = status.success();
                let _ = terminate_managed_tree(&child);
                return success;
            }
            Ok(None) => {
                if shutdown.is_some_and(|flag| flag.load(Ordering::SeqCst))
                    || Instant::now() >= deadline
                {
                    let _ = terminate_managed_tree(&child);
                    return false;
                }
            }
            Err(_) => {
                let _ = terminate_managed_tree(&child);
                return false;
            }
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Forcefully terminate the entire process tree owned by a job.
///
/// The platform detail (SIGKILL to a private process group on Unix,
/// `TerminateJobObject` on Windows) stays inside `webcodex-process`.
pub(crate) fn terminate_managed_tree(child: &Arc<Mutex<ManagedChild>>) -> Result<(), String> {
    lock_unpoison(child)
        .terminate_tree()
        .map_err(|error| error.to_string())
}

/// Request graceful tree termination, escalating to force termination where the
/// platform cannot deliver a graceful signal to the whole tree (Windows Job
/// Objects). An already-exited tree is idempotent success.
pub(crate) fn request_terminate_managed_tree(
    child: &Arc<Mutex<ManagedChild>>,
) -> Result<(), String> {
    // Bind the result first so the temporary `MutexGuard` is released before
    // the match arms: the Unsupported arm re-locks the same mutex, and a guard
    // still alive across the match would deadlock that re-lock.
    let outcome = lock_unpoison(child).request_terminate_tree();
    match outcome {
        Ok(GracefulTermination::Requested | GracefulTermination::AlreadyExited) => Ok(()),
        Ok(GracefulTermination::Unsupported) => terminate_managed_tree(child),
        Err(error) => Err(error.to_string()),
    }
}

/// Wait, bounded by `deadline`, until the managed process tree is empty.
///
/// Returns `Ok(true)` when the tree exited within the budget, `Ok(false)` when
/// the deadline elapsed first, and `Err` on a platform failure. The lock is
/// held while polling, so a concurrent `terminate_tree` blocks only until this
/// bounded wait returns; nothing here waits on another thread's progress.
pub(crate) fn wait_managed_tree_exit(
    child: &Arc<Mutex<ManagedChild>>,
    deadline: Instant,
) -> Result<bool, String> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Ok(false);
    }
    lock_unpoison(child)
        .wait_tree_exit(remaining)
        .map_err(|error| error.to_string())
}

/// Non-blocking probe: is the managed process tree still running?
///
/// Opportunistically reaps the direct child so a Unix zombie is not mistaken
/// for a live tree member. A busy lock or a platform probe failure is treated
/// conservatively as "still running".
pub(crate) fn managed_tree_running(child: &Arc<Mutex<ManagedChild>>) -> bool {
    let mut guard = match child.try_lock() {
        Ok(guard) => guard,
        Err(std::sync::TryLockError::WouldBlock) => return true,
        Err(std::sync::TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
    };
    match guard.try_wait() {
        Err(_) => return true,
        // Job accounting can reach zero before the direct process handle
        // signals. Keep the Windows caller's cleanup state pending.
        #[cfg(windows)]
        Ok(None) => return true,
        Ok(_) => {}
    }
    match guard.try_tree_exit() {
        Ok(true) => false,
        Ok(false) => true,
        Err(_) => true,
    }
}

/// Complete a job step's tree lifecycle after the direct child's status has
/// been decided: give the tree a short bounded window to exit on its own,
/// force-terminate whatever remains, and confirm the tree emptied, so
/// pipe-holding descendants cannot stall the output readers forever.
pub(crate) fn cleanup_managed_tree(child: &Arc<Mutex<ManagedChild>>) {
    const NATURAL_EXIT_GRACE: Duration = Duration::from_millis(500);
    const FORCE_EXIT_GRACE: Duration = Duration::from_millis(500);
    let natural_deadline = Instant::now() + NATURAL_EXIT_GRACE;
    if !wait_managed_tree_exit(child, natural_deadline).unwrap_or(false) {
        let _ = terminate_managed_tree(child);
        let force_deadline = Instant::now() + FORCE_EXIT_GRACE;
        let _ = wait_managed_tree_exit(child, force_deadline);
    }
}

/// Windows Worker cleanup: confirm accounting and direct exit within the
/// existing 500ms natural + 500ms force budget. EOF is checked separately.
/// A failure cannot be promoted to a confirmed terminal result.
#[cfg(windows)]
pub(crate) fn close_windows_worker_tree(
    child: &Arc<Mutex<ManagedChild>>,
    force_now: bool,
) -> Result<(), String> {
    close_windows_worker_tree_with(
        Instant::now(),
        force_now,
        |deadline| {
            poll_worker_child(child, deadline, |owner| {
                owner.try_tree_exit().map_err(|e| e.to_string())
            })
        },
        |deadline| {
            if poll_worker_child(child, deadline, |owner| {
                owner
                    .terminate_tree()
                    .map(|_| true)
                    .map_err(|e| e.to_string())
            })? {
                Ok(())
            } else {
                Err("worker could not acquire process owner before cleanup deadline".into())
            }
        },
        |deadline| {
            poll_worker_child(child, deadline, |owner| {
                owner
                    .try_wait()
                    .map(|status| status.is_some())
                    .map_err(|e| e.to_string())
            })
        },
    )
}

// Never wait for a concurrent Stop holder of the child mutex beyond the
// existing cleanup deadline. Native observation calls are nonblocking.
#[cfg(windows)]
fn poll_worker_child<T>(
    child: &Mutex<T>,
    deadline: Instant,
    mut observe: impl FnMut(&mut T) -> Result<bool, String>,
) -> Result<bool, String> {
    loop {
        let observed = match child.try_lock() {
            Ok(mut guard) => observe(&mut guard)?,
            Err(std::sync::TryLockError::Poisoned(guard)) => observe(&mut guard.into_inner())?,
            Err(std::sync::TryLockError::WouldBlock) => false,
        };
        if observed {
            return Ok(true);
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Ok(false);
        }
        std::thread::sleep(Duration::from_millis(10).min(remaining));
    }
}

#[cfg(windows)]
fn close_windows_worker_tree_with(
    start: Instant,
    force_now: bool,
    mut wait_empty: impl FnMut(Instant) -> Result<bool, String>,
    mut terminate: impl FnMut(Instant) -> Result<(), String>,
    mut reap: impl FnMut(Instant) -> Result<bool, String>,
) -> Result<(), String> {
    let natural = start + Duration::from_millis(500);
    let deadline = start + Duration::from_secs(1);
    let initial = if force_now {
        Ok(false)
    } else {
        wait_empty(natural)
    };
    let mut failures = Vec::new();
    if !matches!(initial, Ok(true)) {
        if let Err(error) = initial {
            failures.push(error);
        }
        if let Err(error) = terminate(deadline) {
            failures.push(error);
        }
        match wait_empty(deadline) {
            Ok(true) => {}
            Ok(false) => failures.push("owned tree accounting did not converge".to_string()),
            Err(error) => failures.push(error),
        }
    }
    match reap(deadline) {
        Ok(true) => {}
        Ok(false) => failures.push("direct child exit was not confirmed".to_string()),
        Err(error) => failures.push(error),
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(failures.join("; "))
    }
}

#[cfg(all(test, windows))]
mod closeout_tests {
    use super::*;

    #[test]
    fn closeout_worker_cleanup_keeps_original_deadline_and_checks_direct_exit() {
        let start = Instant::now();
        for (force, natural, termination_ok, forced, reaped, expected) in [
            (false, Ok(true), true, Ok(true), Ok(true), true),
            (false, Ok(true), true, Ok(true), Ok(false), false),
            (false, Ok(false), true, Ok(true), Ok(true), true),
            (false, Ok(false), false, Ok(true), Ok(true), false),
            (false, Ok(false), true, Ok(false), Ok(true), false),
            (false, Err("query failed"), true, Ok(true), Ok(true), false),
            (true, Ok(true), true, Ok(true), Err("reap failed"), false),
            (true, Ok(true), true, Ok(true), Ok(true), true),
        ] {
            let mut calls = Vec::new();
            let result = close_windows_worker_tree_with(
                start,
                force,
                |d| {
                    calls.push(d);
                    if d == start + Duration::from_millis(500) {
                        natural.map_err(str::to_string)
                    } else {
                        assert_eq!(d, start + Duration::from_secs(1));
                        forced.map_err(str::to_string)
                    }
                },
                |d| {
                    assert_eq!(d, start + Duration::from_secs(1));
                    if termination_ok {
                        Ok(())
                    } else {
                        Err("terminate failed".into())
                    }
                },
                |d| {
                    assert_eq!(d, start + Duration::from_secs(1));
                    reaped.map_err(str::to_string)
                },
            );
            assert_eq!(result.is_ok(), expected);
            assert_eq!(
                calls.len(),
                if force || matches!(natural, Ok(true)) {
                    1
                } else {
                    2
                }
            );
        }
    }

    #[test]
    fn closeout_worker_busy_owner_is_unconfirmed_at_deadline() {
        let owner = Mutex::new(0u32);
        let held = owner.lock().unwrap();
        assert!(!poll_worker_child(&owner, Instant::now(), |_| panic!(
            "busy owner cannot be inspected"
        ))
        .unwrap());
        drop(held);
        assert!(poll_worker_child(&owner, Instant::now(), |value| {
            *value += 1;
            Ok(true)
        })
        .unwrap());
        assert_eq!(*owner.lock().unwrap(), 1);
    }

    #[test]
    fn closeout_reader_distinguishes_eof_error_panic_and_detach() {
        struct Broken;
        impl Read for Broken {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("fixture read failure"))
            }
        }
        let (tx, rx) = mpsc::sync_channel(4);
        let eof = spawn_reader(
            std::io::Cursor::new(b"ok"),
            tx.clone(),
            true,
            OutputTextSource::LocalProcess,
        );
        let failed = spawn_reader(Broken, tx.clone(), false, OutputTextSource::LocalProcess);
        drop(tx);
        let panic_reader = std::thread::spawn(|| -> bool { panic!("fixture panic") });
        let (release, wait) = mpsc::channel();
        let blocked = std::thread::spawn(move || {
            let _ = wait.recv();
            true
        });
        let mut out = String::new();
        let mut err = String::new();
        let result = drain_reader_outcome_until(
            vec![eof, failed, panic_reader],
            &rx,
            &mut out,
            &mut err,
            Instant::now() + Duration::from_secs(1),
        );
        assert_eq!(out, "ok");
        assert_eq!(
            result,
            ReaderDrainOutcome {
                detached: 0,
                failed: 2,
                output_unconfirmed: false,
            }
        );
        let result =
            drain_reader_outcome_until(vec![blocked], &rx, &mut out, &mut err, Instant::now());
        release.send(()).unwrap();
        assert_eq!(
            result,
            ReaderDrainOutcome {
                detached: 1,
                failed: 0,
                output_unconfirmed: false,
            }
        );
    }
}

/// Best-effort bounded reap of the direct child. Returns `Ok(true)` once the
/// direct child has been reaped, `Ok(false)` if the deadline elapsed first
/// (including when another thread reaped it concurrently), and `Err` on a wait
/// failure. The lock is only ever taken briefly with `try_lock`.
pub(crate) fn reap_managed_direct_child(
    child: &Arc<Mutex<ManagedChild>>,
    deadline: Instant,
) -> Result<bool, String> {
    loop {
        let mut guard = match child.try_lock() {
            Ok(guard) => guard,
            Err(std::sync::TryLockError::WouldBlock) => return Ok(false),
            Err(std::sync::TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
        };
        match guard.try_wait() {
            Ok(Some(_)) => return Ok(true),
            Ok(None) => {}
            Err(error) => return Err(error.to_string()),
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Ok(false);
        }
        std::thread::sleep(Duration::from_millis(10).min(remaining));
    }
}

pub(crate) fn observe_cargo_test_count_chunks(
    accumulator: &mut Option<webcodex_core::cargo_test_count::CargoTestRunMetadataAccumulator>,
    stdout: &str,
    stderr: &str,
) {
    if let Some(accumulator) = accumulator.as_mut() {
        accumulator.push_stdout_chunk(stdout);
        accumulator.push_stderr_chunk(stderr);
    }
}

pub(crate) fn finish_cargo_test_count_evidence(
    accumulator: Option<webcodex_core::cargo_test_count::CargoTestRunMetadataAccumulator>,
) -> Option<ShellJobTestCountEvidence> {
    accumulator.map(|accumulator| {
        let metadata = accumulator.finish();
        ShellJobTestCountEvidence {
            tests_passed: None,
            tests_failed: None,
            tests_detected: metadata.tests_detected,
            tests_run_count: metadata.tests_run_count,
            status: metadata.count_evidence_status,
        }
    })
}

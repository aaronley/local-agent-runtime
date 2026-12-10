//! Test-only observations of real Windows Worker boundaries.
use super::*;
use std::sync::OnceLock;
#[link(name = "kernel32")]
unsafe extern "system" {
    fn QueryPerformanceCounter(value: *mut i64) -> i32;
    fn QueryPerformanceFrequency(value: *mut i64) -> i32;
}
pub(super) fn qpc() -> i64 {
    let mut v = 0;
    assert_ne!(unsafe { QueryPerformanceCounter(&mut v) }, 0);
    v
}
pub(super) fn frequency() -> i64 {
    let mut v = 0;
    assert_ne!(unsafe { QueryPerformanceFrequency(&mut v) }, 0);
    assert!(v > 0);
    v
}
#[derive(Default)]
pub(super) struct Capture {
    pub(super) stdout: String,
    pub(super) stderr: String,
    pub(super) events: Vec<String>,
    pub(super) accepted: Vec<(String, bool, Option<u64>)>,
    pub(super) attempted_terminal: usize,
    pub(super) overflow: bool,
    pub(super) start_before: i64,
    pub(super) start_after: i64,
    pub(super) budget_secs: u64,
    pub(super) stop_before: Option<i64>,
    pub(super) stop_after: Option<i64>,
    pub(super) cleanup: Option<(bool, usize, usize, bool)>,
    pub(super) native: Option<(u32, bool, bool)>,
    pub(super) inject: bool,
    pub(super) native_io: Option<super::p1_native_io::NativeIo>,
    pub(super) native_error: Option<String>,
}
static CAP: OnceLock<Mutex<Option<(String, Capture)>>> = OnceLock::new();
fn slot() -> &'static Mutex<Option<(String, Capture)>> {
    CAP.get_or_init(|| Mutex::new(None))
}
fn with(id: &str, f: impl FnOnce(&mut Capture)) {
    if !id.starts_with("p1-guarded-") {
        return;
    }
    if let Some((active, cap)) = slot().lock().unwrap().as_mut() {
        if active == id {
            f(cap);
        }
    }
}
pub(super) fn arm(id: &str, inject: bool) {
    let mut state = slot().lock().unwrap();
    assert!(state.is_none());
    *state = Some((
        id.to_owned(),
        Capture {
            inject,
            native_io: id
                .starts_with("p1-guarded-native-")
                .then(super::p1_native_io::NativeIo::new),
            ..Default::default()
        },
    ));
}
pub(super) fn take(id: &str) -> Capture {
    let (actual, cap) = slot().lock().unwrap().take().unwrap();
    assert_eq!(actual, id);
    cap
}
pub(super) fn start_before(id: &str) {
    with(id, |c| c.start_before = qpc());
}
pub(super) fn start_after(id: &str, budget: u64) {
    with(id, |c| {
        c.start_after = qpc();
        c.budget_secs = budget;
    });
}
fn observe(c: &mut Capture, label: &'static str) {
    if let Some(io) = c.native_io.as_mut() {
        if let Err(e) = io.sample(label, true) {
            c.native_error = Some(e.to_string());
        }
    }
}
pub(super) fn store_stop(id: &str, flag: &AtomicBool) {
    let mut stored = false;
    with(id, |c| {
        observe(c, "stop-before");
        c.stop_before = Some(qpc());
        flag.store(true, Ordering::SeqCst);
        c.stop_after = Some(qpc());
        observe(c, "stop-after");
        stored = true;
    });
    if !stored {
        flag.store(true, Ordering::SeqCst);
    }
}
pub(super) fn timeout_boundary(id: &str) {
    with(id, |c| observe(c, "timeout-after"));
}
pub(super) fn gate_reader<R>(id: &str, inner: R) -> super::p1_native_io::GateReader<R> {
    let mut gate = None;
    let mut progress_gate = None;
    with(id, |c| {
        if let Some(io) = c.native_io.as_ref() {
            gate = Some(Arc::clone(&io.gate));
            progress_gate = Some(Arc::clone(&io.progress_gate));
        }
    });
    super::p1_native_io::GateReader::new(inner, gate, progress_gate)
}
pub(super) fn attach_native(id: &str, pid: u32, tids: [u32; 2]) -> std::io::Result<()> {
    let mut result = Err(std::io::Error::other("missing observer"));
    with(id, |c| {
        if let Some(io) = c.native_io.as_mut() {
            result = io.attach(pid, tids);
        }
    });
    result
}
pub(super) fn sample_native(
    id: &str,
    label: &'static str,
    record_false: bool,
) -> std::io::Result<[bool; 2]> {
    let mut result = Err(std::io::Error::other("missing observer"));
    with(id, |c| {
        if let Some(io) = c.native_io.as_mut() {
            result = io.sample(label, record_false);
        }
    });
    result
}
pub(super) fn grant_native_progress(id: &str) {
    with(id, |c| {
        let io = c.native_io.as_mut().expect("native observer missing");
        assert!(io.progress_grant.is_none());
        let armed = io.samples.last().expect("pending sample missing");
        assert_eq!(armed.label, "armed-before");
        assert_eq!(armed.pending, [true, true]);
        io.progress_grant = Some(qpc());
        io.progress_gate.store(true, Ordering::Release);
    });
}
pub(super) fn native_progress_received(id: &str) -> [Option<i64>; 2] {
    let mut received = [None, None];
    with(id, |c| {
        if let Some(io) = c.native_io.as_ref() {
            received = io.progress_received;
        }
    });
    received
}
pub(super) fn event(id: &str, name: &str) {
    with(id, |c| {
        if name == "tree_decision_reader_begin" {
            if let Some(io) = c.native_io.as_ref() {
                io.gate.store(true, Ordering::Release);
            }
        }
        if c.events.len() >= 8192 {
            c.overflow = true;
        } else {
            c.events.push(format!("{}\t{}", qpc(), name));
        }
    });
}
pub(super) fn attempted(id: &str, finished: bool) {
    with(id, |c| {
        if finished {
            c.attempted_terminal += 1;
        }
    });
}
pub(super) fn capture_chunks(id: &str, stdout: Option<&str>, stderr: Option<&str>) {
    with(id, |c| {
        for (data, dest) in [(stdout, &mut c.stdout), (stderr, &mut c.stderr)] {
            if let Some(data) = data {
                if dest.len().saturating_add(data.len()) > 20 * 1024 * 1024 {
                    c.overflow = true;
                } else {
                    dest.push_str(data);
                }
            }
        }
        if let Some(io) = c.native_io.as_mut() {
            // Timestamp actual Worker receipt, not the fixture's claim that
            // it wrote. The additional frame is only admitted after pending.
            for (i, len) in [c.stdout.len(), c.stderr.len()].into_iter().enumerate() {
                if len >= 2 * 8192 && io.progress_received[i].is_none() {
                    assert!(io.progress_grant.is_some());
                    io.progress_received[i] = Some(qpc());
                }
            }
        }
    });
}
pub(super) fn accepted(id: &str, update: &RunnerJobUpdateRequest) {
    with(id, |c| {
        if c.accepted.len() >= 8192 {
            c.overflow = true;
        } else {
            c.accepted
                .push((update.status.clone(), update.finished, update.update_seq));
        }
    });
}
pub(super) fn cleanup(
    id: &str,
    tree_ok: bool,
    detached: usize,
    failed: usize,
    unknown: bool,
    child: &Arc<Mutex<ManagedChild>>,
) {
    with(id, |c| {
        c.cleanup = Some((tree_ok, detached, failed, unknown));
        let mut owner = child.lock().unwrap();
        c.native = Some((
            owner.id(),
            owner.try_tree_exit().unwrap_or(false),
            owner.try_wait().is_ok_and(|s| s.is_some()),
        ));
    });
}
pub(super) fn inject_reader_unknown(id: &str) -> bool {
    let mut inject = false;
    with(id, |c| inject = c.inject);
    inject
}

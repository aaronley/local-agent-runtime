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
pub(super) fn stop_before(id: &str) {
    with(id, |c| c.stop_before = Some(qpc()));
}
pub(super) fn stop_after(id: &str) {
    with(id, |c| c.stop_after = Some(qpc()));
}
pub(super) fn event(id: &str, name: &str) {
    with(id, |c| {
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

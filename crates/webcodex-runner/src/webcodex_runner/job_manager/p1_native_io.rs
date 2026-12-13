//! Test-only deterministic backpressure and native thread observations.
use super::*;
use std::{
    io::{self, Read},
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{WAIT_OBJECT_0, WAIT_TIMEOUT},
    System::Threading::{
        GetProcessIdOfThread, GetThreadIOPendingFlag, GetThreadId, OpenThread, WaitForSingleObject,
        THREAD_QUERY_INFORMATION,
    },
};
const PREFIX: usize = 8192;
const SYNCHRONIZE: u32 = 0x00100000;

#[derive(Debug)]
pub(super) struct Sample {
    pub(super) label: &'static str,
    pub(super) before: i64,
    pub(super) after: i64,
    pub(super) pending: [bool; 2],
}
pub(super) struct NativeIo {
    pub(super) gate: Arc<AtomicBool>,
    pub(super) progress_gate: Arc<AtomicBool>,
    pub(super) progress_grant: Option<i64>,
    pub(super) progress_received: [Option<i64>; 2],
    pub(super) pid: u32,
    pub(super) tids: [u32; 2],
    handles: Option<[OwnedHandle; 2]>,
    pub(super) samples: Vec<Sample>,
}
impl NativeIo {
    pub(super) fn new() -> Self {
        Self {
            gate: Arc::new(AtomicBool::new(false)),
            progress_gate: Arc::new(AtomicBool::new(false)),
            progress_grant: None,
            progress_received: [None, None],
            pid: 0,
            tids: [0, 0],
            handles: None,
            samples: Vec::new(),
        }
    }
    pub(super) fn attach(&mut self, pid: u32, tids: [u32; 2]) -> io::Result<()> {
        if self.handles.is_some() || pid == 0 || tids[0] == tids[1] || tids.contains(&0) {
            return Err(io::Error::other("invalid native observation identity"));
        }
        let open = |tid| -> io::Result<OwnedHandle> {
            let raw = unsafe { OpenThread(THREAD_QUERY_INFORMATION | SYNCHRONIZE, 0, tid) };
            if raw.is_null() {
                return Err(io::Error::last_os_error());
            }
            let h = unsafe { OwnedHandle::from_raw_handle(raw) };
            if unsafe { GetProcessIdOfThread(raw) } != pid
                || unsafe { GetThreadId(raw) } != tid
                || unsafe { WaitForSingleObject(raw, 0) } != WAIT_TIMEOUT
            {
                return Err(io::Error::other("thread not live in direct owned fixture"));
            }
            Ok(h)
        };
        self.handles = Some([open(tids[0])?, open(tids[1])?]);
        self.pid = pid;
        self.tids = tids;
        Ok(())
    }
    pub(super) fn sample(
        &mut self,
        label: &'static str,
        record_false: bool,
    ) -> io::Result<[bool; 2]> {
        let hs = self
            .handles
            .as_ref()
            .ok_or_else(|| io::Error::other("native writer not attached"))?;
        let before = super::p1_observer::qpc();
        let mut pending = [false; 2];
        for (i, h) in hs.iter().enumerate() {
            let mut value = 0;
            if unsafe { GetThreadIOPendingFlag(h.as_raw_handle(), &mut value) } == 0 {
                return Err(io::Error::last_os_error());
            }
            pending[i] = value != 0;
        }
        let after = super::p1_observer::qpc();
        if record_false || pending == [true, true] {
            self.samples.push(Sample {
                label,
                before,
                after,
                pending,
            });
        }
        Ok(pending)
    }
    pub(super) fn threads_signaled(&self) -> bool {
        self.handles.as_ref().is_some_and(|hs| {
            hs.iter()
                .all(|h| unsafe { WaitForSingleObject(h.as_raw_handle(), 0) } == WAIT_OBJECT_0)
        })
    }
}

pub(super) struct GateReader<R> {
    inner: R,
    gate: Option<Arc<AtomicBool>>,
    progress_gate: Option<Arc<AtomicBool>>,
    read_bytes: usize,
    deadline: Instant,
}
impl<R> GateReader<R> {
    pub(super) fn new(
        inner: R,
        gate: Option<Arc<AtomicBool>>,
        progress_gate: Option<Arc<AtomicBool>>,
    ) -> Self {
        Self {
            inner,
            gate,
            progress_gate,
            read_bytes: 0,
            deadline: Instant::now() + Duration::from_secs(8),
        }
    }
}
impl<R: Read> Read for GateReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if let Some(gate) = &self.gate {
            while !gate.load(Ordering::Acquire) {
                // Initial prefix only. After both writers are independently
                // observed pending, permit exactly one additional frame of
                // the same native write; hold the remainder until cleanup.
                let limit = if self
                    .progress_gate
                    .as_ref()
                    .is_some_and(|g| g.load(Ordering::Acquire))
                {
                    2 * PREFIX
                } else {
                    PREFIX
                };
                if self.read_bytes < limit {
                    let len = (limit - self.read_bytes).min(buf.len());
                    let n = self.inner.read(&mut buf[..len])?;
                    self.read_bytes += n;
                    return Ok(n);
                }
                if Instant::now() >= self.deadline {
                    return Err(io::Error::other("test backpressure release deadline"));
                }
                std::thread::sleep(Duration::from_millis(1));
            }
        }
        self.inner.read(buf)
    }
}

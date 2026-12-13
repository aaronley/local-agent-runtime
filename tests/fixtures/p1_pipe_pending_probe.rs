//! Isolated native-I/O observation probe. No Runner/Worker hooks or external processes.
//! A single owned writer issues exactly one synchronous WriteFile. With the
//! read end held open and no reads, positive pending observations on both
//! sides of a marker concern the same request. This is a capability probe,
//! not evidence that a production Worker has passed Stop/Timeout.
#![cfg(windows)]

use std::fs::File;
use std::io::{self, Read};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr::{null, null_mut};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};
use windows_sys::Win32::Storage::FileSystem::WriteFile;
use windows_sys::Win32::System::Pipes::CreatePipe;
use windows_sys::Win32::System::Threading::GetThreadIOPendingFlag;

const PAYLOAD: usize = 1024 * 1024;
const BUDGET: Duration = Duration::from_secs(2);

fn pending<T>(thread: &thread::JoinHandle<T>) -> io::Result<bool> {
    let mut value = 0;
    let ok = unsafe { GetThreadIOPendingFlag(thread.as_raw_handle(), &mut value) };
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(value != 0)
    }
}

fn run() -> io::Result<()> {
    let mut read = null_mut();
    let mut write = null_mut();
    if unsafe { CreatePipe(&mut read, &mut write, null(), 4096) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // Noninheritable, exclusively owned endpoints created for this probe.
    let mut reader = File::from(unsafe { OwnedHandle::from_raw_handle(read) });
    let writer = unsafe { OwnedHandle::from_raw_handle(write) };
    let (ready_tx, ready_rx) = mpsc::channel();
    let (go_tx, go_rx) = mpsc::channel();
    let (done_tx, done_rx) = mpsc::channel();
    let worker = thread::spawn(move || -> io::Result<u32> {
        let data = vec![b'P'; PAYLOAD];
        ready_tx.send(()).map_err(io::Error::other)?;
        go_rx.recv_timeout(BUDGET).map_err(io::Error::other)?;
        let mut written = 0;
        // No other I/O is issued by this thread after the gate opens.
        let ok = unsafe {
            WriteFile(
                writer.as_raw_handle(),
                data.as_ptr(),
                PAYLOAD as u32,
                &mut written,
                null_mut(),
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        done_tx.send(()).map_err(io::Error::other)?;
        Ok(written)
    });

    ready_rx.recv_timeout(BUDGET).map_err(io::Error::other)?;
    assert!(
        !pending(&worker)?,
        "negative control: idle thread has pending I/O"
    );
    println!("IDLE_PENDING=false");
    go_tx.send(()).map_err(io::Error::other)?;
    let deadline = Instant::now() + BUDGET;
    while !pending(&worker)? {
        assert!(
            !worker.is_finished(),
            "write completed without observable pressure"
        );
        assert!(
            Instant::now() < deadline,
            "no native pending observation before deadline"
        );
        thread::yield_now();
    }
    let first = Instant::now();
    // The main thread has performed no read, and the only possible write
    // is the one above. This marker is not a real Worker control event.
    let marker = Instant::now();
    assert!(matches!(done_rx.try_recv(), Err(mpsc::TryRecvError::Empty)));
    assert!(
        pending(&worker)?,
        "second native pending observation absent"
    );
    let second = Instant::now();
    println!(
        "PENDING_BEFORE=true PENDING_AFTER=true marker_between={} elapsed_us={}",
        first <= marker && marker <= second,
        second.duration_since(first).as_micros()
    );

    let mut data = Vec::new();
    reader.read_to_end(&mut data)?;
    let written = worker
        .join()
        .map_err(|_| io::Error::other("writer panicked"))??;
    done_rx.recv_timeout(BUDGET).map_err(io::Error::other)?;
    assert_eq!(written as usize, PAYLOAD);
    assert_eq!(data.len(), PAYLOAD);
    assert!(data.iter().all(|&b| b == b'P'));
    println!("RELEASE_WRITE_COMPLETE=true bytes={written} payload_exact=true");
    println!("NATIVE_PIPE_PENDING_CAPABILITY=PASS");
    Ok(())
}

fn main() -> io::Result<()> {
    run()
}

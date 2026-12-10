//! Direct, owned native Worker fixture. No children, network or external I/O.
//! Each writer sends a numbered prefix, waits at a barrier, then issues
//! exactly one synchronous WriteFile containing 128 numbered logical frames.
#![cfg(windows)]
use std::{
    fs::{self, OpenOptions},
    io::{self, Write},
    os::windows::io::AsRawHandle,
    path::PathBuf,
    sync::{mpsc, Arc, Barrier},
    thread,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Storage::FileSystem::{GetFileType, WriteFile, FILE_TYPE_PIPE},
    System::Threading::GetCurrentThreadId,
};
const PREFIX: usize = 8192;
const PAYLOAD: usize = 1024 * 1024;
fn frame(nonce: &str, stream: &str, byte: u8, seq: usize) -> Vec<u8> {
    let mut data = vec![byte; PREFIX];
    let tag = format!("P1:{nonce}:{stream}:{seq:04}:");
    data[..tag.len()].copy_from_slice(tag.as_bytes());
    data[PREFIX - 1] = b'\n';
    data
}
fn write_once(raw: std::os::windows::io::RawHandle, data: &[u8]) -> io::Result<()> {
    let mut written = 0;
    let ok = unsafe {
        WriteFile(
            raw,
            data.as_ptr(),
            data.len() as u32,
            &mut written,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    if written as usize != data.len() {
        return Err(io::Error::other("short native write"));
    }
    Ok(())
}
fn run() -> io::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 3
        || args[1] != "--native-pipe"
        || args[2].len() != 32
        || !args[2].bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(io::Error::other("unexpected fixture args"));
    }
    let nonce = args[2].clone();
    let ready = PathBuf::from(
        std::env::var_os("P1_NATIVE_READY").ok_or_else(|| io::Error::other("missing ready"))?,
    );
    let go = PathBuf::from(
        std::env::var_os("P1_NATIVE_GO").ok_or_else(|| io::Error::other("missing go"))?,
    );
    if !ready.is_absolute()
        || !go.is_absolute()
        || ready.parent() != go.parent()
        || ready.exists()
        || go.exists()
    {
        return Err(io::Error::other("invalid handshake paths"));
    }
    thread::spawn(|| {
        thread::sleep(Duration::from_secs(8));
        std::process::exit(124);
    });
    let barrier = Arc::new(Barrier::new(3));
    let (tx, rx) = mpsc::channel();
    let mut threads = Vec::new();
    for (stream, byte) in [("stdout", b'x'), ("stderr", b'y')] {
        let nonce = nonce.clone();
        let barrier = barrier.clone();
        let tx = tx.clone();
        threads.push(thread::spawn(move || -> io::Result<()> {
            let raw = if stream == "stdout" {
                io::stdout().as_raw_handle()
            } else {
                io::stderr().as_raw_handle()
            };
            if unsafe { GetFileType(raw) } != FILE_TYPE_PIPE {
                return Err(io::Error::other("not a pipe"));
            }
            write_once(raw, &frame(&nonce, stream, byte, 0))?;
            tx.send((stream, unsafe { GetCurrentThreadId() }))
                .map_err(io::Error::other)?;
            let mut payload = Vec::with_capacity(PAYLOAD);
            for seq in 1..=PAYLOAD / PREFIX {
                payload.extend(frame(&nonce, stream, byte, seq));
            }
            assert_eq!(payload.len(), PAYLOAD);
            barrier.wait();
            // No other native I/O on this thread between barrier and exit.
            write_once(raw, &payload)
        }));
    }
    drop(tx);
    let a = rx
        .recv_timeout(Duration::from_secs(4))
        .map_err(io::Error::other)?;
    let b = rx
        .recv_timeout(Duration::from_secs(4))
        .map_err(io::Error::other)?;
    let (out, err) = if a.0 == "stdout" {
        (a.1, b.1)
    } else {
        (b.1, a.1)
    };
    if out == err {
        return Err(io::Error::other("duplicate writer identity"));
    }
    {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&ready)?;
        writeln!(file, "{}\t{}\t{}\t{}", std::process::id(), nonce, out, err)?;
        file.flush()?;
    }
    let deadline = Instant::now() + Duration::from_secs(4);
    loop {
        match fs::read_to_string(&go) {
            Ok(value) if value == nonce => break,
            Ok(value) if value.is_empty() && Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(1))
            }
            Ok(_) => return Err(io::Error::other("bad go nonce")),
            Err(e) if e.kind() == io::ErrorKind::NotFound && Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(1))
            }
            Err(e) => return Err(e),
        }
    }
    barrier.wait();
    for t in threads {
        t.join().map_err(|_| io::Error::other("writer panic"))??;
    }
    // The test requires the writes to stay pending through control. If both
    // complete naturally, the test must fail; do not mask this with a sleep.
    Ok(())
}
fn main() -> io::Result<()> {
    run()
}

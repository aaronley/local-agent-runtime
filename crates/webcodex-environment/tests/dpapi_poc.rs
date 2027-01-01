#![cfg(windows)]
//! Wave 0 PoC for the Windows DPAPI primitive (U-3).
//!
//! Proves that current-user scoped `CryptProtectData` / `CryptUnprotectData`
//! (a) round-trips exact bytes without UI, and (b) fails closed when the
//! ciphertext is tampered with (one bit flipped).

use windows_sys::Win32::Foundation::{GetLastError, LocalFree, HLOCAL};
use windows_sys::Win32::Security::Cryptography::{
    CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
};

struct OutputBlob(CRYPT_INTEGER_BLOB);

impl OutputBlob {
    fn empty() -> Self {
        Self(CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: std::ptr::null_mut(),
        })
    }

    fn as_slice(&self) -> &[u8] {
        if self.0.cbData == 0 || self.0.pbData.is_null() {
            &[]
        } else {
            // SAFETY: DPAPI allocated `cbData` readable bytes and owns them
            // until the RAII guard frees the block.
            unsafe { std::slice::from_raw_parts(self.0.pbData, self.0.cbData as usize) }
        }
    }
}

impl Drop for OutputBlob {
    fn drop(&mut self) {
        if !self.0.pbData.is_null() {
            // SAFETY: `pbData` was allocated by DPAPI with LocalAlloc and is
            // freed exactly once here.
            unsafe {
                LocalFree(self.0.pbData as HLOCAL);
            }
        }
    }
}

fn input_blob(bytes: &[u8]) -> CRYPT_INTEGER_BLOB {
    CRYPT_INTEGER_BLOB {
        cbData: bytes.len() as u32,
        pbData: bytes.as_ptr() as *mut u8,
    }
}

fn protect(plaintext: &[u8]) -> Result<OutputBlob, u32> {
    let input = input_blob(plaintext);
    let mut output = OutputBlob::empty();
    // SAFETY: input points to a live slice for the call; optional entropy and
    // prompt structs are absent; output receives a LocalAlloc block owned by
    // the returned RAII guard.
    let ok = unsafe {
        CryptProtectData(
            &input,
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output.0,
        )
    };
    if ok == 0 {
        return Err(unsafe { GetLastError() });
    }
    Ok(output)
}

fn unprotect(ciphertext: &[u8]) -> Result<OutputBlob, u32> {
    let input = input_blob(ciphertext);
    let mut output = OutputBlob::empty();
    // SAFETY: input points to a live slice for the call; the optional
    // description output pointer is omitted; output receives a LocalAlloc
    // block owned by the returned RAII guard.
    let ok = unsafe {
        CryptUnprotectData(
            &input,
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output.0,
        )
    };
    if ok == 0 {
        return Err(unsafe { GetLastError() });
    }
    Ok(output)
}

#[test]
fn dpapi_round_trip_and_tamper_fail_closed() {
    let plaintext = b"webcodex-w0-poc-dpapi-secret-payload-2026-12-31";
    let ciphertext = protect(plaintext).expect("CryptProtectData must succeed as current user");
    let encrypted = ciphertext.as_slice().to_vec();
    assert!(!encrypted.is_empty(), "ciphertext must not be empty");
    assert_ne!(
        encrypted.as_slice(),
        plaintext.as_slice(),
        "ciphertext must differ from plaintext"
    );

    let decrypted = unprotect(&encrypted).expect("CryptUnprotectData must succeed for owner");
    assert_eq!(decrypted.as_slice(), plaintext);
    println!(
        "U-3 DPAPI: round-trip ok (plaintext={} bytes, ciphertext={} bytes)",
        plaintext.len(),
        encrypted.len()
    );

    // Flipping a single bit anywhere in the DPAPI blob must fail closed:
    // the integrity check (HMAC) rejects the blob and no plaintext is
    // returned.
    let flip_offsets = [0usize, encrypted.len() / 2, encrypted.len() - 1];
    for offset in flip_offsets {
        let mut tampered = encrypted.clone();
        tampered[offset] ^= 0x01;
        match unprotect(&tampered) {
            Ok(output) => panic!(
                "tampered ciphertext at offset {offset} unexpectedly decrypted ({} bytes)",
                output.as_slice().len()
            ),
            Err(code) => {
                assert_ne!(
                    code, 0,
                    "failed CryptUnprotectData must report a Win32 error"
                );
                println!("U-3 DPAPI: tampered offset {offset} rejected with Win32 error {code}");
            }
        }
    }
}

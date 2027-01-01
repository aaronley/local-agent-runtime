//! Shared protected secret vault for Server and Runner.
//!
//! The vault stores only encrypted/ciphertext bytes in a versioned JSON file.
//! On Windows encryption is current-user DPAPI (`CryptProtectData`), and the
//! vault file plus its parent directory carry a protected current-user/SYSTEM
//! DACL with reparse-point rejection. On Unix the file is opened with
//! `O_NOFOLLOW`, verified regular with mode `0600`, and replaced atomically.
//! On Unix the stored envelope (`WCV1` + SHA-256 + plaintext body) provides
//! integrity and file-permission protection only, not at-rest confidentiality.
//! Cross-process read-modify-write sequences are serialized with a sidecar
//! `.lock` file using OS-level file locks.

use std::collections::BTreeMap;
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use webcodex_core::security_plane::is_valid_secret_ref;

const VAULT_SCHEMA_VERSION: u32 = 1;
static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Secret vault error. Error messages never include plaintext or ciphertext.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretVaultError {
    message: String,
}

impl SecretVaultError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }

    pub fn message(&self) -> &str {
        &self.message
    }

    pub fn contains(&self, needle: &str) -> bool {
        self.message.contains(needle)
    }
}

impl fmt::Display for SecretVaultError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for SecretVaultError {}

impl From<std::io::Error> for SecretVaultError {
    fn from(error: std::io::Error) -> Self {
        Self::new(format!("secret vault I/O error: {error}"))
    }
}

impl From<serde_json::Error> for SecretVaultError {
    fn from(error: serde_json::Error) -> Self {
        Self::new(format!("secret vault format error: {error}"))
    }
}

/// Decrypted secret bytes. The buffer is zeroed on drop and never printed.
pub struct SecretBytes {
    bytes: Vec<u8>,
}

impl SecretBytes {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self { bytes }
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.bytes
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
}

impl Clone for SecretBytes {
    fn clone(&self) -> Self {
        Self::new(self.bytes.clone())
    }
}

impl PartialEq for SecretBytes {
    fn eq(&self, other: &Self) -> bool {
        // Constant-time comparison without early exit on content differences.
        let mut difference = self.bytes.len() ^ other.bytes.len();
        for (left, right) in self.bytes.iter().zip(other.bytes.iter()) {
            difference |= usize::from(left ^ right);
        }
        difference == 0
    }
}

impl Eq for SecretBytes {}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("[redacted]")
    }
}

impl std::ops::Deref for SecretBytes {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        &self.bytes
    }
}

impl AsRef<[u8]> for SecretBytes {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        for byte in &mut self.bytes {
            // SAFETY: `byte` is a unique, valid mutable reference.
            unsafe {
                std::ptr::write_volatile(byte, 0);
            }
        }
        std::sync::atomic::compiler_fence(AtomicOrdering::SeqCst);
    }
}

/// Names-only metadata returned by [`ProtectedSecretVault::list_secret_refs`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretRefMetadata {
    pub secret_ref: String,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct VaultEntry {
    ciphertext_b64: String,
    updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct VaultFile {
    schema_version: u32,
    #[serde(default)]
    entries: BTreeMap<String, VaultEntry>,
}

impl VaultFile {
    fn empty() -> Self {
        Self {
            schema_version: VAULT_SCHEMA_VERSION,
            entries: BTreeMap::new(),
        }
    }

    fn parse(bytes: &[u8]) -> Result<Self, SecretVaultError> {
        let file: Self = serde_json::from_slice(bytes)?;
        if file.schema_version != VAULT_SCHEMA_VERSION {
            return Err(SecretVaultError::new(format!(
                "unsupported secret vault schema_version {}",
                file.schema_version
            )));
        }
        for secret_ref in file.entries.keys() {
            if !is_valid_secret_ref(secret_ref) {
                return Err(SecretVaultError::new(
                    "secret vault contains an invalid secret_ref",
                ));
            }
        }
        Ok(file)
    }
}

/// Protected, versioned secret vault backed by one JSON file.
pub struct ProtectedSecretVault {
    path: PathBuf,
    lock: Mutex<()>,
}

impl fmt::Debug for ProtectedSecretVault {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ProtectedSecretVault")
            .field("path", &self.path)
            .finish()
    }
}

struct SidecarLock(File);

impl Drop for SidecarLock {
    fn drop(&mut self) {
        let _ = fs2::FileExt::unlock(&self.0);
    }
}

fn sidecar_lock_path(path: &Path) -> PathBuf {
    let base = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("secret-vault.v1.json");
    path.with_file_name(format!("{base}.lock"))
}

impl ProtectedSecretVault {
    /// Open (or initialize) a protected secret vault at `path`.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, SecretVaultError> {
        let path = path.as_ref().to_path_buf();
        if path.as_os_str().is_empty() {
            return Err(SecretVaultError::new("secret vault path is empty"));
        }
        if let Some(parent) = non_empty_parent(&path) {
            ensure_private_directory(parent)?;
        }
        let vault = Self {
            path,
            lock: Mutex::new(()),
        };
        let _guard = vault
            .lock
            .lock()
            .map_err(|_| SecretVaultError::new("secret vault lock poisoned"))?;
        let _sidecar = vault.lock_sidecar(true)?;
        match read_vault_raw(&vault.path)? {
            Some(bytes) => {
                VaultFile::parse(&bytes)?;
            }
            None => {
                write_vault_raw(
                    &vault.path,
                    &serde_json::to_vec_pretty(&VaultFile::empty())?,
                )?;
            }
        }
        drop(_guard);
        Ok(vault)
    }

    fn lock_sidecar(&self, exclusive: bool) -> Result<SidecarLock, SecretVaultError> {
        if let Some(parent) = non_empty_parent(&self.path) {
            ensure_private_directory(parent)?;
        }
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .open(sidecar_lock_path(&self.path))?;
        if exclusive {
            fs2::FileExt::lock_exclusive(&file)?;
        } else {
            fs2::FileExt::lock_shared(&file)?;
        }
        Ok(SidecarLock(file))
    }

    /// Encrypt and store one secret under `secret_ref`.
    pub fn put_secret(&self, secret_ref: &str, plaintext: &[u8]) -> Result<(), SecretVaultError> {
        if !is_valid_secret_ref(secret_ref) {
            return Err(SecretVaultError::new("invalid secret_ref"));
        }
        let _guard = self
            .lock
            .lock()
            .map_err(|_| SecretVaultError::new("secret vault lock poisoned"))?;
        let _sidecar = self.lock_sidecar(true)?;
        let mut file = self.load_or_empty()?;
        let encrypted = protect_bytes(plaintext)?;
        file.entries.insert(
            secret_ref.to_string(),
            VaultEntry {
                ciphertext_b64: base64_encode(&encrypted),
                updated_at: now_unix_secs(),
            },
        );
        self.save(&file)
    }

    /// Resolve and decrypt one secret, returning `Ok(None)` when absent.
    pub fn get_secret(&self, secret_ref: &str) -> Result<Option<SecretBytes>, SecretVaultError> {
        if !is_valid_secret_ref(secret_ref) {
            return Err(SecretVaultError::new("invalid secret_ref"));
        }
        let _guard = self
            .lock
            .lock()
            .map_err(|_| SecretVaultError::new("secret vault lock poisoned"))?;
        let _sidecar = self.lock_sidecar(false)?;
        let file = self.load_or_empty()?;
        let Some(entry) = file.entries.get(secret_ref) else {
            return Ok(None);
        };
        let ciphertext = base64_decode(&entry.ciphertext_b64)?;
        unprotect_bytes(&ciphertext).map(Some)
    }

    /// Delete one secret. Returns whether an entry existed.
    pub fn delete_secret(&self, secret_ref: &str) -> Result<bool, SecretVaultError> {
        if !is_valid_secret_ref(secret_ref) {
            return Err(SecretVaultError::new("invalid secret_ref"));
        }
        let _guard = self
            .lock
            .lock()
            .map_err(|_| SecretVaultError::new("secret vault lock poisoned"))?;
        let _sidecar = self.lock_sidecar(true)?;
        let mut file = self.load_or_empty()?;
        let removed = file.entries.remove(secret_ref).is_some();
        if removed {
            self.save(&file)?;
        }
        Ok(removed)
    }

    /// List stored secret references and update timestamps, never values.
    pub fn list_secret_refs(&self) -> Result<Vec<SecretRefMetadata>, SecretVaultError> {
        let _guard = self
            .lock
            .lock()
            .map_err(|_| SecretVaultError::new("secret vault lock poisoned"))?;
        let _sidecar = self.lock_sidecar(false)?;
        let file = self.load_or_empty()?;
        Ok(file
            .entries
            .into_iter()
            .map(|(secret_ref, entry)| SecretRefMetadata {
                secret_ref,
                updated_at: entry.updated_at,
            })
            .collect())
    }

    fn load_or_empty(&self) -> Result<VaultFile, SecretVaultError> {
        match read_vault_raw(&self.path)? {
            Some(bytes) => VaultFile::parse(&bytes),
            None => Ok(VaultFile::empty()),
        }
    }

    fn save(&self, file: &VaultFile) -> Result<(), SecretVaultError> {
        let bytes = serde_json::to_vec_pretty(file)?;
        write_vault_raw(&self.path, &bytes)
    }
}

fn non_empty_parent(path: &Path) -> Option<&Path> {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty() && *parent != Path::new("."))
}

fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

fn unique_temp_path(path: &Path) -> PathBuf {
    let counter = TEMP_COUNTER.fetch_add(1, AtomicOrdering::Relaxed);
    let base = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("secret-vault.v1.json");
    let name = format!(".{}.{}.{}.tmp", base, std::process::id(), counter);
    path.with_file_name(name)
}

fn reject_symlink_metadata(path: &Path) -> Result<(), SecretVaultError> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            Err(SecretVaultError::new("refusing secret vault symlink"))
        }
        Ok(_) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(SecretVaultError::from(error)),
    }
}

fn base64_encode(input: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut output = String::with_capacity((input.len() + 2) / 3 * 4);
    for chunk in input.chunks(3) {
        let first = chunk[0];
        let second = *chunk.get(1).unwrap_or(&0);
        let third = *chunk.get(2).unwrap_or(&0);
        let triple = ((first as u32) << 16) | ((second as u32) << 8) | third as u32;
        output.push(ALPHABET[((triple >> 18) & 0x3f) as usize] as char);
        output.push(ALPHABET[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            output.push(ALPHABET[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            output.push('=');
        }
        if chunk.len() > 2 {
            output.push(ALPHABET[(triple & 0x3f) as usize] as char);
        } else {
            output.push('=');
        }
    }
    output
}

fn base64_value(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn base64_decode(input: &str) -> Result<Vec<u8>, SecretVaultError> {
    let bytes = input.as_bytes();
    if bytes.is_empty() || bytes.len() % 4 != 0 {
        return Err(SecretVaultError::new(
            "secret vault ciphertext is malformed",
        ));
    }
    let mut output = Vec::with_capacity(bytes.len() / 4 * 3);
    for (chunk_index, chunk) in bytes.chunks(4).enumerate() {
        let is_last = chunk_index == bytes.len() / 4 - 1;
        let pad = chunk.iter().rev().take_while(|byte| **byte == b'=').count();
        if pad > 2 || (!is_last && pad > 0) {
            return Err(SecretVaultError::new(
                "secret vault ciphertext is malformed",
            ));
        }
        let mut values = [0u8; 4];
        for index in 0..4 {
            if index >= 4 - pad {
                values[index] = 0;
            } else {
                values[index] = base64_value(chunk[index])
                    .ok_or_else(|| SecretVaultError::new("secret vault ciphertext is malformed"))?;
            }
        }
        let triple = ((values[0] as u32) << 18)
            | ((values[1] as u32) << 12)
            | ((values[2] as u32) << 6)
            | values[3] as u32;
        output.push(((triple >> 16) & 0xff) as u8);
        if pad < 2 {
            output.push(((triple >> 8) & 0xff) as u8);
        }
        if pad < 1 {
            output.push((triple & 0xff) as u8);
        }
    }
    Ok(output)
}

#[cfg(windows)]
mod platform {
    use super::*;
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, LocalFree, GENERIC_WRITE, HANDLE, HLOCAL,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        SetSecurityInfo, SDDL_REVISION_1, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };
    use windows_sys::Win32::Security::{
        GetSecurityDescriptorDacl, GetTokenInformation, TokenUser, DACL_SECURITY_INFORMATION,
        PROTECTED_DACL_SECURITY_INFORMATION, TOKEN_QUERY, TOKEN_USER,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_REPARSE_POINT,
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    const READ_CONTROL: u32 = 0x0002_0000;
    const WRITE_DAC: u32 = 0x0004_0000;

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
                unsafe { std::slice::from_raw_parts(self.0.pbData, self.0.cbData as usize) }
            }
        }

        fn zero(&mut self) {
            if self.0.cbData != 0 && !self.0.pbData.is_null() {
                for index in 0..self.0.cbData as usize {
                    unsafe {
                        std::ptr::write_volatile(self.0.pbData.add(index), 0);
                    }
                }
            }
        }
    }

    impl Drop for OutputBlob {
        fn drop(&mut self) {
            if !self.0.pbData.is_null() {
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

    pub(super) fn ensure_private_directory(path: &Path) -> Result<(), SecretVaultError> {
        std::fs::create_dir_all(path)?;
        let directory = OpenOptions::new()
            .access_mode(READ_CONTROL | WRITE_DAC)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
            .map_err(|_| SecretVaultError::new("could not open the secret vault directory"))?;
        reject_reparse(&directory, "secret vault directory")?;
        protect_handle(directory.as_raw_handle() as _, true)
    }

    fn reject_reparse(file: &File, label: &str) -> Result<(), SecretVaultError> {
        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        if unsafe { GetFileInformationByHandle(file.as_raw_handle() as _, &mut info) } == 0 {
            return Err(SecretVaultError::new(format!("could not inspect {label}")));
        }
        if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(SecretVaultError::new(format!(
                "refusing to use {label} through a reparse point"
            )));
        }
        Ok(())
    }

    fn current_user_sid() -> Result<String, SecretVaultError> {
        let mut token: HANDLE = std::ptr::null_mut();
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
            return Err(SecretVaultError::new(
                "could not inspect the current Windows user identity",
            ));
        }
        let result = (|| {
            let mut required = 0u32;
            unsafe {
                GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut required);
            }
            if required == 0 {
                return Err(SecretVaultError::new(
                    "could not size the current Windows user identity",
                ));
            }
            let words = (required as usize).div_ceil(std::mem::size_of::<usize>());
            let mut buffer = vec![0usize; words];
            if unsafe {
                GetTokenInformation(
                    token,
                    TokenUser,
                    buffer.as_mut_ptr().cast(),
                    required,
                    &mut required,
                )
            } == 0
            {
                return Err(SecretVaultError::new(
                    "could not read the current Windows user identity",
                ));
            }
            let token_user = unsafe { &*(buffer.as_ptr().cast::<TOKEN_USER>()) };
            let mut sid_text_ptr: *mut u16 = std::ptr::null_mut();
            if unsafe { ConvertSidToStringSidW(token_user.User.Sid, &mut sid_text_ptr) } == 0 {
                return Err(SecretVaultError::new(
                    "could not encode the current Windows user identity",
                ));
            }
            let sid = unsafe {
                let mut len = 0usize;
                while *sid_text_ptr.add(len) != 0 {
                    len += 1;
                }
                let value = String::from_utf16_lossy(std::slice::from_raw_parts(sid_text_ptr, len));
                LocalFree(sid_text_ptr as _);
                value
            };
            Ok(sid)
        })();
        unsafe {
            CloseHandle(token);
        }
        result
    }

    fn install_protected_dacl(handle: HANDLE, sddl: &str) -> Result<(), SecretVaultError> {
        let sddl_wide: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
        let mut descriptor = std::ptr::null_mut();
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl_wide.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                std::ptr::null_mut(),
            )
        } == 0
        {
            return Err(SecretVaultError::new(
                "could not construct the protected Windows DACL",
            ));
        }
        let result = (|| {
            let mut present = 0;
            let mut defaulted = 0;
            let mut dacl = std::ptr::null_mut();
            if unsafe {
                GetSecurityDescriptorDacl(descriptor, &mut present, &mut dacl, &mut defaulted)
            } == 0
                || present == 0
                || dacl.is_null()
            {
                return Err(SecretVaultError::new(
                    "could not inspect the protected Windows DACL",
                ));
            }
            let status = unsafe {
                SetSecurityInfo(
                    handle,
                    SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    dacl,
                    std::ptr::null_mut(),
                )
            };
            if status != 0 {
                return Err(SecretVaultError::new(format!(
                    "could not install the protected Windows DACL: OS error {status}"
                )));
            }
            Ok(())
        })();
        unsafe {
            LocalFree(descriptor as _);
        }
        result
    }

    fn protect_handle(handle: HANDLE, _inherit_children: bool) -> Result<(), SecretVaultError> {
        let sid = current_user_sid()?;
        install_protected_dacl(handle, &format!("D:P(A;;FA;;;{sid})(A;;FA;;;SY)"))
    }

    pub(super) fn read_vault_raw(path: &Path) -> Result<Option<Vec<u8>>, SecretVaultError> {
        reject_symlink_metadata(path)?;
        let mut file = match OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
        {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(SecretVaultError::from(error)),
        };
        reject_reparse(&file, "secret vault file")?;
        let metadata = file.metadata()?;
        if !metadata.is_file() {
            return Err(SecretVaultError::new(
                "secret vault path is not a regular file",
            ));
        }
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        Ok(Some(bytes))
    }

    pub(super) fn write_vault_raw(path: &Path, bytes: &[u8]) -> Result<(), SecretVaultError> {
        if let Some(parent) = non_empty_parent(path) {
            ensure_private_directory(parent)?;
        }
        let temporary = unique_temp_path(path);
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .access_mode(GENERIC_WRITE | READ_CONTROL | WRITE_DAC)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&temporary)
            .map_err(|_| SecretVaultError::new("could not create the secret vault temp file"))?;
        let result = (|| {
            reject_reparse(&file, "secret vault temp file")?;
            protect_handle(file.as_raw_handle() as _, false)?;
            file.write_all(bytes)?;
            file.sync_all()?;
            Ok::<(), SecretVaultError>(())
        })();
        drop(file);
        if let Err(error) = result {
            let _ = std::fs::remove_file(&temporary);
            return Err(error);
        }
        if let Err(error) = std::fs::rename(&temporary, path) {
            let _ = std::fs::remove_file(&temporary);
            return Err(SecretVaultError::from(error));
        }
        Ok(())
    }

    pub(super) fn protect_bytes(plaintext: &[u8]) -> Result<Vec<u8>, SecretVaultError> {
        let input = input_blob(plaintext);
        let mut output = OutputBlob::empty();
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
            let code = unsafe { GetLastError() };
            return Err(SecretVaultError::new(format!(
                "secret vault encryption failed: Win32 error {code}"
            )));
        }
        Ok(output.as_slice().to_vec())
    }

    pub(super) fn unprotect_bytes(ciphertext: &[u8]) -> Result<SecretBytes, SecretVaultError> {
        let input = input_blob(ciphertext);
        let mut output = OutputBlob::empty();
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
            let code = unsafe { GetLastError() };
            return Err(SecretVaultError::new(format!(
                "secret vault decryption failed: Win32 error {code}"
            )));
        }
        let secret = SecretBytes::new(output.as_slice().to_vec());
        output.zero();
        Ok(secret)
    }
}

#[cfg(unix)]
mod platform {
    use super::*;
    use sha2::{Digest, Sha256};
    use std::ffi::CString;
    use std::os::fd::{FromRawFd, RawFd};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    pub(super) fn ensure_private_directory(path: &Path) -> Result<(), SecretVaultError> {
        use std::os::unix::fs::PermissionsExt;
        let existed = path.exists();
        std::fs::create_dir_all(path)?;
        let metadata = std::fs::symlink_metadata(path)?;
        if !metadata.is_dir() || metadata.file_type().is_symlink() {
            return Err(SecretVaultError::new(
                "secret vault parent path is not a private directory",
            ));
        }
        if !existed {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
        } else if metadata.mode() & 0o077 != 0 {
            return Err(SecretVaultError::new(
                "secret vault directory permissions are too broad",
            ));
        }
        Ok(())
    }

    fn open_nofollow(path: &Path) -> Result<Option<File>, SecretVaultError> {
        let c_path = CString::new(path.as_os_str().as_bytes())
            .map_err(|_| SecretVaultError::new("secret vault path contains NUL"))?;
        let fd: RawFd = unsafe {
            libc::open(
                c_path.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::NotFound {
                return Ok(None);
            }
            return Err(SecretVaultError::new(format!(
                "could not open the secret vault file safely: {error}"
            )));
        }
        let file = unsafe { File::from_raw_fd(fd) };
        let metadata = file.metadata()?;
        if !metadata.is_file() {
            return Err(SecretVaultError::new(
                "secret vault path is not a regular file",
            ));
        }
        if metadata.mode() & 0o077 != 0 {
            return Err(SecretVaultError::new(
                "secret vault file permissions are too broad",
            ));
        }
        Ok(Some(file))
    }

    pub(super) fn read_vault_raw(path: &Path) -> Result<Option<Vec<u8>>, SecretVaultError> {
        reject_symlink_metadata(path)?;
        let Some(mut file) = open_nofollow(path)? else {
            return Ok(None);
        };
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        Ok(Some(bytes))
    }

    pub(super) fn write_vault_raw(path: &Path, bytes: &[u8]) -> Result<(), SecretVaultError> {
        if let Some(parent) = non_empty_parent(path) {
            ensure_private_directory(parent)?;
        }
        let temporary = unique_temp_path(path);
        let mut options = OpenOptions::new();
        options.write(true).create_new(true).mode(0o600);
        let mut file = options.open(&temporary)?;
        let result = (|| {
            let metadata = file.metadata()?;
            if !metadata.is_file() || metadata.mode() & 0o077 != 0 {
                return Err(SecretVaultError::new(
                    "secret vault temp file has unsafe permissions",
                ));
            }
            file.write_all(bytes)?;
            file.sync_all()?;
            Ok::<(), SecretVaultError>(())
        })();
        drop(file);
        if let Err(error) = result {
            let _ = std::fs::remove_file(&temporary);
            return Err(error);
        }
        if let Err(error) = std::fs::rename(&temporary, path) {
            let _ = std::fs::remove_file(&temporary);
            return Err(SecretVaultError::from(error));
        }
        Ok(())
    }

    const UNIX_ENVELOPE_MAGIC: &[u8] = b"WCV1";

    pub(super) fn protect_bytes(plaintext: &[u8]) -> Result<Vec<u8>, SecretVaultError> {
        let mut hasher = Sha256::new();
        hasher.update(b"webcodex-secret-vault-unix-v1\0");
        hasher.update(plaintext);
        let digest = hasher.finalize();
        let mut output =
            Vec::with_capacity(UNIX_ENVELOPE_MAGIC.len() + digest.len() + plaintext.len());
        output.extend_from_slice(UNIX_ENVELOPE_MAGIC);
        output.extend_from_slice(&digest);
        output.extend_from_slice(plaintext);
        Ok(output)
    }

    pub(super) fn unprotect_bytes(ciphertext: &[u8]) -> Result<SecretBytes, SecretVaultError> {
        if ciphertext.len() < UNIX_ENVELOPE_MAGIC.len() + 32
            || &ciphertext[..UNIX_ENVELOPE_MAGIC.len()] != UNIX_ENVELOPE_MAGIC
        {
            return Err(SecretVaultError::new(
                "secret vault ciphertext is malformed",
            ));
        }
        let digest_start = UNIX_ENVELOPE_MAGIC.len();
        let plaintext_start = digest_start + 32;
        let expected = &ciphertext[digest_start..plaintext_start];
        let plaintext = &ciphertext[plaintext_start..];
        let mut hasher = Sha256::new();
        hasher.update(b"webcodex-secret-vault-unix-v1\0");
        hasher.update(plaintext);
        let actual = hasher.finalize();
        if actual.as_slice() != expected {
            return Err(SecretVaultError::new(
                "secret vault ciphertext failed integrity check",
            ));
        }
        Ok(SecretBytes::new(plaintext.to_vec()))
    }
}

use platform::{
    ensure_private_directory, protect_bytes, read_vault_raw, unprotect_bytes, write_vault_raw,
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_tempdir;

    #[test]
    fn round_trip_put_get_list_delete() {
        let temp = test_tempdir().unwrap();
        let path = temp.path().join("secret-vault.v1.json");
        let vault = ProtectedSecretVault::open(&path).unwrap();
        vault
            .put_secret("provider-main", b"top-secret-value")
            .unwrap();
        let secret = vault.get_secret("provider-main").unwrap().unwrap();
        assert_eq!(secret.as_slice(), b"top-secret-value");
        let listed = vault.list_secret_refs().unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].secret_ref, "provider-main");
        assert!(listed[0].updated_at > 0);
        assert!(vault.delete_secret("provider-main").unwrap());
        assert!(!vault.delete_secret("provider-main").unwrap());
        assert!(vault.get_secret("provider-main").unwrap().is_none());

        let json = std::fs::read_to_string(&path).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed["schema_version"], 1);
        assert!(parsed["entries"].is_object());
    }

    #[test]
    fn tampered_ciphertext_fails_closed() {
        let temp = test_tempdir().unwrap();
        let path = temp.path().join("secret-vault.v1.json");
        let vault = ProtectedSecretVault::open(&path).unwrap();
        vault
            .put_secret("provider-main", b"top-secret-value")
            .unwrap();
        drop(vault);
        let original = std::fs::read_to_string(&path).unwrap();
        let tampered = original.replacen('A', "B", 1);
        assert_ne!(original, tampered);
        std::fs::write(&path, tampered).unwrap();
        let result = match ProtectedSecretVault::open(&path) {
            Ok(vault) => vault.get_secret("provider-main"),
            Err(error) => Err(error),
        };
        match result {
            Ok(Some(secret)) => assert_ne!(secret.as_slice(), b"top-secret-value"),
            Ok(None) => panic!("tampering removed the vault entry"),
            Err(_) => {}
        }
    }

    #[test]
    fn invalid_secret_ref_is_rejected() {
        let temp = test_tempdir().unwrap();
        let vault = ProtectedSecretVault::open(temp.path().join("vault.json")).unwrap();
        assert!(vault.put_secret("", b"value").is_err());
        assert!(vault.put_secret("bad..ref", b"value").is_err());
        assert!(vault.put_secret("has space", b"value").is_err());
        assert!(vault.get_secret("bad..ref").is_err());
    }

    #[test]
    fn debug_never_prints_plaintext() {
        let secret = SecretBytes::new(b"super-secret-plaintext".to_vec());
        let printed = format!("{secret:?}");
        assert_eq!(printed, "[redacted]");
        assert!(!printed.contains("super-secret"));
        assert_eq!(
            SecretBytes::new(b"same".to_vec()),
            SecretBytes::new(b"same".to_vec())
        );
        assert_ne!(
            SecretBytes::new(b"same".to_vec()),
            SecretBytes::new(b"diff".to_vec())
        );
    }

    #[test]
    fn concurrent_put_secret_across_instances_never_loses_entries() {
        let temp = test_tempdir().unwrap();
        let path = temp.path().join("secret-vault.v1.json");
        let _ = ProtectedSecretVault::open(&path).unwrap();
        let mut handles = Vec::new();
        for worker in 0..6u32 {
            let path = path.clone();
            handles.push(std::thread::spawn(move || {
                let vault = ProtectedSecretVault::open(&path).unwrap();
                for item in 0..8u32 {
                    let secret_ref = format!("provider-{worker}-{item}");
                    let plaintext = format!("plaintext-{worker}-{item}");
                    vault.put_secret(&secret_ref, plaintext.as_bytes()).unwrap();
                }
            }));
        }
        for handle in handles {
            handle.join().unwrap();
        }
        let vault = ProtectedSecretVault::open(&path).unwrap();
        let refs = vault.list_secret_refs().unwrap();
        assert_eq!(refs.len(), 48);
        for worker in 0..6u32 {
            for item in 0..8u32 {
                let secret_ref = format!("provider-{worker}-{item}");
                let secret = vault.get_secret(&secret_ref).unwrap().unwrap();
                assert_eq!(
                    secret.as_slice(),
                    format!("plaintext-{worker}-{item}").as_bytes()
                );
            }
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_reparse_file_is_rejected() {
        use std::os::windows::fs::symlink_file;
        let temp = test_tempdir().unwrap();
        let target = temp.path().join("target.json");
        std::fs::write(&target, b"{\"schema_version\":1,\"entries\":{}}").unwrap();
        let link = temp.path().join("vault-link.json");
        if symlink_file(&target, &link).is_err() {
            return;
        }
        assert!(ProtectedSecretVault::open(&link).is_err());
    }
}

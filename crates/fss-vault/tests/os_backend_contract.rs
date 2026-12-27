#![forbid(unsafe_code)]
//! Mocked macOS Keychain, Linux Secret-Service, argv-leak, and `VaultManager` contract tests.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use fss_core::{
    BudgetVector, ContentDigest, ContextAuthority, OperationId, RootAuthoritySpec, TimestampNs,
};
use fss_vault::{
    AdapterFamily, CAP_SECRET_READ_001, CAP_SECRET_ROTATE_001, CAP_SECRET_WRITE_001,
    CanaryLeakScanner, CommandInvocation, CommandOutput, ERR_SECRET_BACKEND_UNAVAILABLE_001,
    ERR_SECRET_REVOKED_001, ERR_SECRET_SCOPE_MISMATCH_001, ERR_SECRET_TAMPERED_001, KdfParams,
    KeychainTransport, KeyringTransport, LabEntropy, LinuxKeyringBackend, MacOsKeychainBackend,
    OsEntropy, OsKekCustodian, SecretAccessCx, SecretBackendKind, SecretBytes, SecretError,
    SecretId, SecretScope, SecretStore, VaultManager,
};
use zeroize::Zeroizing;

type TestResult = Result<(), Box<dyn std::error::Error>>;

static OS_TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempVaultDir {
    path: PathBuf,
}

impl TempVaultDir {
    fn new(prefix: &str) -> Result<Self, std::io::Error> {
        let seq = OS_TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "fss-vault-os-{prefix}-{}-{seq}",
            std::process::id()
        ));
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempVaultDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn make_cx(scope: SecretScope, now_ns: i128) -> Result<SecretAccessCx, Box<dyn std::error::Error>> {
    let spec = RootAuthoritySpec {
        trace_id: "trace:vault:os-test".to_string(),
        operation_id: OperationId::parse("op:vault:os-test")?,
        principal: "principal:operator:bob".to_string(),
        capabilities: vec![
            CAP_SECRET_READ_001.to_string(),
            CAP_SECRET_WRITE_001.to_string(),
            CAP_SECRET_ROTATE_001.to_string(),
        ],
        deadline: None,
        priority: 1,
        budgets: BudgetVector::default(),
        privacy_scope: "privacy:owner".to_string(),
        retention_scope: "retention:standard".to_string(),
        anchor_universe: ContentDigest::sha256(b"fss-vault-os-anchor"),
        generation: 1,
    };
    let authority = ContextAuthority::new_root(spec)?;
    Ok(SecretAccessCx::new(authority, scope, TimestampNs(now_ns))?)
}

#[derive(Default)]
struct MockKeychainTransport {
    store: Mutex<BTreeMap<(String, String), Vec<u8>>>,
    captured_args: Mutex<Vec<Vec<String>>>,
}

impl MockKeychainTransport {
    fn captured_args(&self) -> Vec<Vec<String>> {
        self.captured_args
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }

    fn corrupt_entry(&self, service: &str, account: &str) {
        if let Ok(mut map) = self.store.lock()
            && let Some(val) = map.get_mut(&(service.to_string(), account.to_string()))
            && let Some(last) = val.last_mut()
        {
            *last = if *last == b'0' { b'1' } else { b'0' };
        }
    }
}

impl KeychainTransport for MockKeychainTransport {
    fn execute(&self, invocation: CommandInvocation) -> Result<CommandOutput, SecretError> {
        if let Ok(mut guard) = self.captured_args.lock() {
            guard.push(invocation.args.clone());
        }
        let script = invocation
            .stdin
            .as_ref()
            .map(|s| String::from_utf8_lossy(s.as_slice()).into_owned())
            .unwrap_or_default();
        let tokens: Vec<&str> = script.split_whitespace().collect();
        let cmd = tokens.first().copied().unwrap_or("");
        let mut account = String::new();
        let mut service = String::new();
        let mut hex_payload = String::new();
        let mut idx = 1;
        while idx < tokens.len() {
            match tokens[idx] {
                "-a" if idx + 1 < tokens.len() => {
                    account = tokens[idx + 1].to_string();
                    idx += 2;
                }
                "-s" if idx + 1 < tokens.len() => {
                    service = tokens[idx + 1].to_string();
                    idx += 2;
                }
                "-X" if idx + 1 < tokens.len() => {
                    hex_payload = tokens[idx + 1].to_string();
                    idx += 2;
                }
                _ => idx += 1,
            }
        }
        let mut map = self
            .store
            .lock()
            .map_err(|_| SecretError::BackendUnavailable {
                backend: "mock_keychain",
                detail: "poisoned lock".to_string(),
            })?;
        match cmd {
            "add-generic-password" => {
                map.insert((service, account), hex_payload.into_bytes());
                Ok(CommandOutput {
                    success: true,
                    exit_code: Some(0),
                    stdout: Zeroizing::new(Vec::new()),
                    stderr: String::new(),
                })
            }
            "find-generic-password" => match map.get(&(service, account)) {
                Some(bytes) => Ok(CommandOutput {
                    success: true,
                    exit_code: Some(0),
                    stdout: Zeroizing::new(bytes.clone()),
                    stderr: String::new(),
                }),
                None => Ok(CommandOutput {
                    success: false,
                    exit_code: Some(44),
                    stdout: Zeroizing::new(Vec::new()),
                    stderr: "not found".to_string(),
                }),
            },
            "delete-generic-password" => {
                let removed = map.remove(&(service, account)).is_some();
                Ok(CommandOutput {
                    success: removed,
                    exit_code: Some(if removed { 0 } else { 44 }),
                    stdout: Zeroizing::new(Vec::new()),
                    stderr: String::new(),
                })
            }
            _ => Err(SecretError::BackendUnavailable {
                backend: "mock_keychain",
                detail: "unexpected command".to_string(),
            }),
        }
    }
}

#[derive(Default)]
struct MockKeyringTransport {
    store: Mutex<BTreeMap<(String, String), Vec<u8>>>,
    captured_args: Mutex<Vec<Vec<String>>>,
}

impl MockKeyringTransport {
    fn captured_args(&self) -> Vec<Vec<String>> {
        self.captured_args
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }
}

impl KeyringTransport for MockKeyringTransport {
    fn execute(&self, invocation: CommandInvocation) -> Result<CommandOutput, SecretError> {
        if let Ok(mut guard) = self.captured_args.lock() {
            guard.push(invocation.args.clone());
        }
        let cmd = invocation.args.first().map(String::as_str).unwrap_or("");
        let mut service = String::new();
        let mut account = String::new();
        let mut idx = 1;
        while idx < invocation.args.len() {
            match invocation.args[idx].as_str() {
                "service" if idx + 1 < invocation.args.len() => {
                    service = invocation.args[idx + 1].clone();
                    idx += 2;
                }
                "account" if idx + 1 < invocation.args.len() => {
                    account = invocation.args[idx + 1].clone();
                    idx += 2;
                }
                _ => idx += 1,
            }
        }
        let mut map = self
            .store
            .lock()
            .map_err(|_| SecretError::BackendUnavailable {
                backend: "mock_keyring",
                detail: "poisoned lock".to_string(),
            })?;
        match cmd {
            "store" => {
                let payload = invocation
                    .stdin
                    .as_ref()
                    .map(|s| s.as_slice().to_vec())
                    .unwrap_or_default();
                map.insert((service, account), payload);
                Ok(CommandOutput {
                    success: true,
                    exit_code: Some(0),
                    stdout: Zeroizing::new(Vec::new()),
                    stderr: String::new(),
                })
            }
            "lookup" => match map.get(&(service, account)) {
                Some(bytes) => Ok(CommandOutput {
                    success: true,
                    exit_code: Some(0),
                    stdout: Zeroizing::new(bytes.clone()),
                    stderr: String::new(),
                }),
                None => Ok(CommandOutput {
                    success: false,
                    exit_code: Some(1),
                    stdout: Zeroizing::new(Vec::new()),
                    stderr: String::new(),
                }),
            },
            "clear" => {
                let removed = map.remove(&(service, account)).is_some();
                Ok(CommandOutput {
                    success: removed,
                    exit_code: Some(if removed { 0 } else { 1 }),
                    stdout: Zeroizing::new(Vec::new()),
                    stderr: String::new(),
                })
            }
            _ => Err(SecretError::BackendUnavailable {
                backend: "mock_keyring",
                detail: "unexpected secret-tool subcommand".to_string(),
            }),
        }
    }
}

struct UnavailableOsCustodian;

impl OsKekCustodian for UnavailableOsCustodian {
    fn os_backend_kind(&self) -> SecretBackendKind {
        SecretBackendKind::MacOsKeychain
    }

    fn store_kek(&self, _vault_id: &str, _kek: &[u8; 32]) -> Result<(), SecretError> {
        Err(SecretError::BackendUnavailable {
            backend: "unavailable_os",
            detail: "headless environment".to_string(),
        })
    }

    fn load_kek(&self, _vault_id: &str) -> Result<Option<Zeroizing<[u8; 32]>>, SecretError> {
        Err(SecretError::BackendUnavailable {
            backend: "unavailable_os",
            detail: "headless environment".to_string(),
        })
    }

    fn delete_kek(&self, _vault_id: &str) -> Result<(), SecretError> {
        Err(SecretError::BackendUnavailable {
            backend: "unavailable_os",
            detail: "headless environment".to_string(),
        })
    }
}

#[test]
fn os_keychain_and_keyring_never_leak_secrets_in_argv() -> TestResult {
    let secret_canary = SecretBytes::from_slice(b"CANARY-OS-BACKEND-KEY-778899!")?;
    let rotated_canary = SecretBytes::from_slice(b"CANARY-OS-ROTATED-KEY-445566!")?;
    let mut scanner = CanaryLeakScanner::new();
    scanner.register_secret("os-secret", &secret_canary)?;
    scanner.register_secret("os-rotated", &rotated_canary)?;

    let scope = SecretScope::new(
        AdapterFamily::UniFiProtect,
        "nvr-home-01",
        "https://192.168.1.1:443/proxy/protect",
    )?;
    let other_scope =
        SecretScope::new(AdapterFamily::Rtsp, "nvr-home-01", "rtsp://192.168.1.1/s1")?;
    let id = SecretId::parse("secret:unifi:nvr-home-01")?;
    let cx = make_cx(scope, 5_000)?;
    let bad_cx = make_cx(other_scope, 5_000)?;

    // 1. macOS Keychain backend with mocked transport
    let mut mac_backend = MacOsKeychainBackend::new(
        "com.fss.vault.test",
        Zeroizing::new([0xA5; 32]),
        MockKeychainTransport::default(),
        LabEntropy::from_seed([0x91; 32]),
    )?;
    let h1 = mac_backend.store(&cx, &id, secret_canary.clone())?;
    assert_eq!(h1.backend_kind, SecretBackendKind::MacOsKeychain);
    assert_eq!(mac_backend.fetch(&cx, &id)?.secret(), &secret_canary);
    assert_eq!(
        mac_backend.fetch(&bad_cx, &id).err().map(|e| e.error_id()),
        Some(ERR_SECRET_SCOPE_MISMATCH_001)
    );
    let h2 = mac_backend.rotate(&cx, &id, rotated_canary.clone())?;
    assert_eq!(h2.generation, 2);
    assert_eq!(mac_backend.fetch(&cx, &id)?.secret(), &rotated_canary);
    assert_eq!(mac_backend.list_handles(&cx)?.len(), 1);

    // Tampered keychain ciphertext fails closed with ERR-SECRET-TAMPERED-001
    mac_backend
        .transport()
        .corrupt_entry("com.fss.vault.test", id.as_str());
    assert_eq!(
        mac_backend.fetch(&cx, &id).err().map(|e| e.error_id()),
        Some(ERR_SECRET_TAMPERED_001)
    );

    let _ = mac_backend.revoke(&cx, &id)?;
    assert_eq!(
        mac_backend.fetch(&cx, &id).err().map(|e| e.error_id()),
        Some(ERR_SECRET_REVOKED_001)
    );
    for argv in mac_backend.transport().captured_args() {
        assert_eq!(argv, vec!["-i".to_string()]);
        scanner.assert_clean("macos_argv", argv.join(" ").as_bytes())?;
    }

    // 2. Linux Secret-Service backend with mocked transport
    let mut linux_backend = LinuxKeyringBackend::new(
        "com.fss.vault.test",
        Zeroizing::new([0x5A; 32]),
        MockKeyringTransport::default(),
        LabEntropy::from_seed([0x92; 32]),
    )?;
    let lh1 = linux_backend.store(&cx, &id, secret_canary.clone())?;
    assert_eq!(lh1.backend_kind, SecretBackendKind::LinuxSecretService);
    assert_eq!(linux_backend.fetch(&cx, &id)?.secret(), &secret_canary);
    let _ = linux_backend.rotate(&cx, &id, rotated_canary.clone())?;
    assert_eq!(linux_backend.fetch(&cx, &id)?.secret(), &rotated_canary);
    let _ = linux_backend.revoke(&cx, &id)?;
    for argv in linux_backend.transport().captured_args() {
        scanner.assert_clean("linux_argv", argv.join(" ").as_bytes())?;
    }
    Ok(())
}

#[test]
fn vault_manager_composes_os_kek_and_falls_back_cleanly() -> TestResult {
    let secret_canary = SecretBytes::from_slice(b"CANARY-MANAGER-SECRET-112233!")?;
    let fallback_canary = SecretBytes::from_slice(b"CANARY-FALLBACK-SECRET-445566!")?;
    let scope = SecretScope::new(
        AdapterFamily::AlertRelay,
        "relay-eu-01",
        "https://relay.example.invalid/events",
    )?;
    let id = SecretId::parse("secret:relay:eu-01")?;
    let cx = make_cx(scope, 9_000)?;

    let mac_custodian = MacOsKeychainBackend::new(
        "com.fss.vault.manager",
        Zeroizing::new([0xB4; 32]),
        MockKeychainTransport::default(),
        LabEntropy::from_seed([0x93; 32]),
    )?;

    let composed_dir = TempVaultDir::new("manager-os")?;
    let mut manager = VaultManager::open_with_os_kek_or_fallback(
        composed_dir.path(),
        "property-main",
        &mac_custodian,
        None,
        KdfParams::for_testing(16)?,
        LabEntropy::from_seed([0x94; 32]),
    )?;
    assert!(manager.used_os_kek());
    assert_eq!(
        manager.backend_kind(),
        SecretBackendKind::ComposedOsKekLocalVault
    );
    manager.store(&cx, &id, secret_canary.clone())?;
    manager.lock();
    assert!(!manager.is_unlocked());

    let reopened_manager = VaultManager::open_with_os_kek_or_fallback(
        composed_dir.path(),
        "property-main",
        &mac_custodian,
        None,
        KdfParams::for_testing(16)?,
        LabEntropy::from_seed([0x95; 32]),
    )?;
    assert!(reopened_manager.used_os_kek());
    assert_eq!(reopened_manager.fetch(&cx, &id)?.secret(), &secret_canary);

    // Fallback when OS backend is unavailable
    let fallback_dir = TempVaultDir::new("manager-fallback")?;
    let fallback_pass = SecretBytes::from_slice(b"fallback-operator-pass-2026!")?;
    let unavailable = UnavailableOsCustodian;
    assert_eq!(
        VaultManager::open_with_os_kek_or_fallback(
            fallback_dir.path(),
            "property-headless",
            &unavailable,
            None,
            KdfParams::for_testing(16)?,
            OsEntropy::new(),
        )
        .err()
        .map(|e| e.error_id()),
        Some(ERR_SECRET_BACKEND_UNAVAILABLE_001)
    );
    let mut fallback_manager = VaultManager::open_with_os_kek_or_fallback(
        fallback_dir.path(),
        "property-headless",
        &unavailable,
        Some(&fallback_pass),
        KdfParams::for_testing(16)?,
        LabEntropy::from_seed([0x96; 32]),
    )?;
    assert!(!fallback_manager.used_os_kek());
    assert_eq!(
        fallback_manager.backend_kind(),
        SecretBackendKind::LocalEncryptedVault
    );
    fallback_manager.store(&cx, &id, fallback_canary.clone())?;
    assert_eq!(fallback_manager.fetch(&cx, &id)?.secret(), &fallback_canary);
    Ok(())
}

#[cfg(unix)]
mod pure_rust_dbus_uds_tests {
    use std::collections::BTreeMap;
    use std::io::{Read, Write};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use fss_vault::{
        AdapterFamily, CanaryLeakScanner, ERR_SECRET_BACKEND_UNAVAILABLE_001,
        ERR_SECRET_VAULT_LOCKED_001, KdfParams, LabEntropy, LinuxDbusSecretServiceTransport,
        LinuxKeyringBackend, OsBackendProbeStatus, OsVaultTransportKind, SecretBytes, SecretId,
        SecretScope, SecretStore, VaultBackendPolicy, VaultManager,
    };
    use zeroize::Zeroizing;

    use super::{TempVaultDir, TestResult, make_cx};

    #[derive(Default)]
    struct MockDbusState {
        has_secrets_owner: bool,
        collection_locked: bool,
        items: BTreeMap<(String, String), (String, Vec<u8>)>,
        next_item_id: u64,
        observed_members: Vec<String>,
    }

    fn pad_vec(buf: &mut Vec<u8>, align: usize) {
        let next = (buf.len() + align - 1) & !(align - 1);
        buf.resize(next, 0);
    }

    fn push_str(buf: &mut Vec<u8>, s: &str) {
        pad_vec(buf, 4);
        buf.extend_from_slice(&(s.len() as u32).to_le_bytes());
        buf.extend_from_slice(s.as_bytes());
        buf.push(0);
    }

    fn push_sig(buf: &mut Vec<u8>, sig: &str) {
        buf.push(sig.len() as u8);
        buf.extend_from_slice(sig.as_bytes());
        buf.push(0);
    }

    fn push_ay(buf: &mut Vec<u8>, bytes: &[u8]) {
        pad_vec(buf, 4);
        buf.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
        buf.extend_from_slice(bytes);
    }

    fn encode_reply(
        msg_type: u8,
        serial: u32,
        reply_serial: u32,
        error_name: Option<&str>,
        sig: &str,
        body: &[u8],
    ) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&[b'l', msg_type, 0, 1]);
        out.extend_from_slice(&(body.len() as u32).to_le_bytes());
        out.extend_from_slice(&serial.to_le_bytes());
        out.extend_from_slice(&0_u32.to_le_bytes());
        // field 5: REPLY_SERIAL (u)
        pad_vec(&mut out, 8);
        out.extend_from_slice(&[5, 1, b'u', 0]);
        out.extend_from_slice(&reply_serial.to_le_bytes());
        if let Some(err) = error_name {
            pad_vec(&mut out, 8);
            out.extend_from_slice(&[4, 1, b's', 0]);
            push_str(&mut out, err);
        }
        if !sig.is_empty() {
            pad_vec(&mut out, 8);
            out.extend_from_slice(&[8, 1, b'g', 0]);
            push_sig(&mut out, sig);
        }
        let fields_len = (out.len() - 16) as u32;
        out[12..16].copy_from_slice(&fields_len.to_le_bytes());
        pad_vec(&mut out, 8);
        out.extend_from_slice(body);
        out
    }

    struct MiniCursor<'a> {
        bytes: &'a [u8],
        pos: usize,
    }

    impl<'a> MiniCursor<'a> {
        fn new(bytes: &'a [u8]) -> Self {
            Self { bytes, pos: 0 }
        }
        fn align(&mut self, a: usize) {
            self.pos = (self.pos + a - 1) & !(a - 1);
        }
        fn u8(&mut self) -> Option<u8> {
            let v = *self.bytes.get(self.pos)?;
            self.pos += 1;
            Some(v)
        }
        fn u32(&mut self) -> Option<u32> {
            self.align(4);
            let s = self.bytes.get(self.pos..self.pos + 4)?;
            self.pos += 4;
            Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
        }
        fn sig(&mut self) -> Option<String> {
            let n = usize::from(self.u8()?);
            let s = std::str::from_utf8(self.bytes.get(self.pos..self.pos + n)?)
                .ok()?
                .to_owned();
            self.pos += n + 1;
            Some(s)
        }
        fn str(&mut self) -> Option<String> {
            let n = self.u32()? as usize;
            let s = std::str::from_utf8(self.bytes.get(self.pos..self.pos + n)?)
                .ok()?
                .to_owned();
            self.pos += n + 1;
            Some(s)
        }
        fn ay(&mut self) -> Option<Vec<u8>> {
            let n = self.u32()? as usize;
            let v = self.bytes.get(self.pos..self.pos + n)?.to_vec();
            self.pos += n;
            Some(v)
        }
        fn string_dict(&mut self) -> Option<BTreeMap<String, String>> {
            let byte_len = self.u32()? as usize;
            self.align(8);
            let end = self.pos + byte_len;
            let mut out = BTreeMap::new();
            while self.pos < end {
                self.align(8);
                let k = self.str()?;
                let v = self.str()?;
                out.insert(k, v);
            }
            Some(out)
        }
    }

    fn read_line_crlf(stream: &mut UnixStream) -> std::io::Result<Vec<u8>> {
        let mut buf = Vec::new();
        let mut b = [0_u8; 1];
        while buf.len() < 256 {
            if stream.read(&mut b)? == 0 {
                break;
            }
            buf.push(b[0]);
            if buf.ends_with(b"\r\n") {
                buf.truncate(buf.len() - 2);
                break;
            }
        }
        Ok(buf)
    }

    fn handle_mock_dbus_conn(mut stream: UnixStream, state: Arc<Mutex<MockDbusState>>) {
        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
        let mut nul = [0_u8; 1];
        if stream.read_exact(&mut nul).is_err() || nul[0] != 0 {
            return;
        }
        let Ok(auth_line) = read_line_crlf(&mut stream) else {
            return;
        };
        if !auth_line.starts_with(b"AUTH EXTERNAL") {
            let _ = stream.write_all(b"REJECTED EXTERNAL\r\n");
            return;
        }
        let _ = stream.write_all(b"OK 0123456789abcdef0123456789abcdef\r\n");
        let Ok(begin_line) = read_line_crlf(&mut stream) else {
            return;
        };
        if begin_line != b"BEGIN" {
            return;
        }
        let mut server_serial = 1_u32;
        loop {
            let mut hdr = [0_u8; 16];
            if stream.read_exact(&mut hdr).is_err() {
                break;
            }
            let body_len = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as usize;
            let req_serial = u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]);
            let fields_len = u32::from_le_bytes([hdr[12], hdr[13], hdr[14], hdr[15]]) as usize;
            let padded_fields = (fields_len + 7) & !7;
            let mut fields = vec![0_u8; padded_fields];
            if stream.read_exact(&mut fields).is_err() {
                break;
            }
            let mut body = vec![0_u8; body_len];
            if body_len > 0 && stream.read_exact(&mut body).is_err() {
                break;
            }
            let mut fc = MiniCursor::new(&fields[..fields_len]);
            let mut path = String::new();
            let mut member = String::new();
            while fc.pos < fc.bytes.len() {
                fc.align(8);
                if fc.pos >= fc.bytes.len() {
                    break;
                }
                let Some(code) = fc.u8() else { break };
                let Some(sig) = fc.sig() else { break };
                match (code, sig.as_str()) {
                    (1, "o") => path = fc.str().unwrap_or_default(),
                    (3, "s") => member = fc.str().unwrap_or_default(),
                    (_, "s" | "o") => {
                        let _ = fc.str();
                    }
                    (_, "g") => {
                        let _ = fc.sig();
                    }
                    (_, "u") => {
                        let _ = fc.u32();
                    }
                    _ => break,
                }
            }
            let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
            st.observed_members.push(member.clone());
            let reply = match member.as_str() {
                "Hello" => {
                    let mut b = Vec::new();
                    push_str(&mut b, ":1.42");
                    encode_reply(2, server_serial, req_serial, None, "s", &b)
                }
                "NameHasOwner" => {
                    let mut b = Vec::new();
                    b.extend_from_slice(&(u32::from(st.has_secrets_owner)).to_le_bytes());
                    encode_reply(2, server_serial, req_serial, None, "b", &b)
                }
                "Get" => {
                    let mut b = Vec::new();
                    push_sig(&mut b, "b");
                    pad_vec(&mut b, 4);
                    b.extend_from_slice(&(u32::from(st.collection_locked)).to_le_bytes());
                    encode_reply(2, server_serial, req_serial, None, "v", &b)
                }
                "OpenSession" => {
                    let mut b = Vec::new();
                    push_sig(&mut b, "s");
                    push_str(&mut b, "");
                    push_str(&mut b, "/org/freedesktop/secrets/session/s1");
                    encode_reply(2, server_serial, req_serial, None, "vo", &b)
                }
                "CreateItem" => {
                    if st.collection_locked {
                        encode_reply(
                            3,
                            server_serial,
                            req_serial,
                            Some("org.freedesktop.Secret.Error.IsLocked"),
                            "",
                            &[],
                        )
                    } else {
                        let mut bc = MiniCursor::new(&body);
                        let props_len = bc.u32().unwrap_or(0) as usize;
                        bc.align(8);
                        let props_end = bc.pos + props_len;
                        let mut attrs = BTreeMap::new();
                        while bc.pos < props_end {
                            bc.align(8);
                            let key = bc.str().unwrap_or_default();
                            let vsig = bc.sig().unwrap_or_default();
                            if key == "org.freedesktop.Secret.Item.Attributes" && vsig == "a{ss}" {
                                attrs = bc.string_dict().unwrap_or_default();
                            } else if vsig == "s" {
                                let _ = bc.str();
                            }
                        }
                        bc.align(8);
                        let _session = bc.str();
                        let _params = bc.ay();
                        let secret_val = bc.ay().unwrap_or_default();
                        let _ctype = bc.str();
                        let _replace = bc.u32();
                        st.next_item_id += 1;
                        let item_path = format!(
                            "/org/freedesktop/secrets/collection/default/{}",
                            st.next_item_id
                        );
                        let svc = attrs.get("service").cloned().unwrap_or_default();
                        let acct = attrs.get("account").cloned().unwrap_or_default();
                        st.items
                            .insert((svc, acct), (item_path.clone(), secret_val));
                        let mut b = Vec::new();
                        push_str(&mut b, &item_path);
                        push_str(&mut b, "/");
                        encode_reply(2, server_serial, req_serial, None, "oo", &b)
                    }
                }
                "SearchItems" => {
                    let mut bc = MiniCursor::new(&body);
                    let attrs = bc.string_dict().unwrap_or_default();
                    let svc = attrs.get("service").cloned().unwrap_or_default();
                    let acct = attrs.get("account").cloned().unwrap_or_default();
                    let mut arr = Vec::new();
                    if let Some((item_path, _)) = st.items.get(&(svc, acct)) {
                        push_str(&mut arr, item_path);
                    }
                    let mut b = Vec::new();
                    b.extend_from_slice(&(arr.len() as u32).to_le_bytes());
                    b.extend_from_slice(&arr);
                    encode_reply(2, server_serial, req_serial, None, "ao", &b)
                }
                "GetSecret" => {
                    let found = st
                        .items
                        .values()
                        .find(|(p, _)| *p == path)
                        .map(|(_, v)| v.clone());
                    if let Some(val) = found {
                        let mut b = Vec::new();
                        pad_vec(&mut b, 8);
                        push_str(&mut b, "/org/freedesktop/secrets/session/s1");
                        push_ay(&mut b, &[]);
                        push_ay(&mut b, &val);
                        push_str(&mut b, "text/plain");
                        encode_reply(2, server_serial, req_serial, None, "(oayays)", &b)
                    } else {
                        encode_reply(
                            3,
                            server_serial,
                            req_serial,
                            Some("org.freedesktop.Secret.Error.NoSuchObject"),
                            "",
                            &[],
                        )
                    }
                }
                "Delete" => {
                    st.items.retain(|_, (p, _)| *p != path);
                    let mut b = Vec::new();
                    push_str(&mut b, "/");
                    encode_reply(2, server_serial, req_serial, None, "o", &b)
                }
                "Close" => encode_reply(2, server_serial, req_serial, None, "", &[]),
                _ => encode_reply(
                    3,
                    server_serial,
                    req_serial,
                    Some("org.freedesktop.DBus.Error.UnknownMethod"),
                    "",
                    &[],
                ),
            };
            drop(st);
            server_serial = server_serial.wrapping_add(1);
            if stream.write_all(&reply).is_err() {
                break;
            }
        }
    }

    #[test]
    fn rc15_pure_rust_dbus_uds_full_secret_service_roundtrip_and_zero_canary_leak() -> TestResult {
        let dir = TempVaultDir::new("dbus-roundtrip")?;
        std::fs::create_dir_all(dir.path())?;
        let sock_path = dir.path().join("mock-dbus.sock");
        let listener = UnixListener::bind(&sock_path)?;
        listener.set_nonblocking(true)?;

        let state = Arc::new(Mutex::new(MockDbusState {
            has_secrets_owner: true,
            collection_locked: false,
            ..MockDbusState::default()
        }));
        let stop = Arc::new(AtomicBool::new(false));
        let srv_state = Arc::clone(&state);
        let srv_stop = Arc::clone(&stop);
        let server = std::thread::spawn(move || {
            while !srv_stop.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((stream, _)) => handle_mock_dbus_conn(stream, Arc::clone(&srv_state)),
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => break,
                }
            }
        });

        let dbus_addr = format!("unix:path={}", sock_path.display());
        let transport =
            LinuxDbusSecretServiceTransport::with_address(&dbus_addr, Duration::from_millis(1_000));

        // 1. Live probe reports Available + PureRustDbusUds.
        let report = transport.probe();
        assert_eq!(report.status, OsBackendProbeStatus::Available);
        assert_eq!(report.transport_kind, OsVaultTransportKind::PureRustDbusUds);

        // 2. Full LinuxKeyringBackend store/fetch/rotate/revoke round-trip over real D-Bus UDS.
        let canary = SecretBytes::from_slice(b"FSS_CANARY_SECRET_991827")?;
        let rotated = SecretBytes::from_slice(b"FSS_CANARY_ROTATED_554433")?;
        let mut scanner = CanaryLeakScanner::new();
        scanner.register_secret("rc15-canary", &canary)?;
        scanner.register_secret("rc15-rotated", &rotated)?;

        let scope = SecretScope::new(
            AdapterFamily::SemanticObserver,
            "observer:respan",
            "https://api.respan.ai:443/v1/eval",
        )?;
        let secret_id = SecretId::parse("secret:observer:respan")?;
        let cx = make_cx(scope, 10_000)?;

        let mut backend = LinuxKeyringBackend::new(
            "com.fss.vault.rc15",
            Zeroizing::new([0x3C; 32]),
            transport.clone(),
            LabEntropy::from_seed([0x77; 32]),
        )?;
        let h1 = backend.store(&cx, &secret_id, canary.clone())?;
        assert_eq!(h1.generation, 1);
        assert_eq!(backend.fetch(&cx, &secret_id)?.secret(), &canary);
        let h2 = backend.rotate(&cx, &secret_id, rotated.clone())?;
        assert_eq!(h2.generation, 2);
        assert_eq!(backend.fetch(&cx, &secret_id)?.secret(), &rotated);
        let _ = backend.revoke(&cx, &secret_id)?;

        // 3. VaultManager::open_with_policy(OsKeychain) round-trip backed by pure-Rust D-Bus UDS.
        let vault_dir = TempVaultDir::new("dbus-vault-mgr")?;
        let mut mgr = VaultManager::open_with_policy(
            vault_dir.path(),
            "site-rc15",
            VaultBackendPolicy::OsKeychain,
            &backend,
            None,
            true,
            KdfParams::for_testing(16)?,
            LabEntropy::from_seed([0x88; 32]),
        )?;
        assert!(mgr.used_os_kek());
        let _ = mgr.store(&cx, &secret_id, canary.clone())?;
        mgr.lock();

        let reopened = VaultManager::open_with_policy(
            vault_dir.path(),
            "site-rc15",
            VaultBackendPolicy::OsKeychain,
            &backend,
            None,
            false,
            KdfParams::for_testing(16)?,
            LabEntropy::from_seed([0x89; 32]),
        )?;
        assert!(reopened.used_os_kek());
        assert_eq!(reopened.fetch(&cx, &secret_id)?.secret(), &canary);

        // 4. Verify zero secret canary leak in Debug/Display outputs and probe diagnostics.
        let debug_surfaces = format!("{report:?} {backend:?} {reopened:?} {h1:?} {h2:?}");
        scanner.assert_clean("dbus_debug_surfaces", debug_surfaces.as_bytes())?;

        // 5. Verify D-Bus protocol members were genuinely exercised on the UDS server.
        let members = state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .observed_members
            .clone();
        for required in [
            "Hello",
            "NameHasOwner",
            "Get",
            "OpenSession",
            "CreateItem",
            "SearchItems",
            "GetSecret",
            "Delete",
            "Close",
        ] {
            assert!(
                members.iter().any(|m| m == required),
                "expected D-Bus member `{required}` to be invoked; saw {members:?}"
            );
        }

        stop.store(true, Ordering::Release);
        let _ = server.join();
        Ok(())
    }

    #[test]
    fn rc15_dbus_locked_collection_headless_and_stalled_socket_fail_closed() -> TestResult {
        // 1. Headless / malformed DBUS_SESSION_BUS_ADDRESS reports UnavailableHeadless and fails closed.
        let headless =
            LinuxDbusSecretServiceTransport::with_address("", Duration::from_millis(250));
        let headless_report = headless.probe();
        assert_eq!(
            headless_report.status,
            OsBackendProbeStatus::UnavailableHeadless
        );
        let headless_backend = LinuxKeyringBackend::new(
            "com.fss.vault.headless",
            Zeroizing::new([0x11; 32]),
            headless,
            LabEntropy::from_seed([0x21; 32]),
        )?;
        let dir_headless = TempVaultDir::new("dbus-headless")?;
        let err = VaultManager::open_with_policy(
            dir_headless.path(),
            "site-headless",
            VaultBackendPolicy::OsKeychain,
            &headless_backend,
            Some(&SecretBytes::from_slice(
                b"unused-passphrase-must-not-fallback",
            )?),
            true,
            KdfParams::for_testing(16)?,
            LabEntropy::from_seed([0x22; 32]),
        )
        .err()
        .ok_or("OsKeychain policy must never silently downgrade on headless host")?;
        assert_eq!(err.error_id(), ERR_SECRET_BACKEND_UNAVAILABLE_001);

        // 2. Locked Secret-Service collection reports Locked and fails closed even in Auto mode!
        let dir_locked = TempVaultDir::new("dbus-locked")?;
        std::fs::create_dir_all(dir_locked.path())?;
        let locked_sock = dir_locked.path().join("locked-dbus.sock");
        let listener = UnixListener::bind(&locked_sock)?;
        listener.set_nonblocking(true)?;
        let state = Arc::new(Mutex::new(MockDbusState {
            has_secrets_owner: true,
            collection_locked: true,
            ..MockDbusState::default()
        }));
        let stop = Arc::new(AtomicBool::new(false));
        let srv_state = Arc::clone(&state);
        let srv_stop = Arc::clone(&stop);
        let server = std::thread::spawn(move || {
            while !srv_stop.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((stream, _)) => handle_mock_dbus_conn(stream, Arc::clone(&srv_state)),
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => break,
                }
            }
        });
        let locked_addr = format!("unix:path={}", locked_sock.display());
        let locked_transport =
            LinuxDbusSecretServiceTransport::with_address(&locked_addr, Duration::from_millis(500));
        assert_eq!(
            locked_transport.probe().status,
            OsBackendProbeStatus::Locked
        );
        let locked_backend = LinuxKeyringBackend::new(
            "com.fss.vault.locked",
            Zeroizing::new([0x22; 32]),
            locked_transport,
            LabEntropy::from_seed([0x23; 32]),
        )?;
        let auto_err = VaultManager::open_with_policy(
            dir_locked.path().join("v"),
            "site-locked",
            VaultBackendPolicy::Auto,
            &locked_backend,
            Some(&SecretBytes::from_slice(
                b"passphrase-must-not-bypass-locked-keyring",
            )?),
            true,
            KdfParams::for_testing(16)?,
            LabEntropy::from_seed([0x24; 32]),
        )
        .err()
        .ok_or("locked keyring must return VaultLocked instead of silently downgrading")?;
        assert_eq!(auto_err.error_id(), ERR_SECRET_VAULT_LOCKED_001);
        stop.store(true, Ordering::Release);
        let _ = server.join();

        // 3. Stalled/hanging mock D-Bus socket cancels within bounded timeout.
        let dir_stall = TempVaultDir::new("dbus-stall")?;
        std::fs::create_dir_all(dir_stall.path())?;
        let stall_sock = dir_stall.path().join("stall-dbus.sock");
        let stall_listener = UnixListener::bind(&stall_sock)?;
        let stall_stop = Arc::new(AtomicBool::new(false));
        let stall_stop_ref = Arc::clone(&stall_stop);
        let stall_srv = std::thread::spawn(move || {
            if let Ok((_conn, _)) = stall_listener.accept() {
                while !stall_stop_ref.load(Ordering::Acquire) {
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
        });
        let started = Instant::now();
        let stalled_transport = LinuxDbusSecretServiceTransport::with_address(
            format!("unix:path={}", stall_sock.display()),
            Duration::from_millis(120),
        );
        let stalled_report = stalled_transport.probe();
        let elapsed = started.elapsed();
        assert_eq!(
            stalled_report.status,
            OsBackendProbeStatus::UnavailableHeadless
        );
        assert!(
            elapsed < Duration::from_secs(2),
            "stalled D-Bus probe must cancel within bounded timeout, took {elapsed:?}"
        );
        stall_stop.store(true, Ordering::Release);
        let _ = stall_srv.join();
        Ok(())
    }
}

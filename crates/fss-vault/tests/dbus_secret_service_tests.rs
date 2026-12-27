#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]
//! `RC-T03` (`fss-rc-bridge-epic-tzu2o.13`): Pure-Rust Linux D-Bus Secret-Service loopback
//! server tests (`SASL EXTERNAL`, `Hello`, `OpenSession`, `CreateItem`, `SearchItems`,
//! `GetSecret`, `Delete`, `Close`), stalled-socket timeout, locked-collection fail-closed,
//! and malformed D-Bus framing fault injections under `#![forbid(unsafe_code)]`.

#[cfg(target_os = "linux")]
mod linux_dbus_t03 {
    use std::collections::BTreeMap;
    use std::error::Error;
    use std::fs::{self, OpenOptions};
    use std::io::{Read, Write};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    use fss_core::{
        BudgetVector, ContentDigest, ContextAuthority, OperationId, RootAuthoritySpec, TimestampNs,
    };
    use fss_vault::{
        AdapterFamily, CAP_SECRET_READ_001, CAP_SECRET_ROTATE_001, CAP_SECRET_WRITE_001,
        CanaryLeakScanner, ERR_SECRET_BACKEND_UNAVAILABLE_001, ERR_SECRET_VAULT_LOCKED_001,
        KdfParams, LabEntropy, LinuxDbusSecretServiceTransport, LinuxKeyringBackend,
        OsBackendProbeStatus, OsVaultTransportKind, SecretAccessCx, SecretBytes, SecretId,
        SecretScope, SecretStore, VaultBackendPolicy, VaultManager,
    };
    use zeroize::Zeroizing;

    type TestResult<T = ()> = Result<T, Box<dyn Error>>;
    static DIR_SEQ: AtomicU64 = AtomicU64::new(1);

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(tag: &str) -> TestResult<Self> {
            let seq = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "fss-rc-t03-dbus-{tag}-{}-{seq}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path)?;
            Ok(Self { path })
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn escape_json(s: &str) -> String {
        let mut out = String::with_capacity(s.len());
        for ch in s.chars() {
            match ch {
                '"' => out.push_str("\\\""),
                '\\' => out.push_str("\\\\"),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                c if (c as u32) < 0x20 => {
                    out.push_str(&format!("\\u{:04x}", c as u32));
                }
                c => out.push(c),
            }
        }
        out
    }

    struct JsonlLogger {
        path: PathBuf,
    }

    impl JsonlLogger {
        fn open(test_name: &str) -> TestResult<Self> {
            let dir = std::env::var_os("FSS_TEST_LOG_DIR")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(|| {
                    std::env::temp_dir().join(format!("fss-rc-t03-logs-{}", std::process::id()))
                });
            fs::create_dir_all(&dir)?;
            let path = dir.join(format!("rc_t03_{test_name}_{}.jsonl", std::process::id()));
            Ok(Self { path })
        }

        #[allow(clippy::too_many_arguments)]
        fn emit(
            &self,
            test_name: &str,
            step_id: &str,
            correlation_id: &str,
            plane: &str,
            seed: u64,
            latency_ms: u64,
            obligations_open: u64,
            input_bytes: &[u8],
            output_bytes: &[u8],
            outcome: &str,
            error_code: Option<&str>,
            detail: &str,
        ) -> TestResult {
            let ts_ms = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0);
            let input_digest = ContentDigest::sha256(input_bytes).to_string();
            let output_digest = ContentDigest::sha256(output_bytes).to_string();
            let err_json = match error_code {
                Some(code) => format!("\"{}\"", escape_json(code)),
                None => "null".to_owned(),
            };
            let line = format!(
                "{{\"ts_ms\":{ts_ms},\"bead_id\":\"fss-rc-bridge-epic-tzu2o.13\",\"test_name\":\"{}\",\"step_id\":\"{}\",\"correlation_id\":\"{}\",\"plane\":\"{}\",\"seed\":{seed},\"latency_ms\":{latency_ms},\"obligations_open\":{obligations_open},\"input_digest\":\"{}\",\"output_digest\":\"{}\",\"outcome\":\"{}\",\"error_code\":{err_json},\"detail\":\"{}\"}}\n",
                escape_json(test_name),
                escape_json(step_id),
                escape_json(correlation_id),
                escape_json(plane),
                escape_json(&input_digest),
                escape_json(&output_digest),
                escape_json(outcome),
                escape_json(detail),
            );
            let mut f = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&self.path)?;
            f.write_all(line.as_bytes())?;
            Ok(())
        }
    }

    #[derive(Default)]
    struct MockDbusState {
        has_secrets_owner: bool,
        collection_locked: bool,
        malformed_reply: bool,
        next_item_id: u64,
        items: BTreeMap<(String, String), (String, Vec<u8>)>,
        observed_members: Vec<String>,
    }

    fn pad_vec(buf: &mut Vec<u8>, align: usize) {
        while !buf.len().is_multiple_of(align) {
            buf.push(0);
        }
    }

    fn push_str(buf: &mut Vec<u8>, s: &str) {
        pad_vec(buf, 4);
        buf.extend_from_slice(&(s.len() as u32).to_le_bytes());
        buf.extend_from_slice(s.as_bytes());
        buf.push(0);
    }

    fn push_sig(buf: &mut Vec<u8>, s: &str) {
        buf.push(s.len() as u8);
        buf.extend_from_slice(s.as_bytes());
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

    fn handle_conn(mut stream: UnixStream, state: Arc<Mutex<MockDbusState>>) {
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
            if st.malformed_reply {
                drop(st);
                // Emit invalid endian byte `0xFF` + truncated malformed D-Bus frame.
                let _ = stream.write_all(&[0xFF, 0x99, 0x00, 0x01, 0xFF, 0xFF, 0xFF, 0x7F]);
                break;
            }
            let reply = match member.as_str() {
                "Hello" => {
                    let mut b = Vec::new();
                    push_str(&mut b, ":1.77");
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
                    push_str(&mut b, "/org/freedesktop/secrets/session/t03");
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
                        push_str(&mut b, "/org/freedesktop/secrets/session/t03");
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

    fn make_cx(scope: SecretScope) -> TestResult<SecretAccessCx> {
        let spec = RootAuthoritySpec {
            trace_id: "trace:rc-t03:dbus".to_owned(),
            operation_id: OperationId::parse("op:rc-t03:dbus")?,
            principal: "principal:operator:t03".to_owned(),
            capabilities: vec![
                CAP_SECRET_READ_001.to_owned(),
                CAP_SECRET_WRITE_001.to_owned(),
                CAP_SECRET_ROTATE_001.to_owned(),
            ],
            deadline: None,
            priority: 1,
            budgets: BudgetVector::default(),
            privacy_scope: "privacy:owner".to_owned(),
            retention_scope: "retention:standard".to_owned(),
            anchor_universe: ContentDigest::sha256(b"rc-t03-dbus"),
            generation: 1,
        };
        let authority = ContextAuthority::new_root(spec)?;
        Ok(SecretAccessCx::new(authority, scope, TimestampNs(10_000))?)
    }

    #[test]
    fn rc_t03_dbus_full_lifecycle_without_secret_tool_and_zero_canary_leak() -> TestResult {
        let test_name = "rc_t03_dbus_full_lifecycle";
        let logger = JsonlLogger::open(test_name)?;
        let started = Instant::now();

        let dir = TempDir::new("lifecycle")?;
        let sock_path = dir.path().join("dbus.sock");
        let listener = UnixListener::bind(&sock_path)?;
        listener.set_nonblocking(true)?;
        let state = Arc::new(Mutex::new(MockDbusState {
            has_secrets_owner: true,
            collection_locked: false,
            malformed_reply: false,
            ..MockDbusState::default()
        }));
        let stop = Arc::new(AtomicBool::new(false));
        let srv_state = Arc::clone(&state);
        let srv_stop = Arc::clone(&stop);
        let server = std::thread::spawn(move || {
            while !srv_stop.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((stream, _)) => handle_conn(stream, Arc::clone(&srv_state)),
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => break,
                }
            }
        });

        let addr = format!("unix:path={}", sock_path.display());
        let transport =
            LinuxDbusSecretServiceTransport::with_address(&addr, Duration::from_millis(1_000));
        let report = transport.probe();
        if report.status != OsBackendProbeStatus::Available
            || report.transport_kind != OsVaultTransportKind::PureRustDbusUds
        {
            return Err(format!("unexpected probe report: {report:?}").into());
        }

        let canary = SecretBytes::from_slice(b"FSS_CANARY_SECRET_RC15_991827")?;
        let mut scanner = CanaryLeakScanner::new();
        scanner.register_secret("rc15-t03-canary", &canary)?;

        let scope = SecretScope::new(
            AdapterFamily::Rtsp,
            "sensor:front-door",
            "rtsp://10.0.0.10:554/stream1",
        )?;
        let secret_id = SecretId::parse("secret:cam:front")?;
        let cx = make_cx(scope)?;

        let mut backend = LinuxKeyringBackend::new(
            "com.fss.vault.t03",
            Zeroizing::new([0x4A; 32]),
            transport,
            LabEntropy::from_seed([0x19; 32]),
        )?;
        let _ = backend.store(&cx, &secret_id, canary.clone())?;
        if backend.fetch(&cx, &secret_id)?.secret() != &canary {
            return Err("fetched secret bytes did not match stored canary".into());
        }
        let _ = backend.revoke(&cx, &secret_id)?;

        // VaultManager composition over pure-Rust D-Bus UDS.
        let vdir = TempDir::new("vault-mgr")?;
        let mut mgr = VaultManager::open_with_policy(
            vdir.path().join("vault"),
            "site-t03",
            VaultBackendPolicy::OsKeychain,
            &backend,
            None,
            true,
            KdfParams::for_testing(16)?,
            LabEntropy::from_seed([0x29; 32]),
        )?;
        if !mgr.used_os_kek() {
            return Err("expected VaultManager to use OS KEK over D-Bus".into());
        }
        let _ = mgr.store(&cx, &secret_id, canary.clone())?;
        mgr.lock();

        let debug_out = format!("{report:?} {backend:?} {mgr:?}");
        scanner.assert_clean("t03_dbus_debug", debug_out.as_bytes())?;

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
            if !members.iter().any(|m| m == required) {
                return Err(format!("missing D-Bus member `{required}`; saw {members:?}").into());
            }
        }

        stop.store(true, Ordering::Release);
        let _ = server.join();
        logger.emit(
            test_name,
            "full_dbus_roundtrip",
            "corr:t03:dbus:1",
            "authority",
            1501,
            started.elapsed().as_millis() as u64,
            0,
            addr.as_bytes(),
            format!("{members:?}").as_bytes(),
            "pass",
            None,
            "pure-Rust UDS D-Bus roundtrip + VaultManager + zero canary leak passed",
        )?;
        Ok(())
    }

    #[test]
    fn rc_t03_dbus_fault_matrix_stalled_locked_and_malformed_framing() -> TestResult {
        let test_name = "rc_t03_dbus_fault_matrix";
        let logger = JsonlLogger::open(test_name)?;

        // 1. Stalled D-Bus socket cancels within bounded timeout.
        let t0 = Instant::now();
        let dir_stall = TempDir::new("stall")?;
        let stall_sock = dir_stall.path().join("stall.sock");
        let stall_listener = UnixListener::bind(&stall_sock)?;
        let stall_stop = Arc::new(AtomicBool::new(false));
        let stop_ref = Arc::clone(&stall_stop);
        let stall_srv = std::thread::spawn(move || {
            if let Ok((_conn, _)) = stall_listener.accept() {
                while !stop_ref.load(Ordering::Acquire) {
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
        });
        let stalled_transport = LinuxDbusSecretServiceTransport::with_address(
            format!("unix:path={}", stall_sock.display()),
            Duration::from_millis(120),
        );
        let stalled_probe = stalled_transport.probe();
        let stall_elapsed = t0.elapsed();
        stall_stop.store(true, Ordering::Release);
        let _ = stall_srv.join();
        if stalled_probe.status != OsBackendProbeStatus::UnavailableHeadless
            || stall_elapsed >= Duration::from_secs(2)
        {
            return Err(format!(
                "stalled probe failed bounds: status={:?} elapsed={stall_elapsed:?}",
                stalled_probe.status
            )
            .into());
        }
        logger.emit(
            test_name,
            "stalled_socket_timeout",
            "corr:t03:fault:1",
            "authority",
            1502,
            stall_elapsed.as_millis() as u64,
            0,
            b"stalled-socket",
            stalled_probe.status.as_str().as_bytes(),
            "pass",
            None,
            "stalled D-Bus socket bounded-timeout cancelled cleanly",
        )?;

        // 2. Locked collection fails closed even in Auto mode (zero silent downgrade!).
        let t1 = Instant::now();
        let dir_locked = TempDir::new("locked")?;
        let locked_sock = dir_locked.path().join("locked.sock");
        let listener = UnixListener::bind(&locked_sock)?;
        listener.set_nonblocking(true)?;
        let locked_state = Arc::new(Mutex::new(MockDbusState {
            has_secrets_owner: true,
            collection_locked: true,
            malformed_reply: false,
            ..MockDbusState::default()
        }));
        let lstop = Arc::new(AtomicBool::new(false));
        let ls = Arc::clone(&locked_state);
        let lt = Arc::clone(&lstop);
        let lsrv = std::thread::spawn(move || {
            while !lt.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((stream, _)) => handle_conn(stream, Arc::clone(&ls)),
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => break,
                }
            }
        });
        let locked_transport = LinuxDbusSecretServiceTransport::with_address(
            format!("unix:path={}", locked_sock.display()),
            Duration::from_millis(500),
        );
        if locked_transport.probe().status != OsBackendProbeStatus::Locked {
            return Err("expected Locked status on locked collection".into());
        }
        let locked_backend = LinuxKeyringBackend::new(
            "com.fss.vault.t03.locked",
            Zeroizing::new([0x33; 32]),
            locked_transport,
            LabEntropy::from_seed([0x34; 32]),
        )?;
        let err = VaultManager::open_with_policy(
            dir_locked.path().join("v"),
            "site-locked",
            VaultBackendPolicy::Auto,
            &locked_backend,
            Some(&SecretBytes::from_slice(b"must-not-silently-downgrade")?),
            true,
            KdfParams::for_testing(16)?,
            LabEntropy::from_seed([0x35; 32]),
        )
        .err()
        .ok_or("locked collection must return ERR-SECRET-VAULT-LOCKED-001")?;
        lstop.store(true, Ordering::Release);
        let _ = lsrv.join();
        if err.error_id() != ERR_SECRET_VAULT_LOCKED_001 {
            return Err(format!(
                "expected {ERR_SECRET_VAULT_LOCKED_001}, got {}",
                err.error_id()
            )
            .into());
        }
        logger.emit(
            test_name,
            "locked_collection_fail_closed",
            "corr:t03:fault:2",
            "authority",
            1503,
            t1.elapsed().as_millis() as u64,
            0,
            b"locked-collection",
            err.error_id().as_bytes(),
            "pass",
            Some(ERR_SECRET_VAULT_LOCKED_001),
            "locked Secret-Service refused silent Auto downgrade",
        )?;

        // 3. Malformed D-Bus framing returns clean typed error with zero panics.
        let t2 = Instant::now();
        let dir_bad = TempDir::new("malformed")?;
        let bad_sock = dir_bad.path().join("malformed.sock");
        let bad_listener = UnixListener::bind(&bad_sock)?;
        bad_listener.set_nonblocking(true)?;
        let bad_state = Arc::new(Mutex::new(MockDbusState {
            has_secrets_owner: true,
            collection_locked: false,
            malformed_reply: true,
            ..MockDbusState::default()
        }));
        let bstop = Arc::new(AtomicBool::new(false));
        let bs = Arc::clone(&bad_state);
        let bt = Arc::clone(&bstop);
        let bsrv = std::thread::spawn(move || {
            while !bt.load(Ordering::Acquire) {
                match bad_listener.accept() {
                    Ok((stream, _)) => handle_conn(stream, Arc::clone(&bs)),
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => break,
                }
            }
        });
        let bad_transport = LinuxDbusSecretServiceTransport::with_address(
            format!("unix:path={}", bad_sock.display()),
            Duration::from_millis(500),
        );
        let bad_backend = LinuxKeyringBackend::new(
            "com.fss.vault.t03.malformed",
            Zeroizing::new([0x44; 32]),
            bad_transport,
            LabEntropy::from_seed([0x45; 32]),
        )?;
        let bad_err = VaultManager::open_with_policy(
            dir_bad.path().join("v"),
            "site-bad",
            VaultBackendPolicy::OsKeychain,
            &bad_backend,
            None,
            true,
            KdfParams::for_testing(16)?,
            LabEntropy::from_seed([0x46; 32]),
        )
        .err()
        .ok_or("malformed D-Bus framing must fail closed with typed error")?;
        bstop.store(true, Ordering::Release);
        let _ = bsrv.join();
        if bad_err.error_id() != ERR_SECRET_BACKEND_UNAVAILABLE_001 {
            return Err(format!(
                "expected {ERR_SECRET_BACKEND_UNAVAILABLE_001}, got {}",
                bad_err.error_id()
            )
            .into());
        }
        logger.emit(
            test_name,
            "malformed_dbus_framing",
            "corr:t03:fault:3",
            "authority",
            1504,
            t2.elapsed().as_millis() as u64,
            0,
            b"malformed-dbus-bytes",
            bad_err.error_id().as_bytes(),
            "pass",
            Some(ERR_SECRET_BACKEND_UNAVAILABLE_001),
            "malformed D-Bus frame returned clean typed BackendUnavailable error with zero panic",
        )?;
        Ok(())
    }
}

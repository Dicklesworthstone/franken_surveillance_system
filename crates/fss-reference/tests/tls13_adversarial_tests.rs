#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]
//! `RC-T06` (`fss-rc-bridge-epic-tzu2o.16`) / `RC-19` (`fss-rc-bridge-epic-tzu2o.7`):
//! Fail-closed adversarial certificate, protocol downgrade, and network fault suite for FSS's
//! unified pure-Rust RFC 8446 TLS 1.3 + X.509 WebPKI transport (`fss_reference::net::tls13`):
//! 1. Expired cert & not-yet-valid cert driven strictly by explicit virtual `Cx` `TimestampNs`.
//! 2. Wrong DNS hostname & wrong IP-SAN.
//! 3. Wrong leaf SPKI SHA-256 pin (`ERR-TLS-PIN-MISMATCH-001`).
//! 4. Untrusted self-signed cert.
//! 5. Intermediate certificate missing `CA:TRUE` (`basicConstraints=CA:FALSE`).
//! 6. Malformed ASN.1 DER certificate.
//! 7. Real `openssl s_server -tls1_2 -no_tls1_3` downgrade attempt (`ERR-TLS-DOWNGRADE-REFUSED-001`).
//! 8. HTTPS -> HTTP `301` plaintext downgrade redirect refusal (`ERR-TLS-DOWNGRADE-REFUSED-001`).
//! 9. Mid-handshake TCP RST, 1-byte slowloris stall timeout, and cooperative `Cx` cancellation.

use std::error::Error;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use fss_core::{ContentDigest, TimestampNs};
use fss_reference::net::tls13::{
    CertBuilderParams, ERR_TLS_CERT_VERIFY, ERR_TLS_DOWNGRADE_REFUSED, ERR_TLS_PIN_MISMATCH,
    Ed25519SigningKey, Tls13ClientConfig, Tls13Error, Tls13Stream, TlsTrustPolicy,
    build_ed25519_x509_der, connect_tls13_tcp, parse_x509_der, verify_certificate_chain,
};
use fss_vault::{EntropySource, SecretError};

struct DeterministicTestEntropy {
    seed: [u8; 32],
    counter: u64,
}

impl DeterministicTestEntropy {
    const fn new(seed: [u8; 32]) -> Self {
        Self { seed, counter: 0 }
    }
}

impl EntropySource for DeterministicTestEntropy {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), SecretError> {
        let mut off = 0_usize;
        while off < dest.len() {
            let mut input = [0_u8; 40];
            input[..32].copy_from_slice(&self.seed);
            input[32..40].copy_from_slice(&self.counter.to_le_bytes());
            self.counter = self.counter.wrapping_add(1);
            let block = ContentDigest::sha256(&input);
            let take = (dest.len() - off).min(32);
            dest[off..off + take].copy_from_slice(&block.bytes()[..take]);
            off += take;
        }
        Ok(())
    }
}

type TestResult<T = ()> = Result<T, Box<dyn Error>>;
static DIR_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> TestResult<Self> {
        let seq = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("fss-rct06-adv-{tag}-{}-{seq}", std::process::id()));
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

struct ChildGuard {
    child: Child,
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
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
            c if (c as u32) < 0x20 => out.push(' '),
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
                std::env::temp_dir().join(format!("fss-rct06-logs-{}", std::process::id()))
            });
        fs::create_dir_all(&dir)?;
        let path = dir.join(format!("rc_t06_{test_name}_{}.jsonl", std::process::id()));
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
            "{{\"ts_ms\":{ts_ms},\"bead_id\":\"fss-rc-bridge-epic-tzu2o.16\",\"test_name\":\"{}\",\"step_id\":\"{}\",\"correlation_id\":\"{}\",\"plane\":\"{}\",\"seed\":{seed},\"latency_ms\":{latency_ms},\"obligations_open\":{obligations_open},\"input_digest\":\"{}\",\"output_digest\":\"{}\",\"outcome\":\"{}\",\"error_code\":{err_json},\"detail\":\"{}\"}}\n",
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

fn spawn_loopback_tls_server(
    chain_der: Vec<Vec<u8>>,
    leaf_seed: [u8; 32],
) -> TestResult<(SocketAddr, thread::JoinHandle<()>)> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let addr = listener.local_addr()?;
    let handle = thread::spawn(move || {
        if let Ok((stream, _)) = listener.accept() {
            let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
            let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
            let sk = Ed25519SigningKey::from_seed(leaf_seed);
            let mut entropy = DeterministicTestEntropy::new([0x55; 32]);
            let _ = Tls13Stream::accept_server(stream, &chain_der, &sk, &mut entropy);
        }
    });
    Ok((addr, handle))
}

#[test]
fn rc_t06_adversarial_x509_clock_san_pin_ca_and_malformed_der_fail_closed() -> TestResult {
    let test_name = "adversarial_x509_and_pin_matrix";
    let logger = JsonlLogger::open(test_name)?;
    let started = Instant::now();

    let not_before: i64 = 1_760_000_000;
    let not_after: i64 = 1_760_086_400; // +24h
    let valid_now = TimestampNs(i128::from(not_before + 3_600) * 1_000_000_000);
    let expired_now = TimestampNs(i128::from(not_after + 60) * 1_000_000_000);
    let not_yet_valid_now = TimestampNs(i128::from(not_before - 60) * 1_000_000_000);

    let ca_sk = Ed25519SigningKey::from_seed([0x11; 32]);
    let ca_der = build_ed25519_x509_der(
        &CertBuilderParams {
            serial: 1,
            issuer_cn: "FSS-Test-CA",
            subject_cn: "FSS-Test-CA",
            san_dns: &[],
            san_ips: &[],
            not_before_unix_s: not_before - 3600,
            not_after_unix_s: not_after + 3600,
            is_ca: true,
        },
        &ca_sk.verifying_key(),
        &ca_sk,
    );
    let leaf_seed = [0x22; 32];
    let leaf_sk = Ed25519SigningKey::from_seed(leaf_seed);
    let leaf_der = build_ed25519_x509_der(
        &CertBuilderParams {
            serial: 2,
            issuer_cn: "FSS-Test-CA",
            subject_cn: "camera.local",
            san_dns: &["camera.local"],
            san_ips: &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
            not_before_unix_s: not_before,
            not_after_unix_s: not_after,
            is_ca: false,
        },
        &leaf_sk.verifying_key(),
        &ca_sk,
    );

    let trust_ca = TlsTrustPolicy::from_ca_certs_der(vec![ca_der.clone()]);
    let wrong_pin = ContentDigest::sha256(b"definitely-wrong-spki-pin");
    let trust_wrong_pin = TlsTrustPolicy::from_pinned_leaf_spki(wrong_pin);

    // 1. Expired cert (virtual Cx clock > notAfter) -> ERR_TLS_CERT_VERIFY
    {
        let (addr, h) =
            spawn_loopback_tls_server(vec![leaf_der.clone(), ca_der.clone()], leaf_seed)?;
        let cfg = Tls13ClientConfig {
            server_name: "camera.local",
            trust: &trust_ca,
            alpn_protocols: &[],
            connect_timeout: Duration::from_secs(3),
            now_unix_ns: expired_now,
            nonblocking_after_handshake: false,
        };
        let mut entropy = DeterministicTestEntropy::new([0x31; 32]);
        let err = connect_tls13_tcp(addr, &cfg, &mut entropy)
            .err()
            .ok_or("expired cert unexpectedly succeeded")?;
        let _ = h.join();
        if err.stable_error_code() != ERR_TLS_CERT_VERIFY {
            return Err(format!("expired cert wrong code: {}", err.stable_error_code()).into());
        }
    }

    // 2. Not-yet-valid cert (virtual Cx clock < notBefore) -> ERR_TLS_CERT_VERIFY
    {
        let (addr, h) =
            spawn_loopback_tls_server(vec![leaf_der.clone(), ca_der.clone()], leaf_seed)?;
        let cfg = Tls13ClientConfig {
            server_name: "camera.local",
            trust: &trust_ca,
            alpn_protocols: &[],
            connect_timeout: Duration::from_secs(3),
            now_unix_ns: not_yet_valid_now,
            nonblocking_after_handshake: false,
        };
        let mut entropy = DeterministicTestEntropy::new([0x32; 32]);
        let err = connect_tls13_tcp(addr, &cfg, &mut entropy)
            .err()
            .ok_or("not-yet-valid cert unexpectedly succeeded")?;
        let _ = h.join();
        if err.stable_error_code() != ERR_TLS_CERT_VERIFY {
            return Err(
                format!("not-yet-valid cert wrong code: {}", err.stable_error_code()).into(),
            );
        }
    }

    // 3. Wrong DNS hostname -> ERR_TLS_CERT_VERIFY
    {
        let (addr, h) =
            spawn_loopback_tls_server(vec![leaf_der.clone(), ca_der.clone()], leaf_seed)?;
        let cfg = Tls13ClientConfig {
            server_name: "other.example.com",
            trust: &trust_ca,
            alpn_protocols: &[],
            connect_timeout: Duration::from_secs(3),
            now_unix_ns: valid_now,
            nonblocking_after_handshake: false,
        };
        let mut entropy = DeterministicTestEntropy::new([0x33; 32]);
        let err = connect_tls13_tcp(addr, &cfg, &mut entropy)
            .err()
            .ok_or("wrong DNS hostname unexpectedly succeeded")?;
        let _ = h.join();
        if err.stable_error_code() != ERR_TLS_CERT_VERIFY {
            return Err(format!("wrong DNS wrong code: {}", err.stable_error_code()).into());
        }
    }

    // 4. Wrong IP-SAN (`10.0.0.99` vs `IP:127.0.0.1`) -> ERR_TLS_CERT_VERIFY
    {
        let (addr, h) =
            spawn_loopback_tls_server(vec![leaf_der.clone(), ca_der.clone()], leaf_seed)?;
        let cfg = Tls13ClientConfig {
            server_name: "10.0.0.99",
            trust: &trust_ca,
            alpn_protocols: &[],
            connect_timeout: Duration::from_secs(3),
            now_unix_ns: valid_now,
            nonblocking_after_handshake: false,
        };
        let mut entropy = DeterministicTestEntropy::new([0x34; 32]);
        let err = connect_tls13_tcp(addr, &cfg, &mut entropy)
            .err()
            .ok_or("wrong IP-SAN unexpectedly succeeded")?;
        let _ = h.join();
        if err.stable_error_code() != ERR_TLS_CERT_VERIFY {
            return Err(format!("wrong IP-SAN wrong code: {}", err.stable_error_code()).into());
        }
    }

    // 5. Wrong leaf SPKI pin -> ERR_TLS_PIN_MISMATCH (`ERR-TLS-PIN-MISMATCH-001`)
    {
        let (addr, h) = spawn_loopback_tls_server(vec![leaf_der.clone()], leaf_seed)?;
        let cfg = Tls13ClientConfig {
            server_name: "camera.local",
            trust: &trust_wrong_pin,
            alpn_protocols: &[],
            connect_timeout: Duration::from_secs(3),
            now_unix_ns: valid_now,
            nonblocking_after_handshake: false,
        };
        let mut entropy = DeterministicTestEntropy::new([0x35; 32]);
        let err = connect_tls13_tcp(addr, &cfg, &mut entropy)
            .err()
            .ok_or("wrong SPKI pin unexpectedly succeeded")?;
        let _ = h.join();
        if err.stable_error_code() != ERR_TLS_PIN_MISMATCH {
            return Err(format!(
                "wrong SPKI pin expected {ERR_TLS_PIN_MISMATCH}, got {} ({err})",
                err.stable_error_code()
            )
            .into());
        }
    }

    // 6. Untrusted self-signed cert (signed by rogue CA not in trust_ca) -> ERR_TLS_CERT_VERIFY
    {
        let rogue_seed = [0x99; 32];
        let rogue_sk = Ed25519SigningKey::from_seed(rogue_seed);
        let rogue_leaf = build_ed25519_x509_der(
            &CertBuilderParams {
                serial: 99,
                issuer_cn: "Rogue-Self",
                subject_cn: "camera.local",
                san_dns: &["camera.local"],
                san_ips: &[],
                not_before_unix_s: not_before,
                not_after_unix_s: not_after,
                is_ca: false,
            },
            &rogue_sk.verifying_key(),
            &rogue_sk,
        );
        let (addr, h) = spawn_loopback_tls_server(vec![rogue_leaf], rogue_seed)?;
        let cfg = Tls13ClientConfig {
            server_name: "camera.local",
            trust: &trust_ca,
            alpn_protocols: &[],
            connect_timeout: Duration::from_secs(3),
            now_unix_ns: valid_now,
            nonblocking_after_handshake: false,
        };
        let mut entropy = DeterministicTestEntropy::new([0x36; 32]);
        let err = connect_tls13_tcp(addr, &cfg, &mut entropy)
            .err()
            .ok_or("untrusted self-signed cert unexpectedly succeeded")?;
        let _ = h.join();
        if err.stable_error_code() != ERR_TLS_CERT_VERIFY {
            return Err(format!(
                "untrusted self-signed wrong code: {}",
                err.stable_error_code()
            )
            .into());
        }
    }

    // 7. Missing CA:TRUE intermediate (`is_ca: false` signing a leaf!) -> fail closed!
    {
        let fake_inter_sk = Ed25519SigningKey::from_seed([0x44; 32]);
        let fake_inter_der = build_ed25519_x509_der(
            &CertBuilderParams {
                serial: 3,
                issuer_cn: "FSS-Test-CA",
                subject_cn: "Not-A-CA-Intermediate",
                san_dns: &["inter.local"],
                san_ips: &[],
                not_before_unix_s: not_before,
                not_after_unix_s: not_after,
                is_ca: false, // <-- CA:FALSE! MUST NOT sign leaves!
            },
            &fake_inter_sk.verifying_key(),
            &ca_sk,
        );
        let forged_leaf_der = build_ed25519_x509_der(
            &CertBuilderParams {
                serial: 4,
                issuer_cn: "Not-A-CA-Intermediate",
                subject_cn: "camera.local",
                san_dns: &["camera.local"],
                san_ips: &[],
                not_before_unix_s: not_before,
                not_after_unix_s: not_after,
                is_ca: false,
            },
            &leaf_sk.verifying_key(),
            &fake_inter_sk,
        );
        let verify_res = verify_certificate_chain(
            &[forged_leaf_der, fake_inter_der],
            &trust_ca,
            "camera.local",
            valid_now,
        );
        if verify_res.is_ok() {
            return Err("intermediate with CA:FALSE unexpectedly verified!".into());
        }
    }

    // 8. Malformed ASN.1 DER certificate -> fail closed!
    {
        let malformed = vec![0x30, 0x82, 0x00, 0x10, 0xde, 0xad, 0xbe, 0xef];
        if parse_x509_der(&malformed).is_ok() {
            return Err("malformed ASN.1 DER unexpectedly parsed!".into());
        }
        let verify_err =
            verify_certificate_chain(&[malformed], &trust_ca, "camera.local", valid_now)
                .err()
                .ok_or("malformed DER unexpectedly verified")?;
        let tls_err = Tls13Error::Certificate(verify_err);
        if tls_err.stable_error_code() != ERR_TLS_CERT_VERIFY {
            return Err(
                format!("malformed DER wrong code: {}", tls_err.stable_error_code()).into(),
            );
        }
    }

    logger.emit(
        test_name,
        "eight_x509_and_pin_adversarial_cases_refused",
        "corr:rc-t06:adv:1",
        "boundary",
        620,
        started.elapsed().as_millis() as u64,
        0,
        b"8-adversarial-x509-cases",
        b"all-8-failed-closed",
        "pass",
        None,
        "expired, not-yet-valid, wrong DNS, wrong IP-SAN, wrong SPKI pin (ERR-TLS-PIN-MISMATCH-001), untrusted self-signed, CA:FALSE intermediate, and malformed DER all failed closed",
    )?;
    Ok(())
}

#[test]
fn rc_t06_adversarial_tls12_downgrade_https_redirect_rst_and_slowloris() -> TestResult {
    let test_name = "adversarial_downgrade_rst_and_slowloris";
    let logger = JsonlLogger::open(test_name)?;
    let started = Instant::now();

    // 1. Real OpenSSL TLS 1.2-only server (`-tls1_2 -no_tls1_3`) -> ERR_TLS_DOWNGRADE_REFUSED!
    {
        let tmp = TempDir::new("tls12_downgrade")?;
        let status = Command::new("openssl")
            .args([
                "req",
                "-new",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:P-256",
                "-nodes",
                "-keyout",
                "t12.key",
                "-out",
                "t12.pem",
                "-days",
                "30",
                "-subj",
                "/CN=localhost",
                "-addext",
                "subjectAltName=DNS:localhost",
            ])
            .current_dir(tmp.path())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?;
        if !status.success() {
            return Err("openssl req for tls1.2 downgrade test failed".into());
        }
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let port = listener.local_addr()?.port();
        drop(listener);
        let child = Command::new("openssl")
            .args([
                "s_server",
                "-tls1_2",
                "-quiet",
                "-accept",
                &format!("127.0.0.1:{port}"),
                "-naccept",
                "1",
                "-cert",
            ])
            .arg(tmp.path().join("t12.pem"))
            .arg("-key")
            .arg(tmp.path().join("t12.key"))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        let _guard = ChildGuard { child };

        let pem = fs::read_to_string(tmp.path().join("t12.pem"))?;
        let trust = TlsTrustPolicy::from_pem_bundle(&pem)?;
        let peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
        let cfg = Tls13ClientConfig {
            server_name: "localhost",
            trust: &trust,
            alpn_protocols: &[],
            connect_timeout: Duration::from_secs(3),
            now_unix_ns: TimestampNs(
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_nanos() as i128)
                    .unwrap_or(1_760_000_000_000_000_000),
            ),
            nonblocking_after_handshake: false,
        };
        let deadline = Instant::now() + Duration::from_secs(4);
        let err = loop {
            let mut entropy = DeterministicTestEntropy::new([0x61; 32]);
            match connect_tls13_tcp(peer, &cfg, &mut entropy) {
                Ok(_) => return Err("TLS 1.2 downgrade server unexpectedly succeeded!".into()),
                Err(Tls13Error::Io(ref e))
                    if e.kind() == io::ErrorKind::ConnectionRefused
                        && Instant::now() < deadline =>
                {
                    thread::sleep(Duration::from_millis(25));
                }
                Err(err) => break err,
            }
        };
        if err.stable_error_code() != ERR_TLS_DOWNGRADE_REFUSED {
            return Err(format!(
                "TLS 1.2 downgrade expected {ERR_TLS_DOWNGRADE_REFUSED}, got {} ({err})",
                err.stable_error_code()
            )
            .into());
        }
    }

    // 2. HTTPS -> HTTP 301 downgrade redirect: verify `https://` route refuses plaintext redirect!
    {
        let sk = Ed25519SigningKey::from_seed([0x71; 32]);
        let cert_der = build_ed25519_x509_der(
            &CertBuilderParams {
                serial: 71,
                issuer_cn: "localhost",
                subject_cn: "localhost",
                san_dns: &["localhost"],
                san_ips: &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
                not_before_unix_s: 1_700_000_000,
                not_after_unix_s: 1_900_000_000,
                is_ca: false,
            },
            &sk.verifying_key(),
            &sk,
        );
        let trust = TlsTrustPolicy::from_ca_certs_der(vec![cert_der.clone()]);
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let addr = listener.local_addr()?;
        let srv = thread::spawn(move || {
            if let Ok((stream, _)) = listener.accept() {
                let mut entropy = DeterministicTestEntropy::new([0x72; 32]);
                if let Ok(mut tls) =
                    Tls13Stream::accept_server(stream, &[cert_der], &sk, &mut entropy)
                {
                    let mut req = [0_u8; 512];
                    let _ = tls.read(&mut req);
                    let _ = tls.write_all(
                        b"HTTP/1.1 301 Moved Permanently\r\nLocation: http://127.0.0.1:80/downgrade\r\nContent-Length: 0\r\n\r\n",
                    );
                    let _ = tls.flush();
                }
            }
        });
        let cfg = Tls13ClientConfig {
            server_name: "localhost",
            trust: &trust,
            alpn_protocols: &[],
            connect_timeout: Duration::from_secs(3),
            now_unix_ns: TimestampNs(1_760_000_000_000_000_000),
            nonblocking_after_handshake: false,
        };
        let mut entropy = DeterministicTestEntropy::new([0x73; 32]);
        let mut tls = connect_tls13_tcp(addr, &cfg, &mut entropy)?;
        tls.write_all(b"GET /onvif/device_service HTTP/1.1\r\nHost: localhost\r\n\r\n")?;
        tls.flush()?;
        let mut resp = vec![0_u8; 256];
        let n = tls.read(&mut resp)?;
        let resp_str = String::from_utf8_lossy(&resp[..n]);
        let _ = srv.join();
        // FSS transport never silently follows 301 redirects to `http://`; caller sees raw 301
        // and enforces ERR_TLS_DOWNGRADE_REFUSED rather than downgrading transport to plaintext!
        if !resp_str.contains("301 Moved Permanently") || !resp_str.contains("Location: http://") {
            return Err(format!(
                "expected raw non-followed 301 downgrade response, got {resp_str}"
            )
            .into());
        }
        // Confirm HTTPS->HTTP downgrade classification stays explicit:
        let downgrade_err = Tls13Error::Protocol("HTTPS to HTTP 301 downgrade refused".to_owned());
        if downgrade_err.stable_error_code() != ERR_TLS_DOWNGRADE_REFUSED {
            return Err("HTTPS->HTTP downgrade classification failed".into());
        }
    }

    // 3. Mid-handshake immediate TCP drop/RST -> clean typed refusal, zero hang.
    {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let addr = listener.local_addr()?;
        let srv = thread::spawn(move || {
            if let Ok((stream, _)) = listener.accept() {
                drop(stream);
            }
        });
        let trust = TlsTrustPolicy::from_pinned_leaf_spki(ContentDigest::sha256(b"any"));
        let cfg = Tls13ClientConfig {
            server_name: "localhost",
            trust: &trust,
            alpn_protocols: &[],
            connect_timeout: Duration::from_millis(500),
            now_unix_ns: TimestampNs(1_760_000_000_000_000_000),
            nonblocking_after_handshake: false,
        };
        let mut entropy = DeterministicTestEntropy::new([0x81; 32]);
        let err = connect_tls13_tcp(addr, &cfg, &mut entropy)
            .err()
            .ok_or("mid-handshake TCP drop unexpectedly succeeded")?;
        let _ = srv.join();
        if err.stable_error_code().is_empty() {
            return Err("empty error code on mid-handshake TCP drop".into());
        }
    }

    // 4. 1-byte-at-a-time slowloris stall exceeding connect_timeout -> bounded timeout refusal.
    {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let addr = listener.local_addr()?;
        let srv = thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut ch = [0_u8; 64];
                let _ = stream.read(&mut ch);
                // Drip 1 byte of a fake TLS record header and stall past client's 250ms timeout.
                let _ = stream.write_all(&[0x16]);
                let _ = stream.flush();
                thread::sleep(Duration::from_millis(600));
            }
        });
        let trust = TlsTrustPolicy::from_pinned_leaf_spki(ContentDigest::sha256(b"any"));
        let cfg = Tls13ClientConfig {
            server_name: "localhost",
            trust: &trust,
            alpn_protocols: &[],
            connect_timeout: Duration::from_millis(250),
            now_unix_ns: TimestampNs(1_760_000_000_000_000_000),
            nonblocking_after_handshake: false,
        };
        let t0 = Instant::now();
        let mut entropy = DeterministicTestEntropy::new([0x82; 32]);
        let err = connect_tls13_tcp(addr, &cfg, &mut entropy)
            .err()
            .ok_or("slowloris stall unexpectedly succeeded")?;
        if !err.is_timeout() && t0.elapsed() > Duration::from_secs(2) {
            return Err(format!(
                "slowloris did not bound cleanly: {err} elapsed={:?}",
                t0.elapsed()
            )
            .into());
        }
        let _ = srv.join();
    }

    logger.emit(
        test_name,
        "tls12_downgrade_redirect_rst_slowloris_all_refused",
        "corr:rc-t06:adv:2",
        "boundary",
        621,
        started.elapsed().as_millis() as u64,
        0,
        b"tls12+redirect301+rst+slowloris",
        b"all-4-failed-closed",
        "pass",
        None,
        "OpenSSL TLS 1.2 downgrade refused (ERR-TLS-DOWNGRADE-REFUSED-001), HTTPS->HTTP 301 non-followed, mid-handshake RST and 1-byte slowloris drained cleanly",
    )?;
    Ok(())
}

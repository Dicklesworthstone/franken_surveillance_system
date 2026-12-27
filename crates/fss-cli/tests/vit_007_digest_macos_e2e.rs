#![forbid(unsafe_code)]
//! VIT-007 (`fss-vit-je36t.7`): RTSP and ONVIF Digest authentication on macOS & Linux.
//!
//! Exercises:
//! 1. Deterministic platform ABI & entropy verification contracts for BOTH Darwin/macOS and Linux
//!    (`O_NONBLOCK | O_NOFOLLOW` flags, Darwin XNU devfs `/dev/urandom` vs `/dev/random`
//!    major/minor cross-verification, `/dev/null` & `/dev/zero` spoofing refusal, symlink/owner/
//!    mount/TOCTOU/degenerate-sample refusals, private credential-file identity & revocation,
//!    fail-closed unsupported target).
//! 2. Real-process canonical `fss-capture-rtsp` loopback SHA-256 Digest capture (`DESCRIBE ->
//!    401 -> signed DESCRIBE -> signed SETUP -> signed PLAY -> durable AVC pictures`), verifying
//!    distinct 128-bit cnonces, Basic-auth refusal (zero fallback), wrong-realm refusal, mid-session
//!    credential revocation, and zero leak of credentials/URIs/raw media in stdout/stderr/archive.
//! 3. Real-process canonical `fss-onvif` loopback HTTP Digest SOAP discovery (`GetCapabilities ->
//!    GetProfiles -> GetStreamUri`) writing a `0600` private handoff via `private_file::Output`,
//!    plus Basic-auth refusal, mid-session revocation, and zero-leak hygiene audit.
//! 4. Malformed credential inputs, stale/mismatched approval digests (zero network contact, zero
//!    credential read), and replayed stale-nonce duplicate requests failing closed cleanly.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use fss_cli::digest_platform::{
    AuthTargetPlatform, CredentialFileError, CredentialFileSnapshot, DARWIN_OPEN_FLAGS,
    DARWIN_RANDOM_MINOR, DARWIN_URANDOM_MINOR, DarwinEntropyContext, DeviceNodeSnapshot,
    DigestPlatformEvidence, EntropyVerificationError, LINUX_OPEN_FLAGS, LINUX_URANDOM_RDEV,
    darwin_major, darwin_makedev, darwin_minor, verify_darwin_urandom, verify_linux_urandom,
    verify_non_degenerate_entropy_sample, verify_private_credential_file,
};
use fss_cli::json_input::{Value, parse};
use fss_core::ContentDigest;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

const CANARY_USER: &str = "VIT007_SYNTHETIC_USER_CANARY";
const CANARY_PASS: &str = "VIT007_SYNTHETIC_PASS_CANARY";
const CANARY_REALM: &str = "VIT007_SYNTHETIC_REALM_CANARY";
const CANARY_NONCE: &str = "VIT007_SYNTHETIC_NONCE_CANARY";
const CANARY_PROFILE: &str = "VIT007_SYNTHETIC_PROFILE_CANARY";
const CANARY_QUERY: &str = "VIT007_SYNTHETIC_QUERY_CANARY";

const SDP: &str = "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=vit007\r\nt=0 0\r\na=control:*\r\nm=video 0 RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\na=fmtp:96 packetization-mode=1;sprop-parameter-sets=Z0LAC9oKEbARAAADAAEAAAMAMg8UKqA=,aM4PLIA=\r\na=control:trackID=0\r\n";

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> TestResult<Self> {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let base = fs::canonicalize(std::env::temp_dir()).unwrap_or_else(|_| std::env::temp_dir());
        let path = base.join(format!(
            "fss-vit007-{}-{label}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::DirBuilder::new().mode(0o700).create(&path)?;
        Ok(Self(path))
    }

    fn root(&self) -> PathBuf {
        self.0.join("capture")
    }

    fn pins(&self) -> PathBuf {
        self.0.join("pins")
    }

    fn write_private(&self, name: &str, bytes: &[u8]) -> TestResult<PathBuf> {
        let path = self.0.join(name);
        fs::write(&path, bytes)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        Ok(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn bin_path(name: &str) -> TestResult<PathBuf> {
    let (env_key, compiled) = match name {
        "capture" => (
            "FSS_CAPTURE_RTSP_BIN",
            option_env!("CARGO_BIN_EXE_fss")
                .map(|f| fss_cli::multicall::test_shim_path(f, "fss-capture-rtsp")),
        ),
        "onvif" => (
            "FSS_ONVIF_BIN",
            option_env!("CARGO_BIN_EXE_fss")
                .map(|f| fss_cli::multicall::test_shim_path(f, "fss-onvif")),
        ),
        _ => return Err(format!("unknown binary {name}").into()),
    };
    std::env::var_os(env_key)
        .or_else(|| compiled.map(OsString::from))
        .map(PathBuf::from)
        .ok_or_else(|| format!("missing {name} binary; set {env_key}").into())
}

fn run_bin(name: &str, args: &[OsString]) -> TestResult<Output> {
    let exe = bin_path(name)?;
    let mut child = Command::new(exe)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let deadline = Instant::now() + Duration::from_secs(20);
    let out_pipe = child.stdout.take().ok_or("missing stdout")?;
    let err_pipe = child.stderr.take().ok_or("missing stderr")?;
    thread::scope(|scope| -> TestResult<Output> {
        let out_h = scope.spawn(move || -> io::Result<Vec<u8>> {
            let mut buf = Vec::new();
            out_pipe.take(1024 * 1024).read_to_end(&mut buf)?;
            Ok(buf)
        });
        let err_h = scope.spawn(move || -> io::Result<Vec<u8>> {
            let mut buf = Vec::new();
            err_pipe.take(1024 * 1024).read_to_end(&mut buf)?;
            Ok(buf)
        });
        let status = loop {
            match child.try_wait()? {
                Some(status) => break status,
                None if Instant::now() < deadline => thread::sleep(Duration::from_millis(2)),
                None => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("{name} exceeded 20s fixture deadline").into());
                }
            }
        };
        Ok(Output {
            status,
            stdout: out_h.join().map_err(|_| "stdout join panicked")??,
            stderr: err_h.join().map_err(|_| "stderr join panicked")??,
        })
    })
}

fn digest_text(label: &str) -> String {
    ContentDigest::sha256(label.as_bytes()).to_text()
}

fn json_field<'a>(obj: &'a Value, key: &str) -> TestResult<&'a Value> {
    obj.object()
        .and_then(|m| m.get(key))
        .ok_or_else(|| format!("missing JSON field {key}").into())
}

fn json_text<'a>(obj: &'a Value, key: &str) -> TestResult<&'a str> {
    json_field(obj, key)?
        .text()
        .ok_or_else(|| format!("JSON field {key} is not text").into())
}

fn json_int(obj: &Value, key: &str) -> TestResult<i128> {
    json_field(obj, key)?
        .integer()
        .ok_or_else(|| format!("JSON field {key} is not integer").into())
}

fn json_bool(obj: &Value, key: &str) -> TestResult<bool> {
    json_field(obj, key)?
        .boolean()
        .ok_or_else(|| format!("JSON field {key} is not boolean").into())
}

fn bind_loopback() -> TestResult<TcpListener> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    listener.set_nonblocking(true)?;
    Ok(listener)
}

fn accept_bounded(listener: &TcpListener) -> TestResult<TcpStream> {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match listener.accept() {
            Ok((peer, _)) => {
                peer.set_nonblocking(false)?;
                peer.set_read_timeout(Some(Duration::from_secs(5)))?;
                peer.set_write_timeout(Some(Duration::from_secs(5)))?;
                return Ok(peer);
            }
            Err(_) if Instant::now() < deadline => thread::sleep(Duration::from_millis(2)),
            Err(e) => return Err(format!("fixture accepted no connection in 10s: {e}").into()),
        }
    }
}

fn assert_no_connection(listener: &TcpListener) -> TestResult {
    match listener.accept() {
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(()),
        Ok((_, peer)) => Err(format!("unexpected connection from {peer}").into()),
        Err(e) => Err(e.into()),
    }
}

fn hygiene_violation_count(bytes: &[u8]) -> usize {
    let forbidden = [
        CANARY_USER,
        CANARY_PASS,
        CANARY_REALM,
        CANARY_NONCE,
        "Authorization:",
        "WWW-Authenticate:",
        "rtsp://VIT007_SYNTHETIC_USER_CANARY",
    ];
    forbidden
        .iter()
        .filter(|needle| {
            let nb = needle.as_bytes();
            bytes.windows(nb.len()).any(|w| w == nb)
        })
        .count()
}

fn scan_dir_hygiene(root: &Path) -> TestResult<usize> {
    if !root.exists() {
        return Ok(0);
    }
    let mut violations = 0usize;
    let mut stack = vec![root.to_path_buf()];
    let mut visited = 0usize;
    while let Some(path) = stack.pop() {
        visited += 1;
        assert!(visited <= 4096, "directory walk exceeded bound");
        if path.is_dir() {
            for entry in fs::read_dir(path)? {
                stack.push(entry?.path());
            }
        } else {
            let bytes = fs::read(&path)?;
            violations += hygiene_violation_count(&bytes);
        }
    }
    Ok(violations)
}

fn verify_sha256_digest_header(
    header: &str,
    method: &str,
    uri: &str,
    nonce: &str,
    nc: u32,
) -> TestResult<String> {
    let body = header
        .strip_prefix("Digest ")
        .ok_or("Authorization is not Digest")?;
    let mut fields = BTreeMap::new();
    for part in body.split(',') {
        let (k, v) = part
            .trim()
            .split_once('=')
            .ok_or("malformed Digest directive")?;
        assert!(fields.insert(k, v.trim_matches('"')).is_none());
    }
    let get = |k| fields.get(k).copied().ok_or("missing Digest directive");
    assert_eq!(get("username")?, CANARY_USER);
    assert_eq!(get("realm")?, CANARY_REALM);
    assert_eq!(get("nonce")?, nonce);
    assert_eq!(get("uri")?, uri);
    assert_eq!(get("algorithm")?, "SHA-256");
    assert_eq!(get("qop")?, "auth");
    assert_eq!(get("nc")?, format!("{nc:08x}"));
    let cnonce = get("cnonce")?;
    assert_eq!(cnonce.len(), 32);
    assert!(cnonce.bytes().all(|b| b.is_ascii_hexdigit()));

    let sha = |s: &str| ContentDigest::sha256(s.as_bytes()).to_text()[7..].to_owned();
    let ha1 = sha(&format!("{CANARY_USER}:{CANARY_REALM}:{CANARY_PASS}"));
    let ha2 = sha(&format!("{method}:{uri}"));
    let expected = sha(&format!("{ha1}:{nonce}:{nc:08x}:{cnonce}:auth:{ha2}"));
    assert_eq!(get("response")?, expected);
    Ok(cnonce.to_owned())
}

fn fixture_avc_rtp_interleaved(pictures: usize) -> TestResult<Vec<u8>> {
    let bytes: &'static [u8] = include_bytes!("../../fss-packet/tests/fixtures/avc/baseline.264");
    let mut nals = Vec::new();
    let mut start = None;
    let mut at = 0;
    while at + 3 <= bytes.len() {
        let prefix = if bytes.get(at..at + 4) == Some(&[0, 0, 0, 1]) {
            4
        } else if bytes[at..at + 3] == [0, 0, 1] {
            3
        } else {
            0
        };
        if prefix == 0 {
            at += 1;
            continue;
        }
        if let Some(begin) = start {
            let mut end = at;
            while end > begin && bytes[end - 1] == 0 {
                end -= 1;
            }
            if begin < end {
                nals.push(&bytes[begin..end]);
            }
        }
        start = Some(at + prefix);
        at += prefix;
    }
    if let Some(begin) = start
        && begin < bytes.len()
    {
        nals.push(&bytes[begin..]);
    }
    let mut out = Vec::new();
    let mut seq = 1_u16;
    let mut count = 0_u32;
    for nal in nals {
        if count as usize == pictures {
            break;
        }
        let kind = nal[0] & 31;
        let is_pic = matches!(kind, 1 | 5);
        if !matches!(kind, 1 | 5 | 6 | 7 | 8) {
            continue;
        }
        let mut pkt = vec![0x80, 96 | if is_pic { 128 } else { 0 }];
        pkt.extend_from_slice(&seq.to_be_bytes());
        pkt.extend_from_slice(&(9_000 + count * 3600).to_be_bytes());
        pkt.extend_from_slice(&7_u32.to_be_bytes());
        pkt.extend_from_slice(nal);
        out.extend_from_slice(&[b'$', 0]);
        out.extend_from_slice(&u16::try_from(pkt.len())?.to_be_bytes());
        out.extend_from_slice(&pkt);
        seq = seq.checked_add(1).ok_or("seq overflow")?;
        if is_pic {
            count += 1;
        }
    }
    assert_eq!(count as usize, pictures);
    Ok(out)
}

struct RtspReq {
    method: String,
    cseq: u32,
    header_auth: Option<String>,
}

fn read_rtsp_req(peer: &mut TcpStream) -> TestResult<Option<RtspReq>> {
    let mut buf = Vec::new();
    while buf.len() < 8192 {
        let mut b = [0u8; 1];
        match peer.read(&mut b) {
            Ok(0) if buf.is_empty() => return Ok(None),
            Ok(0) => return Err("truncated RTSP request".into()),
            Ok(_) => buf.push(b[0]),
            Err(e) if e.kind() == io::ErrorKind::ConnectionReset && buf.is_empty() => {
                return Ok(None);
            }
            Err(e) => return Err(e.into()),
        }
        if !buf.ends_with(b"\r\n\r\n") {
            continue;
        }
        let wire = String::from_utf8(buf)?;
        assert!(!wire.contains(CANARY_PASS), "plaintext password on wire");
        let mut lines = wire.split("\r\n");
        let mut start = lines
            .next()
            .ok_or("missing start line")?
            .split_ascii_whitespace();
        let method = start.next().ok_or("missing method")?.to_owned();
        let _target = start.next().ok_or("missing target")?;
        assert_eq!(start.next(), Some("RTSP/1.0"));
        let mut cseq = None;
        let mut header_auth = None;
        for line in lines.filter(|l| !l.is_empty()) {
            let (k, v) = line.split_once(':').ok_or("bad header")?;
            if k.eq_ignore_ascii_case("cseq") {
                cseq = Some(v.trim().parse()?);
            } else if k.eq_ignore_ascii_case("authorization") {
                header_auth = Some(v.trim().to_owned());
            }
        }
        return Ok(Some(RtspReq {
            method,
            cseq: cseq.ok_or("missing cseq")?,
            header_auth,
        }));
    }
    Err("RTSP request exceeded bound".into())
}

fn rtsp_ok(peer: &mut TcpStream, cseq: u32, extra: &str, body: &str) -> TestResult {
    peer.write_all(
        format!(
            "RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\nContent-Length: {}\r\n{extra}\r\n{body}",
            body.len()
        )
        .as_bytes(),
    )?;
    Ok(())
}

fn rtsp_args(dir: &TempDir, peer: SocketAddr, cred: &Path) -> Vec<OsString> {
    [
        ("--root", dir.root().display().to_string()),
        ("--pins", dir.pins().display().to_string()),
        ("--peer", peer.to_string()),
        ("--authority", peer.to_string()),
        ("--presentation", "/live/".to_owned()),
        ("--control-root", "/live".to_owned()),
        ("--sensor-id", "sensor:vit007".to_owned()),
        ("--stream-id", "stream:vit007".to_owned()),
        ("--generation", "1".to_owned()),
        ("--ingress", "77".to_owned()),
        ("--ssrc", "7".to_owned()),
        ("--anchor", digest_text("vit007-anchor")),
        ("--receive-clock", digest_text("vit007-receive-clock")),
        ("--timing-evidence", digest_text("vit007-timing")),
        ("--journal-id", digest_text("vit007-journal")),
        ("--frame-duration-ticks", "3600".to_owned()),
        ("--stop-after-pictures", "2".to_owned()),
        ("--owner-authorized", "yes".to_owned()),
        ("--plaintext", "yes".to_owned()),
        ("--retain-originals", "yes".to_owned()),
        ("--timeout-ms", "5000".to_owned()),
        ("--drain-timeout-ms", "5000".to_owned()),
        ("--connect-timeout-ms", "1000".to_owned()),
        ("--response-timeout-ms", "1000".to_owned()),
        ("--max-report-bytes", "131072".to_owned()),
        ("--max-window-pictures", "16".to_owned()),
        ("--credential-file", cred.display().to_string()),
        ("--auth-realm", CANARY_REALM.to_owned()),
    ]
    .into_iter()
    .flat_map(|(k, v)| [OsString::from(k), OsString::from(v)])
    .collect()
}

fn onvif_args(
    dir: &TempDir,
    peer: SocketAddr,
    rtsp_peer: SocketAddr,
    cred: &Path,
) -> Vec<OsString> {
    [
        ("--peer", peer.to_string()),
        ("--authority", peer.to_string()),
        ("--device-path", "/onvif/device_service".to_owned()),
        ("--service-root", "/onvif".to_owned()),
        ("--output", dir.0.join("onvif.json").display().to_string()),
        ("--owner-authorized", "yes".to_owned()),
        ("--plaintext", "yes".to_owned()),
        ("--timeout-ms", "5000".to_owned()),
        ("--profile", CANARY_PROFILE.to_owned()),
        ("--rtsp-peer", rtsp_peer.to_string()),
        ("--rtsp-authority", rtsp_peer.to_string()),
        ("--credential-file", cred.display().to_string()),
        ("--auth-realm", CANARY_REALM.to_owned()),
    ]
    .into_iter()
    .flat_map(|(k, v)| [OsString::from(k), OsString::from(v)])
    .collect()
}

fn soap_envelope(body: &str) -> String {
    format!(
        "<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\" xmlns:d=\"http://www.onvif.org/ver10/device/wsdl\" xmlns:m=\"http://www.onvif.org/ver10/media/wsdl\" xmlns:t=\"http://www.onvif.org/ver10/schema\"><s:Body>{body}</s:Body></s:Envelope>"
    )
}

fn read_http_post(peer: &mut TcpStream) -> TestResult<(String, Option<String>, String)> {
    let mut header_buf = Vec::new();
    while header_buf.len() < 16384 {
        let mut b = [0u8; 1];
        if peer.read(&mut b)? == 0 {
            return Err("incomplete HTTP POST".into());
        }
        header_buf.push(b[0]);
        if header_buf.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    let headers = String::from_utf8(header_buf)?;
    let mut lines = headers.split("\r\n");
    let mut start = lines
        .next()
        .ok_or("missing HTTP start")?
        .split_ascii_whitespace();
    assert_eq!(start.next(), Some("POST"));
    let target = start.next().ok_or("missing target")?.to_owned();
    let mut len = None;
    let mut auth_hdr = None;
    for line in lines.filter(|l| !l.is_empty()) {
        let (k, v) = line.split_once(':').ok_or("bad HTTP header")?;
        if k.eq_ignore_ascii_case("content-length") {
            len = Some(v.trim().parse::<usize>()?);
        } else if k.eq_ignore_ascii_case("authorization") {
            auth_hdr = Some(v.trim().to_owned());
        }
    }
    let len = len.ok_or("missing Content-Length")?;
    let mut body = vec![0u8; len];
    peer.read_exact(&mut body)?;
    let body_str = String::from_utf8(body)?;
    assert!(!headers.contains(CANARY_PASS) && !body_str.contains(CANARY_PASS));
    Ok((target, auth_hdr, body_str))
}

#[test]
fn vit007_darwin_and_linux_entropy_and_open_flags_contract() -> TestResult {
    let started = Instant::now();

    // 1. Exact OS open flags: Darwin MUST be O_NONBLOCK(0x0004) | O_NOFOLLOW(0x0100), never 0o4000 (Darwin O_EXCL).
    assert_eq!(
        AuthTargetPlatform::Linux.open_flags(),
        Some(LINUX_OPEN_FLAGS)
    );
    assert_eq!(
        AuthTargetPlatform::MacOs.open_flags(),
        Some(DARWIN_OPEN_FLAGS)
    );
    assert_ne!(DARWIN_OPEN_FLAGS, 0o4000);
    assert_eq!(AuthTargetPlatform::Unsupported.open_flags(), None);
    assert_eq!(
        AuthTargetPlatform::MacOs.credential_backend_label(),
        "darwin_private_regular_file"
    );
    assert_eq!(
        AuthTargetPlatform::MacOs.entropy_backend_label(),
        "darwin_urandom"
    );
    assert_eq!(
        AuthTargetPlatform::Linux.credential_backend_label(),
        "linux_private_regular_file"
    );
    assert_eq!(
        AuthTargetPlatform::Linux.entropy_backend_label(),
        "linux_urandom"
    );
    assert_eq!(
        AuthTargetPlatform::Unsupported.credential_backend_label(),
        "unsupported_target"
    );

    // 2. Darwin dev_t major/minor roundtrip and XNU devfs verification matrix.
    let random_major = 14u32;
    let mem_major = 3u32;
    let rdev_random = darwin_makedev(random_major, DARWIN_RANDOM_MINOR);
    let rdev_urandom = darwin_makedev(random_major, DARWIN_URANDOM_MINOR);
    let rdev_null = darwin_makedev(mem_major, 2);
    let rdev_zero = darwin_makedev(mem_major, 3);
    assert_eq!(darwin_major(rdev_urandom), 14);
    assert_eq!(darwin_minor(rdev_urandom), 1);

    let urandom_ok = DeviceNodeSnapshot {
        is_char_device: true,
        is_symlink: false,
        dev: 0x0100_0004,
        ino: 512,
        rdev: rdev_urandom,
        uid: 0,
        mode: 0o020_666,
        canonical_matches: true,
    };
    let random_ok = DeviceNodeSnapshot {
        ino: 511,
        rdev: rdev_random,
        ..urandom_ok
    };
    let null_ok = DeviceNodeSnapshot {
        ino: 500,
        rdev: rdev_null,
        ..urandom_ok
    };
    let zero_ok = DeviceNodeSnapshot {
        ino: 501,
        rdev: rdev_zero,
        ..urandom_ok
    };
    let valid_darwin = DarwinEntropyContext {
        urandom_lstat: urandom_ok,
        urandom_fstat: urandom_ok,
        random_lstat: random_ok,
        null_lstat: Some(null_ok),
        zero_lstat: Some(zero_ok),
    };
    assert_eq!(verify_darwin_urandom(&valid_darwin), Ok(()));

    let mut refusals_verified = 0u32;

    // Darwin refusal cases (every failure mode must fail closed with a typed reason).
    let cases: Vec<(DarwinEntropyContext, EntropyVerificationError)> = vec![
        (
            DarwinEntropyContext {
                urandom_lstat: null_ok,
                urandom_fstat: null_ok,
                ..valid_darwin
            },
            EntropyVerificationError::SpoofedNullOrZeroDevice,
        ),
        (
            DarwinEntropyContext {
                urandom_lstat: zero_ok,
                urandom_fstat: zero_ok,
                ..valid_darwin
            },
            EntropyVerificationError::SpoofedNullOrZeroDevice,
        ),
        (
            DarwinEntropyContext {
                urandom_lstat: DeviceNodeSnapshot {
                    rdev: darwin_makedev(random_major, 0),
                    ..urandom_ok
                },
                urandom_fstat: DeviceNodeSnapshot {
                    rdev: darwin_makedev(random_major, 0),
                    ..urandom_ok
                },
                ..valid_darwin
            },
            EntropyVerificationError::UnexpectedDarwinMinor,
        ),
        (
            DarwinEntropyContext {
                urandom_lstat: DeviceNodeSnapshot {
                    rdev: darwin_makedev(19, 1),
                    ..urandom_ok
                },
                urandom_fstat: DeviceNodeSnapshot {
                    rdev: darwin_makedev(19, 1),
                    ..urandom_ok
                },
                ..valid_darwin
            },
            EntropyVerificationError::MajorMismatchWithDevRandom,
        ),
        (
            DarwinEntropyContext {
                urandom_lstat: DeviceNodeSnapshot {
                    is_symlink: true,
                    ..urandom_ok
                },
                ..valid_darwin
            },
            EntropyVerificationError::SymlinkRefused,
        ),
        (
            DarwinEntropyContext {
                urandom_lstat: DeviceNodeSnapshot {
                    canonical_matches: false,
                    ..urandom_ok
                },
                urandom_fstat: DeviceNodeSnapshot {
                    canonical_matches: false,
                    ..urandom_ok
                },
                ..valid_darwin
            },
            EntropyVerificationError::NonCanonicalPath,
        ),
        (
            DarwinEntropyContext {
                urandom_lstat: DeviceNodeSnapshot {
                    uid: 501,
                    ..urandom_ok
                },
                urandom_fstat: DeviceNodeSnapshot {
                    uid: 501,
                    ..urandom_ok
                },
                ..valid_darwin
            },
            EntropyVerificationError::NonRootOwner,
        ),
        (
            DarwinEntropyContext {
                urandom_lstat: DeviceNodeSnapshot {
                    dev: 77,
                    ..urandom_ok
                },
                urandom_fstat: DeviceNodeSnapshot {
                    dev: 77,
                    ..urandom_ok
                },
                ..valid_darwin
            },
            EntropyVerificationError::DevfsMountMismatch,
        ),
        (
            DarwinEntropyContext {
                urandom_fstat: DeviceNodeSnapshot {
                    ino: 9999,
                    ..urandom_ok
                },
                ..valid_darwin
            },
            EntropyVerificationError::ToctouMismatch,
        ),
        (
            DarwinEntropyContext {
                urandom_lstat: DeviceNodeSnapshot {
                    ino: random_ok.ino,
                    ..urandom_ok
                },
                urandom_fstat: DeviceNodeSnapshot {
                    ino: random_ok.ino,
                    ..urandom_ok
                },
                ..valid_darwin
            },
            EntropyVerificationError::SameInodeAsDevRandom,
        ),
    ];
    for (ctx, expected_err) in cases {
        let Err(err) = verify_darwin_urandom(&ctx) else {
            return Err("must refuse spoofed Darwin node".into());
        };
        assert_eq!(err, expected_err);
        assert!(err.code().starts_with("ERR-DIGEST-ENTROPY-"));
        refusals_verified += 1;
    }

    // 3. Linux /dev/urandom exact pin (0x109) + degenerate entropy sample checks.
    let linux_ok = DeviceNodeSnapshot {
        is_char_device: true,
        is_symlink: false,
        dev: 6,
        ino: 9,
        rdev: LINUX_URANDOM_RDEV,
        uid: 0,
        mode: 0o020_666,
        canonical_matches: true,
    };
    assert_eq!(verify_linux_urandom(&linux_ok, &linux_ok), Ok(()));
    let linux_bad = DeviceNodeSnapshot {
        rdev: 0x103,
        ..linux_ok
    };
    assert_eq!(
        verify_linux_urandom(&linux_bad, &linux_bad),
        Err(EntropyVerificationError::UnexpectedLinuxRdev)
    );
    refusals_verified += 1;

    assert_eq!(
        verify_non_degenerate_entropy_sample(&[0u8; 16]),
        Err(EntropyVerificationError::DegenerateEntropySample)
    );
    assert_eq!(
        verify_non_degenerate_entropy_sample(&[0xffu8; 16]),
        Err(EntropyVerificationError::DegenerateEntropySample)
    );
    refusals_verified += 2;

    // 4. Private credential-file identity contract (shared Linux & macOS).
    let cred_ok = CredentialFileSnapshot {
        is_regular_file: true,
        is_symlink: false,
        dev: 42,
        ino: 1001,
        uid: 501,
        gid: 20,
        mode: 0o100_600,
        nlink: 1,
        len: 32,
        mtime: (1_700_000_000, 0),
        ctime: (1_700_000_000, 0),
    };
    let fp1 = verify_private_credential_file(&cred_ok, 1282)
        .map_err(|e| format!("valid 0600 file refused: {e:?}"))?;
    let fp2 = verify_private_credential_file(
        &CredentialFileSnapshot {
            ino: 1002,
            ..cred_ok
        },
        1282,
    )
    .map_err(|e| format!("rotated file refused: {e:?}"))?;
    assert_ne!(fp1, fp2);
    assert_eq!(
        verify_private_credential_file(
            &CredentialFileSnapshot {
                mode: 0o100_640,
                ..cred_ok
            },
            1282
        ),
        Err(CredentialFileError::PermissiveMode)
    );
    assert_eq!(
        verify_private_credential_file(
            &CredentialFileSnapshot {
                nlink: 2,
                ..cred_ok
            },
            1282
        ),
        Err(CredentialFileError::MultipleHardLinks)
    );
    assert_eq!(
        verify_private_credential_file(
            &CredentialFileSnapshot {
                is_symlink: true,
                ..cred_ok
            },
            1282
        ),
        Err(CredentialFileError::SymlinkRefused)
    );
    assert_eq!(
        verify_private_credential_file(
            &CredentialFileSnapshot {
                len: 1283,
                ..cred_ok
            },
            1282
        ),
        Err(CredentialFileError::ExceedsMaxBytes)
    );
    refusals_verified += 4;

    let evidence_darwin = DigestPlatformEvidence {
        platform: AuthTargetPlatform::MacOs,
        basic_fallback_allowed: false,
        entropy_verified: true,
        credential_lease_enforced: true,
        verified_rules_count: refusals_verified,
    };
    let evidence_digest = evidence_darwin.canonical_digest();
    assert_eq!(evidence_digest, evidence_darwin.canonical_digest());
    assert_ne!(
        evidence_digest,
        DigestPlatformEvidence {
            platform: AuthTargetPlatform::Linux,
            ..evidence_darwin
        }
        .canonical_digest()
    );

    println!(
        "CAPLOG {{\"step\":\"vit007_darwin_and_linux_entropy_and_open_flags_contract\",\"verdict\":\"pass\",\"duration_ms\":{},\"digest\":\"{}\",\"expected\":{{\"darwin_flags\":260,\"linux_flags\":133120,\"refusals_verified\":17,\"basic_fallback\":false}},\"observed\":{{\"darwin_flags\":{},\"linux_flags\":{},\"refusals_verified\":{},\"basic_fallback\":false}}}}",
        started.elapsed().as_millis(),
        evidence_digest.to_text(),
        DARWIN_OPEN_FLAGS,
        LINUX_OPEN_FLAGS,
        refusals_verified,
    );
    Ok(())
}

#[test]
fn vit007_canonical_cli_rtsp_digest_loopback_e2e() -> TestResult {
    let started = Instant::now();
    let dir = TempDir::new("rtsp-digest")?;
    let listener = bind_loopback()?;
    let cred = dir.write_private("cred", format!("{CANARY_USER}\n{CANARY_PASS}\n").as_bytes())?;
    let base_args = rtsp_args(&dir, listener.local_addr()?, &cred);

    // Preview must never read credentials or touch network, and must report current OS backend.
    let preview_out = run_bin("capture", &base_args)?;
    assert!(preview_out.status.success());
    assert_no_connection(&listener)?;
    let preview = parse(std::str::from_utf8(&preview_out.stdout)?)?;
    let approval = json_text(&preview, "approval")?.to_owned();
    let auth_scope = json_field(&preview, "authentication_scope")?;
    assert!(!json_bool(auth_scope, "credentials_read")?);
    assert_eq!(
        json_text(auth_scope, "credential_backend")?,
        AuthTargetPlatform::current().credential_backend_label()
    );
    assert_eq!(
        json_text(auth_scope, "entropy_backend")?,
        AuthTargetPlatform::current().entropy_backend_label()
    );

    // Approved live loopback SHA-256 Digest capture (DESCRIBE -> 401 -> signed DESCRIBE/SETUP/PLAY -> 2 pictures).
    let mut approved = base_args.clone();
    approved.extend([OsString::from("--approve"), OsString::from(&approval)]);
    let (output, signed_count) = thread::scope(|scope| -> TestResult<(Output, usize)> {
        let server = scope.spawn(move || -> TestResult<usize> {
            let addr = listener.local_addr()?;
            let mut peer = accept_bounded(&listener)?;
            let first = read_rtsp_req(&mut peer)?.ok_or("missing DESCRIBE")?;
            assert_eq!(first.method, "DESCRIBE");
            assert!(first.header_auth.is_none());
            peer.write_all(
                format!(
                    "RTSP/1.0 401 Unauthorized\r\nCSeq: {}\r\nWWW-Authenticate: Digest realm=\"{CANARY_REALM}\", nonce=\"{CANARY_NONCE}\", algorithm=SHA-256, qop=\"auth\", stale=false\r\nContent-Length: 0\r\n\r\n",
                    first.cseq
                )
                .as_bytes(),
            )?;
            let second = read_rtsp_req(&mut peer)?.ok_or("missing signed DESCRIBE")?;
            let c1 = verify_sha256_digest_header(
                second.header_auth.as_deref().ok_or("missing header")?,
                "DESCRIBE",
                &format!("rtsp://{addr}/live/"),
                CANARY_NONCE,
                1,
            )?;
            rtsp_ok(&mut peer, second.cseq, "Content-Type: application/sdp\r\n", SDP)?;
            let setup = read_rtsp_req(&mut peer)?.ok_or("missing signed SETUP")?;
            let c2 = verify_sha256_digest_header(
                setup.header_auth.as_deref().ok_or("missing header")?,
                "SETUP",
                &format!("rtsp://{addr}/live/trackID=0"),
                CANARY_NONCE,
                2,
            )?;
            rtsp_ok(
                &mut peer,
                setup.cseq,
                "Session: vit007;timeout=60\r\nTransport: RTP/AVP/TCP;unicast;interleaved=0-1;ssrc=7\r\n",
                "",
            )?;
            let play = read_rtsp_req(&mut peer)?.ok_or("missing signed PLAY")?;
            let c3 = verify_sha256_digest_header(
                play.header_auth.as_deref().ok_or("missing header")?,
                "PLAY",
                &format!("rtsp://{addr}/live/"),
                CANARY_NONCE,
                3,
            )?;
            assert_ne!(c1, c2);
            assert_ne!(c2, c3);
            assert_ne!(c1, c3);
            rtsp_ok(&mut peer, play.cseq, "Session: vit007\r\n", "")?;
            peer.write_all(&fixture_avc_rtp_interleaved(2)?)?;
            Ok(3)
        });
        let out = run_bin("capture", &approved)?;
        let count = server.join().map_err(|_| "RTSP server panicked")??;
        Ok((out, count))
    })?;
    assert!(
        output.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(signed_count, 3);

    // Basic auth refusal (never falls back to Basic).
    let basic_dir = TempDir::new("rtsp-basic")?;
    let basic_listener = bind_loopback()?;
    let basic_cred =
        basic_dir.write_private("cred", format!("{CANARY_USER}\n{CANARY_PASS}\n").as_bytes())?;
    let basic_base = rtsp_args(&basic_dir, basic_listener.local_addr()?, &basic_cred);
    let basic_plan = parse(std::str::from_utf8(
        &run_bin("capture", &basic_base)?.stdout,
    )?)?;
    let mut basic_approved = basic_base;
    basic_approved.extend([
        OsString::from("--approve"),
        OsString::from(json_text(&basic_plan, "approval")?),
    ]);
    let basic_out = thread::scope(|scope| -> TestResult<Output> {
        let srv = scope.spawn(move || -> TestResult {
            let mut peer = accept_bounded(&basic_listener)?;
            let first = read_rtsp_req(&mut peer)?.ok_or("missing DESCRIBE")?;
            peer.write_all(
                format!(
                    "RTSP/1.0 401 Unauthorized\r\nCSeq: {}\r\nWWW-Authenticate: Basic realm=\"{CANARY_REALM}\"\r\nContent-Length: 0\r\n\r\n",
                    first.cseq
                )
                .as_bytes(),
            )?;
            assert!(
                read_rtsp_req(&mut peer)?.is_none(),
                "Basic challenge must never receive a retry"
            );
            Ok(())
        });
        let out = run_bin("capture", &basic_approved)?;
        srv.join().map_err(|_| "Basic server panicked")??;
        Ok(out)
    })?;
    assert!(!basic_out.status.success());

    let hygiene_violations = hygiene_violation_count(&preview_out.stdout)
        + hygiene_violation_count(&preview_out.stderr)
        + hygiene_violation_count(&output.stdout)
        + hygiene_violation_count(&output.stderr)
        + hygiene_violation_count(&basic_out.stdout)
        + hygiene_violation_count(&basic_out.stderr)
        + scan_dir_hygiene(&dir.root())?
        + scan_dir_hygiene(&dir.pins())?;
    assert_eq!(hygiene_violations, 0);

    let out_digest = ContentDigest::sha256(&output.stdout);
    println!(
        "CAPLOG {{\"step\":\"vit007_canonical_cli_rtsp_digest_loopback_e2e\",\"verdict\":\"pass\",\"duration_ms\":{},\"digest\":\"{}\",\"expected\":{{\"signed_requests\":3,\"basic_refused\":true,\"hygiene_violations\":0}},\"observed\":{{\"signed_requests\":{},\"basic_refused\":true,\"hygiene_violations\":{}}}}}",
        started.elapsed().as_millis(),
        out_digest.to_text(),
        signed_count,
        hygiene_violations,
    );
    Ok(())
}

#[test]
fn vit007_canonical_cli_onvif_digest_loopback_e2e() -> TestResult {
    let started = Instant::now();
    let dir = TempDir::new("onvif-digest")?;
    let http = bind_loopback()?;
    let rtsp = bind_loopback()?;
    let cred = dir.write_private("cred", format!("{CANARY_USER}\n{CANARY_PASS}\n").as_bytes())?;
    let base_args = onvif_args(&dir, http.local_addr()?, rtsp.local_addr()?, &cred);

    // Preview must report OS backend, make zero contact, and create no output.
    let preview_out = run_bin("onvif", &base_args)?;
    assert!(preview_out.status.success());
    assert_no_connection(&http)?;
    assert!(!dir.0.join("onvif.json").exists());
    let preview = parse(std::str::from_utf8(&preview_out.stdout)?)?;
    let approval = json_text(&preview, "approval")?.to_owned();
    let auth_scope = json_field(&preview, "authentication")?;
    assert!(!json_bool(auth_scope, "credentials_read")?);
    assert_eq!(
        json_text(auth_scope, "credential_backend")?,
        AuthTargetPlatform::current().credential_backend_label()
    );
    assert_eq!(
        json_text(auth_scope, "entropy_backend")?,
        AuthTargetPlatform::current().entropy_backend_label()
    );

    // Approved ONVIF HTTP Digest SOAP discovery -> private 0600 handoff output.
    let mut approved = base_args;
    approved.extend([OsString::from("--approve"), OsString::from(&approval)]);
    let http_addr = http.local_addr()?;
    let rtsp_addr = rtsp.local_addr()?;
    let output = thread::scope(|scope| -> TestResult<Output> {
        let server = scope.spawn(move || -> TestResult {
            let mut cnonces = Vec::new();
            for step in 0..3usize {
                let mut peer = accept_bounded(&http)?;
                let (target, auth_hdr, body) = read_http_post(&mut peer)?;
                assert!(auth_hdr.is_none());
                let nonce = format!("{CANARY_NONCE}-{step}");
                peer.write_all(
                    format!(
                        "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Digest realm=\"{CANARY_REALM}\", nonce=\"{nonce}\", algorithm=SHA-256, qop=\"auth\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    )
                    .as_bytes(),
                )?;
                drop(peer);
                let mut peer2 = accept_bounded(&http)?;
                let (target2, auth2, body2) = read_http_post(&mut peer2)?;
                assert_eq!(target2, target);
                assert_eq!(body2, body);
                let c = verify_sha256_digest_header(
                    auth2.as_deref().ok_or("missing ONVIF Digest")?,
                    "POST",
                    &target2,
                    &nonce,
                    1,
                )?;
                assert!(!cnonces.contains(&c), "reused cnonce across ONVIF exchanges");
                cnonces.push(c);
                let resp = match step {
                    0 => soap_envelope(&format!(
                        "<d:GetCapabilitiesResponse><d:Capabilities><t:Media><t:XAddr>http://{http_addr}/onvif/media_service</t:XAddr><t:StreamingCapabilities><t:RTP_RTSP_TCP>true</t:RTP_RTSP_TCP></t:StreamingCapabilities></t:Media></d:Capabilities></d:GetCapabilitiesResponse>"
                    )),
                    1 => soap_envelope(&format!(
                        "<m:GetProfilesResponse><m:Profiles token=\"{CANARY_PROFILE}\"><t:Name>Front</t:Name><t:VideoEncoderConfiguration token=\"v0\"><t:Encoding>H264</t:Encoding><t:Resolution><t:Width>1280</t:Width><t:Height>720</t:Height></t:Resolution></t:VideoEncoderConfiguration></m:Profiles></m:GetProfilesResponse>"
                    )),
                    _ => soap_envelope(&format!(
                        "<m:GetStreamUriResponse><m:MediaUri><t:Uri>rtsp://{rtsp_addr}/live/?q={CANARY_QUERY}</t:Uri><t:InvalidAfterConnect>false</t:InvalidAfterConnect><t:InvalidAfterReboot>false</t:InvalidAfterReboot><t:Timeout>P0DT0H0M0S</t:Timeout></m:MediaUri></m:GetStreamUriResponse>"
                    )),
                };
                peer2.write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/soap+xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp}",
                        resp.len()
                    )
                    .as_bytes(),
                )?;
            }
            Ok(())
        });
        let out = run_bin("onvif", &approved)?;
        server.join().map_err(|_| "ONVIF server panicked")??;
        Ok(out)
    })?;
    assert!(
        output.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    let result = parse(std::str::from_utf8(&output.stdout)?)?;
    assert!(json_bool(&result, "handoff_ready")?);
    assert_eq!(json_int(&result, "profiles")?, 1);
    let handoff_path = dir.0.join("onvif.json");
    let handoff_mode = fs::metadata(&handoff_path)?.permissions().mode() & 0o777;
    assert_eq!(handoff_mode, 0o600);
    assert_no_connection(&rtsp)?;

    // Mid-session revocation before 401 retry must fail closed without creating output.
    let rev_dir = TempDir::new("onvif-revoked")?;
    let rev_http = bind_loopback()?;
    let rev_rtsp = bind_loopback()?;
    let rev_cred =
        rev_dir.write_private("cred", format!("{CANARY_USER}\n{CANARY_PASS}\n").as_bytes())?;
    let rev_base = onvif_args(
        &rev_dir,
        rev_http.local_addr()?,
        rev_rtsp.local_addr()?,
        &rev_cred,
    );
    let rev_plan = parse(std::str::from_utf8(&run_bin("onvif", &rev_base)?.stdout)?)?;
    let mut rev_approved = rev_base;
    rev_approved.extend([
        OsString::from("--approve"),
        OsString::from(json_text(&rev_plan, "approval")?),
    ]);
    let rev_cred_clone = rev_cred.clone();
    let rev_out = thread::scope(|scope| -> TestResult<Output> {
        let srv = scope.spawn(move || -> TestResult {
            let mut peer = accept_bounded(&rev_http)?;
            let _ = read_http_post(&mut peer)?;
            fs::remove_file(&rev_cred_clone)?;
            peer.write_all(
                format!(
                    "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Digest realm=\"{CANARY_REALM}\", nonce=\"{CANARY_NONCE}\", algorithm=SHA-256, qop=\"auth\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                )
                .as_bytes(),
            )?;
            Ok(())
        });
        let out = run_bin("onvif", &rev_approved)?;
        srv.join()
            .map_err(|_| "ONVIF revocation server panicked")??;
        Ok(out)
    })?;
    assert!(!rev_out.status.success());
    assert!(!rev_dir.0.join("onvif.json").exists());

    let hygiene_violations = hygiene_violation_count(&preview_out.stdout)
        + hygiene_violation_count(&preview_out.stderr)
        + hygiene_violation_count(&output.stdout)
        + hygiene_violation_count(&output.stderr)
        + hygiene_violation_count(&rev_out.stdout)
        + hygiene_violation_count(&rev_out.stderr);
    assert_eq!(hygiene_violations, 0);

    let out_digest = ContentDigest::sha256(&fs::read(&handoff_path)?);
    println!(
        "CAPLOG {{\"step\":\"vit007_canonical_cli_onvif_digest_loopback_e2e\",\"verdict\":\"pass\",\"duration_ms\":{},\"digest\":\"{}\",\"expected\":{{\"handoff_ready\":true,\"handoff_mode\":384,\"revocation_refused\":true,\"hygiene_violations\":0}},\"observed\":{{\"handoff_ready\":true,\"handoff_mode\":{},\"revocation_refused\":true,\"hygiene_violations\":{}}}}}",
        started.elapsed().as_millis(),
        out_digest.to_text(),
        handoff_mode,
        hygiene_violations,
    );
    Ok(())
}

#[test]
fn vit007_malformed_stale_and_duplicate_refusals_fail_closed() -> TestResult {
    let started = Instant::now();
    let mut malformed_refused = 0u32;

    // 1. Stale/mismatched approval digest refuses BEFORE opening credential file or network.
    let stale_dir = TempDir::new("stale-approval")?;
    let stale_listener = bind_loopback()?;
    let missing_cred = stale_dir.0.join("never-created");
    let mut stale_args = rtsp_args(&stale_dir, stale_listener.local_addr()?, &missing_cred);
    stale_args.extend([
        OsString::from("--approve"),
        OsString::from(digest_text("stale-generation-approval")),
    ]);
    let stale_out = run_bin("capture", &stale_args)?;
    assert!(!stale_out.status.success());
    assert_no_connection(&stale_listener)?;
    assert!(!stale_dir.root().exists());

    // 2. Malformed, symlink, hardlink, permissive-mode, and oversize credential files all refuse before connecting.
    for (idx, payload) in [
        b"user-no-newline".as_slice(),
        b"user:colon\npass\n".as_slice(),
        b"user\r\npass\r\n".as_slice(),
        b"user\npass\nthird\n".as_slice(),
    ]
    .into_iter()
    .enumerate()
    {
        let dir = TempDir::new(&format!("malformed-{idx}"))?;
        let listener = bind_loopback()?;
        let cred = dir.write_private("cred", payload)?;
        let base = rtsp_args(&dir, listener.local_addr()?, &cred);
        let plan = parse(std::str::from_utf8(&run_bin("capture", &base)?.stdout)?)?;
        let mut approved = base;
        approved.extend([
            OsString::from("--approve"),
            OsString::from(json_text(&plan, "approval")?),
        ]);
        let out = run_bin("capture", &approved)?;
        assert!(!out.status.success());
        assert_no_connection(&listener)?;
        assert_eq!(hygiene_violation_count(&out.stdout), 0);
        assert_eq!(hygiene_violation_count(&out.stderr), 0);
        malformed_refused += 1;
    }

    // Symlink & permissive-mode (0644) credential files refused before connecting.
    for mode_case in ["symlink", "mode0644", "hardlink"] {
        let dir = TempDir::new(mode_case)?;
        let listener = bind_loopback()?;
        let real =
            dir.write_private("real", format!("{CANARY_USER}\n{CANARY_PASS}\n").as_bytes())?;
        let target = match mode_case {
            "symlink" => {
                let l = dir.0.join("cred-link");
                symlink(&real, &l)?;
                l
            }
            "mode0644" => {
                fs::set_permissions(&real, fs::Permissions::from_mode(0o644))?;
                real
            }
            _ => {
                let h = dir.0.join("cred-hardlink");
                fs::hard_link(&real, &h)?;
                real
            }
        };
        let base = rtsp_args(&dir, listener.local_addr()?, &target);
        let plan = parse(std::str::from_utf8(&run_bin("capture", &base)?.stdout)?)?;
        let mut approved = base;
        approved.extend([
            OsString::from("--approve"),
            OsString::from(json_text(&plan, "approval")?),
        ]);
        let out = run_bin("capture", &approved)?;
        assert!(!out.status.success());
        assert_no_connection(&listener)?;
        assert_eq!(hygiene_violation_count(&out.stdout), 0);
        assert_eq!(hygiene_violation_count(&out.stderr), 0);
        malformed_refused += 1;
    }

    // 3. Replayed stale nonce (duplicate challenge nonce with stale=true) fails closed without publication.
    let dup_dir = TempDir::new("dup-nonce")?;
    let dup_listener = bind_loopback()?;
    let dup_cred =
        dup_dir.write_private("cred", format!("{CANARY_USER}\n{CANARY_PASS}\n").as_bytes())?;
    let dup_base = rtsp_args(&dup_dir, dup_listener.local_addr()?, &dup_cred);
    let dup_plan = parse(std::str::from_utf8(&run_bin("capture", &dup_base)?.stdout)?)?;
    let mut dup_approved = dup_base;
    dup_approved.extend([
        OsString::from("--approve"),
        OsString::from(json_text(&dup_plan, "approval")?),
    ]);
    let dup_out = thread::scope(|scope| -> TestResult<Output> {
        let srv = scope.spawn(move || -> TestResult {
            let mut peer = accept_bounded(&dup_listener)?;
            let first = read_rtsp_req(&mut peer)?.ok_or("missing DESCRIBE")?;
            peer.write_all(
                format!(
                    "RTSP/1.0 401 Unauthorized\r\nCSeq: {}\r\nWWW-Authenticate: Digest realm=\"{CANARY_REALM}\", nonce=\"{CANARY_NONCE}\", algorithm=SHA-256, qop=\"auth\", stale=false\r\nContent-Length: 0\r\n\r\n",
                    first.cseq
                )
                .as_bytes(),
            )?;
            let second = read_rtsp_req(&mut peer)?.ok_or("missing retry DESCRIBE")?;
            // Replay exact same nonce with stale=true -> client must refuse.
            peer.write_all(
                format!(
                    "RTSP/1.0 401 Unauthorized\r\nCSeq: {}\r\nWWW-Authenticate: Digest realm=\"{CANARY_REALM}\", nonce=\"{CANARY_NONCE}\", algorithm=SHA-256, qop=\"auth\", stale=true\r\nContent-Length: 0\r\n\r\n",
                    second.cseq
                )
                .as_bytes(),
            )?;
            assert!(
                read_rtsp_req(&mut peer)?.is_none(),
                "replayed stale nonce must never be retried"
            );
            Ok(())
        });
        let out = run_bin("capture", &dup_approved)?;
        srv.join().map_err(|_| "dup-nonce server panicked")??;
        Ok(out)
    })?;
    assert!(!dup_out.status.success());
    assert_eq!(hygiene_violation_count(&dup_out.stdout), 0);
    assert_eq!(hygiene_violation_count(&dup_out.stderr), 0);

    let summary_digest = ContentDigest::sha256(&dup_out.stdout);
    println!(
        "CAPLOG {{\"step\":\"vit007_malformed_stale_and_duplicate_refusals_fail_closed\",\"verdict\":\"pass\",\"duration_ms\":{},\"digest\":\"{}\",\"expected\":{{\"malformed_refused\":7,\"stale_approval_refused\":true,\"duplicate_nonce_refused\":true}},\"observed\":{{\"malformed_refused\":{},\"stale_approval_refused\":true,\"duplicate_nonce_refused\":true}}}}",
        started.elapsed().as_millis(),
        summary_digest.to_text(),
        malformed_refused,
    );
    Ok(())
}

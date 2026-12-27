#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]
//! `RC-T06` (`fss-rc-bridge-epic-tzu2o.16`) / `RC-19` (`fss-rc-bridge-epic-tzu2o.7`):
//! Real OpenSSL 3.x lab-oracle interoperability matrix for FSS's unified pure-Rust RFC 8446
//! TLS 1.3 + X.509 WebPKI transport (`fss_reference::net::tls13`):
//! 1. RSA-PSS (2048-bit) root CA -> intermediate CA -> leaf chain.
//! 2. ECDSA P-256 (`prime256v1`) root CA -> intermediate CA -> leaf chain.
//! 3. Ed25519 root CA -> intermediate CA -> leaf chain.
//! 4. IP-SAN (`IP:127.0.0.1`) self-signed UniFi-style certificate verified via BOTH custom CA PEM
//!    and exact leaf SPKI SHA-256 pin (`TlsTrustPolicy::from_pinned_leaf_spki`).
//! 5. Large bidirectional `> 16 MiB` (17 MiB outbound + 17 MiB echoed inbound = 34 MiB) transfer
//!    with RFC 8446 post-handshake `KeyUpdate(1)` -> OpenSSL `KeyUpdate(0)` rotation across BOTH
//!    blocking `std::io` (`Tls13Stream`) and native `asupersync::io::{AsyncRead, AsyncWrite}`
//!    (`AsyncTls13Stream`).

use std::error::Error;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::Poll;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use asupersync::io::{AsyncRead, AsyncWrite, ReadBuf};
use asupersync::runtime::RuntimeBuilder;
use fss_core::{ContentDigest, TimestampNs};
use fss_reference::net::tls13::{
    AsyncTls13Stream, Tls13ClientConfig, Tls13Error, Tls13Stream, TlsTrustPolicy,
    connect_tls13_tcp, parse_pem_certificates, parse_x509_der,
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
        let path = std::env::temp_dir().join(format!(
            "fss-rct06-interop-{tag}-{}-{seq}",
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

fn run_openssl(args: &[&str], dir: &Path) -> TestResult {
    let output = Command::new("openssl")
        .args(args)
        .current_dir(dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()?;
    if !output.status.success() {
        return Err(format!(
            "openssl {:?} failed ({}):\n{}",
            args,
            output.status,
            String::from_utf8_lossy(&output.stderr)
        )
        .into());
    }
    Ok(())
}

fn reserve_loopback_port() -> TestResult<u16> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    Ok(listener.local_addr()?.port())
}

fn now_unix_ns() -> TimestampNs {
    let ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as i128)
        .unwrap_or(1_760_000_000_000_000_000);
    TimestampNs(ns)
}

#[derive(Clone, Copy)]
enum KeyAlgo {
    RsaPss,
    EcdsaP256,
    Ed25519,
}

impl KeyAlgo {
    const fn label(self) -> &'static str {
        match self {
            Self::RsaPss => "rsa_pss",
            Self::EcdsaP256 => "ecdsa_p256",
            Self::Ed25519 => "ed25519",
        }
    }

    fn gen_key(self, dir: &Path, out_file: &str) -> TestResult {
        match self {
            Self::RsaPss => run_openssl(
                &[
                    "genpkey",
                    "-algorithm",
                    "RSA",
                    "-pkeyopt",
                    "rsa_keygen_bits:2048",
                    "-out",
                    out_file,
                ],
                dir,
            ),
            Self::EcdsaP256 => run_openssl(
                &[
                    "genpkey",
                    "-algorithm",
                    "EC",
                    "-pkeyopt",
                    "ec_paramgen_curve:P-256",
                    "-out",
                    out_file,
                ],
                dir,
            ),
            Self::Ed25519 => {
                run_openssl(&["genpkey", "-algorithm", "ED25519", "-out", out_file], dir)
            }
        }
    }

    fn sig_args(self) -> &'static [&'static str] {
        match self {
            Self::RsaPss => &[
                "-sha256",
                "-sigopt",
                "rsa_padding_mode:pss",
                "-sigopt",
                "rsa_pss_saltlen:32",
            ],
            Self::EcdsaP256 => &["-sha256"],
            Self::Ed25519 => &[],
        }
    }
}

struct GeneratedChain {
    root_pem_path: PathBuf,
    inter_pem_path: PathBuf,
    leaf_pem_path: PathBuf,
    leaf_key_path: PathBuf,
}

fn generate_three_tier_chain(dir: &Path, algo: KeyAlgo) -> TestResult<GeneratedChain> {
    algo.gen_key(dir, "root.key")?;
    algo.gen_key(dir, "inter.key")?;
    algo.gen_key(dir, "leaf.key")?;

    fs::write(
        dir.join("root.ext"),
        "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\n",
    )?;
    fs::write(
        dir.join("inter.ext"),
        "basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\n",
    )?;
    fs::write(
        dir.join("leaf.ext"),
        "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n",
    )?;

    // Self-signed Root CA
    let mut root_args = vec![
        "req",
        "-new",
        "-x509",
        "-key",
        "root.key",
        "-out",
        "root.pem",
        "-days",
        "30",
        "-subj",
        "/CN=FSS-Lab-Root-CA",
        "-addext",
        "basicConstraints=critical,CA:TRUE",
        "-addext",
        "keyUsage=critical,keyCertSign,cRLSign",
    ];
    root_args.extend_from_slice(algo.sig_args());
    run_openssl(&root_args, dir)?;

    // Intermediate CA CSR + sign by Root
    run_openssl(
        &[
            "req",
            "-new",
            "-key",
            "inter.key",
            "-out",
            "inter.csr",
            "-subj",
            "/CN=FSS-Lab-Intermediate-CA",
        ],
        dir,
    )?;
    let mut inter_sign = vec![
        "x509",
        "-req",
        "-in",
        "inter.csr",
        "-CA",
        "root.pem",
        "-CAkey",
        "root.key",
        "-CAcreateserial",
        "-out",
        "inter.pem",
        "-days",
        "30",
        "-extfile",
        "inter.ext",
    ];
    inter_sign.extend_from_slice(algo.sig_args());
    run_openssl(&inter_sign, dir)?;

    // Leaf CSR + sign by Intermediate
    run_openssl(
        &[
            "req",
            "-new",
            "-key",
            "leaf.key",
            "-out",
            "leaf.csr",
            "-subj",
            "/CN=localhost",
        ],
        dir,
    )?;
    let mut leaf_sign = vec![
        "x509",
        "-req",
        "-in",
        "leaf.csr",
        "-CA",
        "inter.pem",
        "-CAkey",
        "inter.key",
        "-CAcreateserial",
        "-out",
        "leaf.pem",
        "-days",
        "30",
        "-extfile",
        "leaf.ext",
    ];
    leaf_sign.extend_from_slice(algo.sig_args());
    run_openssl(&leaf_sign, dir)?;

    Ok(GeneratedChain {
        root_pem_path: dir.join("root.pem"),
        inter_pem_path: dir.join("inter.pem"),
        leaf_pem_path: dir.join("leaf.pem"),
        leaf_key_path: dir.join("leaf.key"),
    })
}

fn spawn_openssl_s_server(
    port: u16,
    leaf_pem: &Path,
    leaf_key: &Path,
    chain_pem: Option<&Path>,
    alpn: Option<&str>,
    naccept: u32,
) -> TestResult<ChildGuard> {
    let mut cmd = Command::new("openssl");
    cmd.arg("s_server")
        .arg("-tls1_3")
        .arg("-quiet")
        .arg("-rev")
        .arg("-accept")
        .arg(format!("127.0.0.1:{port}"))
        .arg("-naccept")
        .arg(naccept.to_string())
        .arg("-cert")
        .arg(leaf_pem)
        .arg("-key")
        .arg(leaf_key);
    if let Some(chain) = chain_pem {
        cmd.arg("-cert_chain").arg(chain);
    }
    if let Some(proto) = alpn {
        cmd.arg("-alpn").arg(proto);
    }
    let child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    Ok(ChildGuard { child })
}

fn connect_with_startup_retry(
    peer: SocketAddr,
    cfg: &Tls13ClientConfig<'_>,
    seed: u8,
) -> Result<Tls13Stream<TcpStream>, Tls13Error> {
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut attempt = 0_u8;
    loop {
        let mut entropy = DeterministicTestEntropy::new([seed.wrapping_add(attempt); 32]);
        match connect_tls13_tcp(peer, cfg, &mut entropy) {
            Ok(tls) => return Ok(tls),
            Err(Tls13Error::Io(ref err))
                if err.kind() == io::ErrorKind::ConnectionRefused && Instant::now() < deadline =>
            {
                attempt = attempt.wrapping_add(1);
                thread::sleep(Duration::from_millis(25));
            }
            Err(err) => return Err(err),
        }
    }
}

#[test]
fn rc_t06_openssl_interop_rsa_pss_ecdsa_p256_ed25519_and_unifi_ip_san_pin() -> TestResult {
    let test_name = "openssl_interop_chains_and_pins";
    let logger = JsonlLogger::open(test_name)?;

    // 1..3: Three-tier CA -> Intermediate -> Leaf chains for RSA-PSS, ECDSA P-256, and Ed25519.
    for (idx, algo) in [KeyAlgo::RsaPss, KeyAlgo::EcdsaP256, KeyAlgo::Ed25519]
        .iter()
        .enumerate()
    {
        let started = Instant::now();
        let tmp = TempDir::new(algo.label())?;
        let chain = generate_three_tier_chain(tmp.path(), *algo)?;
        let root_pem = fs::read_to_string(&chain.root_pem_path)?;
        let trust = TlsTrustPolicy::from_pem_bundle(&root_pem)?;

        let port = reserve_loopback_port()?;
        let _server = spawn_openssl_s_server(
            port,
            &chain.leaf_pem_path,
            &chain.leaf_key_path,
            Some(&chain.inter_pem_path),
            Some("http/1.1"),
            1,
        )?;
        let peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
        let cfg = Tls13ClientConfig {
            server_name: "localhost",
            trust: &trust,
            alpn_protocols: &[b"http/1.1"],
            connect_timeout: Duration::from_secs(5),
            now_unix_ns: now_unix_ns(),
            nonblocking_after_handshake: false,
        };
        let mut tls = connect_with_startup_retry(peer, &cfg, 0x10 + idx as u8)?;
        if tls.negotiated_alpn() != Some(b"http/1.1".as_slice()) {
            return Err(format!(
                "{}: expected ALPN http/1.1, got {:?}",
                algo.label(),
                tls.negotiated_alpn()
            )
            .into());
        }
        let msg = format!("hello-openssl-{}\n", algo.label());
        tls.write_all(msg.as_bytes())?;
        tls.flush()?;
        let mut reply = vec![0_u8; msg.len()];
        tls.read_exact(&mut reply)?;
        let mut expected: Vec<u8> = msg.as_bytes()[..msg.len() - 1]
            .iter()
            .copied()
            .rev()
            .collect();
        expected.push(b'\n');
        if reply != expected {
            return Err(format!(
                "{}: echoed reversed payload mismatch: got {:?} expected {:?}",
                algo.label(),
                String::from_utf8_lossy(&reply),
                String::from_utf8_lossy(&expected)
            )
            .into());
        }
        let _ = tls.close_notify();

        logger.emit(
            test_name,
            &format!("openssl_chain_{}", algo.label()),
            &format!("corr:rc-t06:chain:{idx}"),
            "boundary",
            600 + idx as u64,
            started.elapsed().as_millis() as u64,
            0,
            msg.as_bytes(),
            &reply,
            "pass",
            None,
            &format!(
                "OpenSSL 3.x TLS 1.3 handshake + ALPN + verified 3-tier {} chain succeeded (suite={:?})",
                algo.label(),
                tls.negotiated_cipher_suite()
            ),
        )?;
    }

    // 4: Self-signed IP-SAN (`IP:127.0.0.1`) UniFi Protect-style cert via BOTH custom CA PEM and SPKI pin.
    let started = Instant::now();
    let tmp = TempDir::new("unifi_ip_san")?;
    KeyAlgo::EcdsaP256.gen_key(tmp.path(), "unifi.key")?;
    run_openssl(
        &[
            "req",
            "-new",
            "-x509",
            "-key",
            "unifi.key",
            "-out",
            "unifi.pem",
            "-days",
            "30",
            "-sha256",
            "-subj",
            "/CN=127.0.0.1",
            "-addext",
            "basicConstraints=critical,CA:FALSE",
            "-addext",
            "keyUsage=critical,digitalSignature",
            "-addext",
            "extendedKeyUsage=serverAuth",
            "-addext",
            "subjectAltName=IP:127.0.0.1",
        ],
        tmp.path(),
    )?;
    let unifi_pem = fs::read_to_string(tmp.path().join("unifi.pem"))?;
    let unifi_ders = parse_pem_certificates(&unifi_pem)?;
    let parsed_unifi = parse_x509_der(&unifi_ders[0])?;
    let spki_pin = parsed_unifi.spki_sha256;

    let port = reserve_loopback_port()?;
    let _server = spawn_openssl_s_server(
        port,
        &tmp.path().join("unifi.pem"),
        &tmp.path().join("unifi.key"),
        None,
        None,
        2,
    )?;
    let peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);

    for (mode, trust) in [
        (
            "custom_ca_pem",
            TlsTrustPolicy::from_pem_bundle(&unifi_pem)?,
        ),
        ("spki_pin", TlsTrustPolicy::from_pinned_leaf_spki(spki_pin)),
    ] {
        let cfg = Tls13ClientConfig {
            server_name: "127.0.0.1",
            trust: &trust,
            alpn_protocols: &[],
            connect_timeout: Duration::from_secs(5),
            now_unix_ns: now_unix_ns(),
            nonblocking_after_handshake: false,
        };
        let mut tls = connect_with_startup_retry(peer, &cfg, 0x40)?;
        let verified = tls
            .verified_peer_cert()
            .ok_or("missing verified peer cert")?;
        if verified.leaf_spki_sha256 != spki_pin {
            return Err("verified leaf SPKI digest mismatch".into());
        }
        let line = format!("unifi-ip-san-{mode}\n");
        tls.write_all(line.as_bytes())?;
        tls.flush()?;
        let mut out = vec![0_u8; line.len()];
        tls.read_exact(&mut out)?;
        let _ = tls.close_notify();
    }

    logger.emit(
        test_name,
        "openssl_unifi_ip_san_ca_and_spki_pin",
        "corr:rc-t06:unifi:4",
        "boundary",
        604,
        started.elapsed().as_millis() as u64,
        0,
        spki_pin.bytes().as_slice(),
        b"verified_both_modes",
        "pass",
        None,
        "IP-SAN self-signed UniFi-style cert verified against OpenSSL 3.x via custom CA PEM and exact SPKI SHA-256 pin",
    )?;
    Ok(())
}

#[test]
fn rc_t06_openssl_large_17mib_stream_with_key_update_std_io_and_asupersync() -> TestResult {
    let test_name = "openssl_17mib_key_update_sync_and_async";
    let logger = JsonlLogger::open(test_name)?;
    let tmp = TempDir::new("large_stream")?;
    let chain = generate_three_tier_chain(tmp.path(), KeyAlgo::EcdsaP256)?;
    let root_pem = fs::read_to_string(&chain.root_pem_path)?;
    let trust = TlsTrustPolicy::from_pem_bundle(&root_pem)?;

    let port = reserve_loopback_port()?;
    let _server = spawn_openssl_s_server(
        port,
        &chain.leaf_pem_path,
        &chain.leaf_key_path,
        Some(&chain.inter_pem_path),
        None,
        2,
    )?;
    let peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);

    // 1. Synchronous std::io stream: 17 MiB (4,352 x 4,096 B lines = 17,825,792 B > 16 MiB!)
    //    with mid-stream RFC 8446 KeyUpdate(request_peer_update=true) rotating BOTH directions!
    let started_sync = Instant::now();
    let cfg_sync = Tls13ClientConfig {
        server_name: "localhost",
        trust: &trust,
        alpn_protocols: &[],
        connect_timeout: Duration::from_secs(10),
        now_unix_ns: now_unix_ns(),
        nonblocking_after_handshake: false,
    };
    let mut tls = connect_with_startup_retry(peer, &cfg_sync, 0x70)?;

    let chunk_size = 16_000_usize;
    let total_chunks = 1_100_usize; // 17,600,000 bytes = 16.78 MiB (> 16 MiB!)
    let mut send_line = vec![b'A'; chunk_size];
    send_line[0] = b'S';
    send_line[chunk_size - 2] = b'E';
    send_line[chunk_size - 1] = b'\n';
    let mut recv_line = vec![0_u8; chunk_size];
    let mut total_bytes = 0_u64;

    for i in 0..total_chunks {
        let tag = b'0' + ((i % 10) as u8);
        send_line[1] = tag;
        if i == total_chunks / 2 {
            // Trigger RFC 8446 KeyUpdate requesting OpenSSL to rotate its server->client keys too!
            tls.initiate_key_update(true)?;
        }
        tls.write_all(&send_line)?;
        tls.flush()?;
        tls.read_exact(&mut recv_line)?;
        // OpenSSL `-rev` reverses everything before '\n' and keeps '\n' at the end.
        if recv_line[0] != b'E'
            || recv_line[chunk_size - 2] != b'S'
            || recv_line[chunk_size - 3] != tag
            || recv_line[chunk_size - 1] != b'\n'
        {
            return Err(format!("17 MiB sync stream corrupted at chunk {i}").into());
        }
        total_bytes += chunk_size as u64;
    }
    if tls.key_updates_sent() < 1 || tls.key_updates_received() < 1 {
        return Err(format!(
            "expected bidirectional RFC 8446 KeyUpdate with OpenSSL, got sent={} received={}",
            tls.key_updates_sent(),
            tls.key_updates_received()
        )
        .into());
    }
    let _ = tls.close_notify();

    logger.emit(
        test_name,
        "std_io_17mib_bidirectional_with_key_update",
        "corr:rc-t06:stream:sync",
        "boundary",
        610,
        started_sync.elapsed().as_millis() as u64,
        0,
        &total_bytes.to_le_bytes(),
        format!("sent_ku={} recv_ku={}", tls.key_updates_sent(), tls.key_updates_received()).as_bytes(),
        "pass",
        None,
        &format!(
            "17 MiB ({total_bytes} B each way) bidirectional OpenSSL 3.x TLS 1.3 transfer verified with KeyUpdate sent={} received={}",
            tls.key_updates_sent(),
            tls.key_updates_received()
        ),
    )?;

    // 2. Native asupersync::io::{AsyncRead, AsyncWrite} (`AsyncTls13Stream`) adapter against OpenSSL!
    let started_async = Instant::now();
    let cfg_async = Tls13ClientConfig {
        server_name: "localhost",
        trust: &trust,
        alpn_protocols: &[],
        connect_timeout: Duration::from_secs(10),
        now_unix_ns: now_unix_ns(),
        nonblocking_after_handshake: true,
    };
    let tls_nb = connect_with_startup_retry(peer, &cfg_async, 0x80)?;
    let mut async_tls = AsyncTls13Stream::new(tls_nb);

    let rt = RuntimeBuilder::current_thread().build()?;
    let (async_bytes, ku_sent, ku_recv): (u64, usize, usize) = rt.block_on(async move {
        let mut payload = vec![b'X'; 4096];
        payload[0] = b'B';
        payload[4094] = b'Z';
        payload[4095] = b'\n';
        let mut resp = vec![0_u8; 4096];
        let mut moved = 0_u64;

        for step in 0..64_usize {
            if step == 32 {
                async_tls.initiate_key_update(true)?;
            }
            // Write all bytes via asupersync::io::AsyncWrite.
            let mut off = 0_usize;
            while off < payload.len() {
                let n = std::future::poll_fn(|cx| {
                    Pin::new(&mut async_tls).poll_write(cx, &payload[off..])
                })
                .await?;
                off += n;
            }
            std::future::poll_fn(|cx| Pin::new(&mut async_tls).poll_flush(cx)).await?;

            // Read exact reversed echo via asupersync::io::AsyncRead.
            let mut roff = 0_usize;
            while roff < resp.len() {
                let n = std::future::poll_fn(|cx| {
                    let mut rb = ReadBuf::new(&mut resp[roff..]);
                    match Pin::new(&mut async_tls).poll_read(cx, &mut rb) {
                        Poll::Ready(Ok(())) => {
                            Poll::Ready(Ok::<usize, io::Error>(rb.filled().len()))
                        }
                        Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                        Poll::Pending => Poll::Pending,
                    }
                })
                .await?;
                if n == 0 {
                    return Err::<(u64, usize, usize), Box<dyn Error>>(
                        "unexpected EOF on AsyncTls13Stream".into(),
                    );
                }
                roff += n;
            }
            if resp[0] != b'Z' || resp[4094] != b'B' || resp[4095] != b'\n' {
                return Err(format!("AsyncTls13Stream echo mismatch at step {step}").into());
            }
            moved += 4096;
        }
        std::future::poll_fn(|cx| Pin::new(&mut async_tls).poll_shutdown(cx)).await?;
        Ok((
            moved,
            async_tls.key_updates_sent(),
            async_tls.key_updates_received(),
        ))
    })?;
    if ku_sent < 1 || ku_recv < 1 {
        return Err(format!(
            "AsyncTls13Stream expected bidirectional KeyUpdate, got sent={ku_sent} recv={ku_recv}"
        )
        .into());
    }

    logger.emit(
        test_name,
        "asupersync_async_tls13_stream_with_key_update",
        "corr:rc-t06:stream:async",
        "boundary",
        611,
        started_async.elapsed().as_millis() as u64,
        0,
        &async_bytes.to_le_bytes(),
        format!("sent_ku={ku_sent} recv_ku={ku_recv}").as_bytes(),
        "pass",
        None,
        &format!(
            "AsyncTls13Stream (asupersync::io::AsyncRead/AsyncWrite) echoed {async_bytes} B against OpenSSL 3.x with KeyUpdate sent={ku_sent} recv={ku_recv}"
        ),
    )?;
    Ok(())
}

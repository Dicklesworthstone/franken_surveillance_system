#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]
//! `RC-T11` Island 5 E2E: Remote ATP Object-Graph Replication, RaptorQ GF(256) Repair,
//! Proof-of-Retrievability (PoR) Local-Eviction Guard, Delete-Local Cold-Host Restore,
//! and Graph-Complete Remote Deletion Closure over Unified Pure-Rust RFC 8446 TLS 1.3.

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use fss_core::{ContentDigest, TimestampNs, sha256};
use fss_daemon::{
    ATP_ARCHIVE_TLS_ALPN, ATP_OP_COMMIT_ROOT, ATP_OP_DELETE_OBJECT, ATP_OP_GET_CHUNK,
    ATP_OP_GET_SYMBOLS, ATP_OP_POR_CHALLENGE, ATP_OP_PUT_CHUNK, ATP_OP_PUT_SYMBOL,
    AtpArchiveReplicationCoordinator, read_atp_frame, write_atp_frame,
};
use fss_object::closure::CustodyLevel;
use fss_object::deletion_closure::{
    ArchiveDeletionCatalog, DeletionArtifactClass, DeletionAuthorityContext, DeletionClosureState,
    DeletionGraphNode,
};
use fss_object::repair_gate::{RepairGateState, RepairLease};
use fss_object::replication::{
    ArchiveReadinessState, ChallengeOutcome, ReplicaReadiness, ReplicationPolicy,
};
use fss_reference::net::tls13::{
    CertBuilderParams, Ed25519SigningKey, Tls13ClientConfig, Tls13Stream, TlsTrustPolicy,
    build_ed25519_x509_der,
};
use fss_vault::{EntropySource, SecretError};

type TestResult = Result<(), Box<dyn std::error::Error>>;

static DIR_SEQ: AtomicU64 = AtomicU64::new(0);

/// Deterministic SHA-256 CTR entropy for reproducible pure-Rust TLS 1.3 handshakes.
struct DeterministicTestEntropy {
    seed: [u8; 32],
    counter: u64,
}

impl DeterministicTestEntropy {
    fn new(label: &[u8]) -> Self {
        Self {
            seed: sha256(label),
            counter: 0,
        }
    }
}

impl EntropySource for DeterministicTestEntropy {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), SecretError> {
        let mut offset = 0;
        while offset < dest.len() {
            let mut input = [0_u8; 40];
            input[..32].copy_from_slice(&self.seed);
            input[32..40].copy_from_slice(&self.counter.to_be_bytes());
            self.counter = self.counter.wrapping_add(1);
            let block = sha256(&input);
            let take = (dest.len() - offset).min(32);
            dest[offset..offset + take].copy_from_slice(&block[..take]);
            offset += take;
        }
        Ok(())
    }
}

struct JsonlLogger {
    path: Option<PathBuf>,
}

impl JsonlLogger {
    fn open(file_name: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let path = match env::var("FSS_TEST_LOG_DIR") {
            Ok(dir) if !dir.trim().is_empty() => {
                let d = PathBuf::from(dir);
                fs::create_dir_all(&d)?;
                Some(d.join(file_name))
            }
            _ => None,
        };
        Ok(Self { path })
    }

    #[allow(clippy::too_many_arguments)]
    fn emit(
        &self,
        test_name: &str,
        step_id: &str,
        correlation_id: &str,
        seed: u64,
        latency_ms: u64,
        obligations_open: u64,
        input_digest: &str,
        output_digest: &str,
        outcome: &str,
        error_code: Option<&str>,
        detail: &str,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let ts_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0_u64, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        let err_json = match error_code {
            Some(c) => format!("\"{c}\""),
            None => "null".to_owned(),
        };
        let line = format!(
            "{{\"ts_ms\":{ts_ms},\"bead_id\":\"RC-T11\",\"test_name\":\"{test_name}\",\"step_id\":\"{step_id}\",\"correlation_id\":\"{correlation_id}\",\"plane\":\"authority\",\"seed\":{seed},\"latency_ms\":{latency_ms},\"obligations_open\":{obligations_open},\"input_digest\":\"{input_digest}\",\"output_digest\":\"{output_digest}\",\"outcome\":\"{outcome}\",\"error_code\":{err_json},\"detail\":\"{detail}\"}}"
        );
        if let Some(path) = &self.path {
            let mut f = OpenOptions::new().create(true).append(true).open(path)?;
            writeln!(f, "{line}")?;
        }
        Ok(())
    }
}

#[derive(Default)]
struct ReplicaBackend {
    symbols: BTreeMap<u32, Vec<u8>>,
    chunk: Option<Vec<u8>>,
    committed_root: Option<[u8; 32]>,
    refuse_delete: bool,
}

struct LoopbackTlsReplica {
    addr: SocketAddr,
    backend: Arc<Mutex<ReplicaBackend>>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl LoopbackTlsReplica {
    fn spawn(
        cert_chain: Vec<Vec<u8>>,
        signing_key: Ed25519SigningKey,
        entropy_seed: &'static [u8],
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        listener.set_nonblocking(true)?;
        let backend = Arc::new(Mutex::new(ReplicaBackend::default()));
        let backend_srv = Arc::clone(&backend);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_srv = Arc::clone(&stop);

        let handle = thread::spawn(move || {
            let mut entropy = DeterministicTestEntropy::new(entropy_seed);
            while !stop_srv.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((tcp, _)) => {
                        let _ = tcp.set_nonblocking(false);
                        let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
                        let _ = tcp.set_write_timeout(Some(Duration::from_secs(5)));
                        let Ok(mut tls) = Tls13Stream::accept_server_with_alpn(
                            tcp,
                            &cert_chain,
                            &signing_key,
                            &mut entropy,
                            Some(ATP_ARCHIVE_TLS_ALPN),
                        ) else {
                            continue;
                        };
                        while let Ok((op, payload)) = read_atp_frame(&mut tls) {
                            let Ok(mut st) = backend_srv.lock() else {
                                break;
                            };
                            match op {
                                ATP_OP_PUT_SYMBOL if payload.len() >= 4 => {
                                    let esi = u32::from_be_bytes([
                                        payload[0], payload[1], payload[2], payload[3],
                                    ]);
                                    let sym = payload[4..].to_vec();
                                    let d = ContentDigest::sha256(&sym);
                                    st.symbols.insert(esi, sym);
                                    let _ = write_atp_frame(&mut tls, 0, &d.bytes());
                                }
                                ATP_OP_PUT_CHUNK => {
                                    let d = ContentDigest::sha256(&payload);
                                    st.chunk = Some(payload);
                                    let _ = write_atp_frame(&mut tls, 0, &d.bytes());
                                }
                                ATP_OP_COMMIT_ROOT if payload.len() == 32 => {
                                    let mut root = [0_u8; 32];
                                    root.copy_from_slice(&payload);
                                    st.committed_root = Some(root);
                                    let _ = write_atp_frame(&mut tls, 0, &root);
                                }
                                ATP_OP_POR_CHALLENGE if payload.len() == 16 => {
                                    let offset = u64::from_be_bytes([
                                        payload[0], payload[1], payload[2], payload[3], payload[4],
                                        payload[5], payload[6], payload[7],
                                    ]) as usize;
                                    let len = u64::from_be_bytes([
                                        payload[8],
                                        payload[9],
                                        payload[10],
                                        payload[11],
                                        payload[12],
                                        payload[13],
                                        payload[14],
                                        payload[15],
                                    ]) as usize;
                                    if let Some(chunk) = &st.chunk
                                        && offset + len <= chunk.len()
                                    {
                                        let _ = write_atp_frame(
                                            &mut tls,
                                            0,
                                            &chunk[offset..offset + len],
                                        );
                                    } else {
                                        let _ = write_atp_frame(&mut tls, 1, &[]);
                                    }
                                }
                                ATP_OP_GET_SYMBOLS => {
                                    let mut out = Vec::new();
                                    out.extend_from_slice(&(st.symbols.len() as u32).to_be_bytes());
                                    for (&esi, sym) in &st.symbols {
                                        out.extend_from_slice(&esi.to_be_bytes());
                                        out.extend_from_slice(&(sym.len() as u32).to_be_bytes());
                                        out.extend_from_slice(sym);
                                    }
                                    let _ = write_atp_frame(&mut tls, 0, &out);
                                }
                                ATP_OP_GET_CHUNK => {
                                    if let Some(chunk) = &st.chunk {
                                        let _ = write_atp_frame(&mut tls, 0, chunk);
                                    } else {
                                        let _ = write_atp_frame(&mut tls, 1, &[]);
                                    }
                                }
                                ATP_OP_DELETE_OBJECT if payload.len() == 32 => {
                                    if st.refuse_delete {
                                        let _ = write_atp_frame(&mut tls, 1, &[]);
                                    } else {
                                        st.chunk = None;
                                        st.symbols.clear();
                                        st.committed_root = None;
                                        let _ = write_atp_frame(&mut tls, 0, &payload);
                                    }
                                }
                                _ => {
                                    let _ = write_atp_frame(&mut tls, 1, &[]);
                                }
                            }
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        Ok(Self {
            addr,
            backend,
            stop,
            handle: Some(handle),
        })
    }
}

impl Drop for LoopbackTlsReplica {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

#[test]
fn rc_t11_remote_atp_raptorq_por_eviction_guard_cold_restore_and_deletion_closure() -> TestResult {
    let started = Instant::now();
    let logger = JsonlLogger::open("RC-T11_atp_raptorq_por_tls13.jsonl")?;
    let test_name =
        "rc_t11_remote_atp_raptorq_por_eviction_guard_cold_restore_and_deletion_closure";

    // Build a proper 2-tier Ed25519 CA (cA=TRUE) + Leaf (cA=FALSE, IP SAN 127.0.0.1) chain!
    let now_unix_secs: i64 = 1_765_500_000;
    let now_unix_ns = TimestampNs(i128::from(now_unix_secs) * 1_000_000_000);
    let ca_sk = Ed25519SigningKey::from_seed([0x21_u8; 32]);
    let ca_vk = ca_sk.verifying_key();
    let ca_der = build_ed25519_x509_der(
        &CertBuilderParams {
            serial: 0x01_17_01,
            subject_cn: "FSS ATP Lab Root CA",
            issuer_cn: "FSS ATP Lab Root CA",
            not_before_unix_s: now_unix_secs - 86_400,
            not_after_unix_s: now_unix_secs + 86_400 * 365,
            is_ca: true,
            san_dns: &[],
            san_ips: &[],
        },
        &ca_vk,
        &ca_sk,
    );
    let leaf_sk = Ed25519SigningKey::from_seed([0x42_u8; 32]);
    let leaf_vk = leaf_sk.verifying_key();
    let leaf_der = build_ed25519_x509_der(
        &CertBuilderParams {
            serial: 0x01_17_11,
            subject_cn: "127.0.0.1",
            issuer_cn: "FSS ATP Lab Root CA",
            not_before_unix_s: now_unix_secs - 86_400,
            not_after_unix_s: now_unix_secs + 86_400 * 30,
            is_ca: false,
            san_dns: &[],
            san_ips: &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
        },
        &leaf_vk,
        &ca_sk,
    );
    let cert_chain = vec![leaf_der, ca_der.clone()];
    let trust = TlsTrustPolicy::from_ca_certs_der(vec![ca_der]);
    let tls_cfg = Tls13ClientConfig {
        server_name: "127.0.0.1",
        trust: &trust,
        alpn_protocols: &[ATP_ARCHIVE_TLS_ALPN],
        connect_timeout: Duration::from_secs(5),
        now_unix_ns,
        nonblocking_after_handshake: false,
    };

    // Spawn 2 independent failure-domain loopback TLS 1.3 archive replicas!
    let rep_east = LoopbackTlsReplica::spawn(cert_chain.clone(), leaf_sk.clone(), b"atp-rep-east")?;
    let rep_west = LoopbackTlsReplica::spawn(cert_chain, leaf_sk, b"atp-rep-west")?;

    // Construct an encrypted `.fssp` chunk (1,003 bytes -> 16 source symbols @ 64B + 5 Cauchy repair symbols).
    let work_dir = env::temp_dir().join(format!(
        "fss-rc-t11-atp-{}-{}",
        std::process::id(),
        DIR_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir_all(&work_dir)?;
    let local_chunk_path = work_dir.join("segment_0001.fssp");
    let mut fssp_chunk = b"FSSP0001".to_vec();
    for i in 0..995_usize {
        fssp_chunk.push(((i.wrapping_mul(131).wrapping_add(37)) & 0xFF) as u8);
    }
    fs::write(&local_chunk_path, &fssp_chunk)?;
    let chunk_digest = ContentDigest::sha256(&fssp_chunk);
    let root_digest = ContentDigest::sha256(b"atp-manifest-root:rc-t11");
    let basis_digest = ContentDigest::sha256(b"contract-basis:rc-t11");

    let policy = ReplicationPolicy {
        min_failure_domains: 2,
        required_providers: BTreeSet::from(["tls13:loopback-east".to_owned()]),
        allowed_residency_regions: BTreeSet::from(["us-east".to_owned(), "us-west".to_owned()]),
        max_retrievability_staleness_ns: 3_600_000_000_000,
        policy_digest: ContentDigest::sha256(b"policy:rc-t11-two-domain"),
    };

    let mut coord = AtpArchiveReplicationCoordinator::new(
        root_digest,
        &fssp_chunk,
        basis_digest,
        7,
        64,
        5,
        policy,
    )?;
    let symbols = coord.encode_raptorq_symbols(&fssp_chunk)?;
    assert_eq!(symbols.len(), 21);

    let mut client_entropy = DeterministicTestEntropy::new(b"atp-client-rc17");

    // Step 1: Root-last upload over verified TLS 1.3 to BOTH replicas.
    coord.replicate_over_tls13(
        rep_east.addr,
        &tls_cfg,
        &mut client_entropy,
        "rep-east",
        "tls13:loopback-east",
        "domain:aws-east",
        "us-east",
        &fssp_chunk,
        &symbols,
        10_000,
    )?;
    coord.replicate_over_tls13(
        rep_west.addr,
        &tls_cfg,
        &mut client_entropy,
        "rep-west",
        "tls13:loopback-west",
        "domain:cf-west",
        "us-west",
        &fssp_chunk,
        &symbols,
        20_000,
    )?;
    coord.mark_policy_satisfied(&["rep-east", "rep-west"], TimestampNs(30_000))?;
    // Before PoR challenges pass, local eviction MUST remain blocked!
    assert!(!coord.can_evict_local_source(TimestampNs(31_000)));

    // Step 2: Run live byte-range PoR challenges over TLS 1.3 on BOTH replicas.
    let range_digest = ContentDigest::sha256(&fssp_chunk[0..512]);
    let rc_e = coord.challenge_retrievability_over_tls13(
        rep_east.addr,
        &tls_cfg,
        &mut client_entropy,
        "chal:east:1",
        "rep-east",
        0,
        512,
        range_digest,
        TimestampNs(40_000),
    )?;
    let rc_w = coord.challenge_retrievability_over_tls13(
        rep_west.addr,
        &tls_cfg,
        &mut client_entropy,
        "chal:west:1",
        "rep-west",
        0,
        512,
        range_digest,
        TimestampNs(41_000),
    )?;
    assert_eq!(rc_e.outcome, ChallengeOutcome::Passed);
    assert_eq!(rc_w.outcome, ChallengeOutcome::Passed);
    assert!(coord.can_evict_local_source(TimestampNs(45_000)));

    logger.emit(
        test_name,
        "upload_tls13_and_initial_por",
        "corr:rc-t11:atp:1",
        1751,
        started.elapsed().as_millis() as u64,
        0,
        &chunk_digest.to_string(),
        &root_digest.to_string(),
        "pass",
        None,
        "replicas=2 symbols=21 state=RetrievableFresh",
    )?;

    // Step 3: FAULT INJECTION on rep-west — drop k=5 source shards (ESIs 0,3,7,11,15) AND
    //         corrupt 1 byte inside the stored `.fssp` chunk!
    {
        let mut st = rep_west
            .backend
            .lock()
            .map_err(|_| "rep_west lock poisoned")?;
        for lost_esi in [0_u32, 3, 7, 11, 15] {
            st.symbols.remove(&lost_esi);
        }
        assert_eq!(
            st.symbols.len(),
            16,
            "exactly 16 surviving shards (11 source + 5 Cauchy repair)"
        );
        if let Some(chunk) = st.chunk.as_mut() {
            chunk[17] ^= 0xFF; // 1-byte silent bitrot in challenged range 0..512!
        }
    }

    // Step 4: Live PoR challenge detects 1-byte corruption -> downgrades rep-west to Quarantined,
    //         ledger to RepairRequired, and BLOCKS local eviction!
    let corrupt_rc = coord.challenge_retrievability_over_tls13(
        rep_west.addr,
        &tls_cfg,
        &mut client_entropy,
        "chal:west:2-corrupt",
        "rep-west",
        0,
        512,
        range_digest,
        TimestampNs(60_000),
    )?;
    assert_eq!(corrupt_rc.outcome, ChallengeOutcome::DigestMismatch);
    assert_eq!(
        coord.ledger().replicas()["rep-west"].readiness,
        ReplicaReadiness::Quarantined
    );
    let degraded_eval = coord.ledger().evaluate_readiness(TimestampNs(61_000));
    assert_eq!(degraded_eval.state, ArchiveReadinessState::RepairRequired);
    assert_eq!(degraded_eval.open_repair_obligations, 1);
    assert!(
        !coord.can_evict_local_source(TimestampNs(61_000)),
        "corrupt PoR MUST block local source eviction!"
    );

    logger.emit(
        test_name,
        "fault_drop_5_shards_corrupt_1byte_por_blocks_eviction",
        "corr:rc-t11:atp:2",
        1752,
        started.elapsed().as_millis() as u64,
        degraded_eval.open_repair_obligations as u64,
        &chunk_digest.to_string(),
        &corrupt_rc.receipt_digest.to_string(),
        "pass",
        None,
        "lost_shards=5 corrupt_byte=1 replica=Quarantined local_eviction_blocked=true",
    )?;

    // Step 5: RaptorQ GF(256) repair pulls the 16 surviving shards over TLS 1.3, reconstructs
    //         bit-identical SHA-256 bytes, republishes repaired chunk, rotates rep-west -> gen 2,
    //         and verifies fresh gen-2 PoR restores RetrievableFresh!
    let lease = RepairLease {
        lease_id: "repair-lease:rc-t11:1".to_owned(),
        plan_digest: coord.repair_plan().plan_digest,
        fence: 1,
        authority_generation: 7,
        expires_at: TimestampNs(500_000),
        active: true,
    };
    let (repaired_bytes, repair_receipt) = coord.repair_replica_from_raptorq_over_tls13(
        rep_west.addr,
        &tls_cfg,
        &mut client_entropy,
        "rep-west",
        &lease,
        TimestampNs(70_000),
    )?;
    assert_eq!(repaired_bytes, fssp_chunk);
    assert_eq!(repair_receipt.state, RepairGateState::Published);
    assert_eq!(repair_receipt.source_symbols_used, 11);
    assert_eq!(repair_receipt.repair_symbols_used, 5);
    assert_eq!(coord.ledger().replicas()["rep-west"].replica_generation, 2);

    let post_repair_por = coord.challenge_retrievability_over_tls13(
        rep_west.addr,
        &tls_cfg,
        &mut client_entropy,
        "chal:west:3-gen2",
        "rep-west",
        0,
        512,
        range_digest,
        TimestampNs(80_000),
    )?;
    assert_eq!(post_repair_por.outcome, ChallengeOutcome::Passed);
    assert!(
        coord.can_evict_local_source(TimestampNs(85_000)),
        "after verified RaptorQ repair + gen-2 PoR, local eviction may proceed"
    );

    // Step 6: Delete local source file -> Cold-host restore over TLS 1.3 succeeds bit-for-bit!
    fs::remove_file(&local_chunk_path)?;
    assert!(!local_chunk_path.exists());
    let restored = AtpArchiveReplicationCoordinator::cold_host_restore_over_tls13(
        rep_west.addr,
        &tls_cfg,
        &mut client_entropy,
        chunk_digest,
    )?;
    assert_eq!(
        restored, fssp_chunk,
        "cold-host restore must match bit-for-bit"
    );

    logger.emit(
        test_name,
        "raptorq_gf256_repair_delete_local_and_cold_host_restore",
        "corr:rc-t11:atp:3",
        1753,
        started.elapsed().as_millis() as u64,
        0,
        &chunk_digest.to_string(),
        &ContentDigest::sha256(&restored).to_string(),
        "pass",
        None,
        "repaired_gen=2 cold_restore_bit_identical=true",
    )?;

    // Step 7: Graph-complete remote deletion closure over TLS 1.3:
    //   (a) Active legal hold blocks deletion plan cleanly.
    //   (b) Refusing remote replica prevents terminal UnreachabilityVerified completion!
    //   (c) Clearing both remote replicas completes with UnreachabilityVerified + tombstone!
    let d_sym = ContentDigest::sha256(b"node:raptorq-symbols");
    let d_east = ContentDigest::sha256(b"node:remote-rep-east");
    let d_west = ContentDigest::sha256(b"node:remote-rep-west");
    let make_catalog = |with_hold: bool| -> ArchiveDeletionCatalog {
        let mut cat = ArchiveDeletionCatalog::new();
        let mut holds = BTreeSet::new();
        if with_hold {
            holds.insert("hold:legal-case-42".to_owned());
        }
        cat.insert(DeletionGraphNode {
            digest: chunk_digest,
            class: DeletionArtifactClass::SourceChunk,
            byte_len: fssp_chunk.len() as u64,
            custody: CustodyLevel::Durable,
            active_holds: holds,
            dependencies: BTreeSet::new(),
            hidden_reference_aliases: BTreeSet::new(),
            reachable: true,
            simulate_surviving_hidden_ref: None,
        });
        cat.insert(DeletionGraphNode {
            digest: d_sym,
            class: DeletionArtifactClass::RepairSymbol,
            byte_len: 21 * 64,
            custody: CustodyLevel::Durable,
            active_holds: BTreeSet::new(),
            dependencies: BTreeSet::from([chunk_digest]),
            hidden_reference_aliases: BTreeSet::new(),
            reachable: true,
            simulate_surviving_hidden_ref: None,
        });
        cat.insert(DeletionGraphNode {
            digest: d_east,
            class: DeletionArtifactClass::RemoteReplica,
            byte_len: fssp_chunk.len() as u64,
            custody: CustodyLevel::Replicated,
            active_holds: BTreeSet::new(),
            dependencies: BTreeSet::from([chunk_digest, d_sym]),
            hidden_reference_aliases: BTreeSet::new(),
            reachable: true,
            simulate_surviving_hidden_ref: None,
        });
        cat.insert(DeletionGraphNode {
            digest: d_west,
            class: DeletionArtifactClass::RemoteReplica,
            byte_len: fssp_chunk.len() as u64,
            custody: CustodyLevel::Replicated,
            active_holds: BTreeSet::new(),
            dependencies: BTreeSet::from([chunk_digest, d_sym]),
            hidden_reference_aliases: BTreeSet::new(),
            reachable: true,
            simulate_surviving_hidden_ref: None,
        });
        cat.insert(DeletionGraphNode {
            digest: root_digest,
            class: DeletionArtifactClass::Manifest,
            byte_len: 256,
            custody: CustodyLevel::Replicated,
            active_holds: BTreeSet::new(),
            dependencies: BTreeSet::from([chunk_digest, d_sym, d_east, d_west]),
            hidden_reference_aliases: BTreeSet::new(),
            reachable: true,
            simulate_surviving_hidden_ref: None,
        });
        cat
    };

    let del_auth = DeletionAuthorityContext::approved(
        basis_digest,
        7,
        1,
        ContentDigest::sha256(b"owner-approval:rc-t11-delete"),
    );
    let remote_peers = [(rep_east.addr, d_east), (rep_west.addr, d_west)];

    // (a) Legal hold blocks deletion cleanly before touching any replica!
    let mut held_cat = make_catalog(true);
    let held_err = coord.execute_remote_deletion_closure_over_tls13(
        &remote_peers,
        &tls_cfg,
        &mut client_entropy,
        &mut held_cat,
        &del_auth,
        TimestampNs(100_000),
    );
    assert!(
        held_err.is_err(),
        "active legal hold must block deletion closure"
    );

    // (b) If rep-west refuses remote deletion, closure MUST NOT claim UnreachabilityVerified!
    {
        let mut st = rep_west
            .backend
            .lock()
            .map_err(|_| "rep_west lock poisoned")?;
        st.refuse_delete = true;
    }
    let mut partial_cat = make_catalog(false);
    let partial_receipt = coord.execute_remote_deletion_closure_over_tls13(
        &remote_peers,
        &tls_cfg,
        &mut client_entropy,
        &mut partial_cat,
        &del_auth,
        TimestampNs(110_000),
    )?;
    assert_ne!(
        partial_receipt.state,
        DeletionClosureState::UnreachabilityVerified,
        "unverified remote replica deletion MUST NOT mark deletion closure complete!"
    );
    assert!(partial_receipt.indeterminate_digests.contains(&d_west));

    // (c) Clear refusal and verify full graph-complete deletion closure clears BOTH remote replicas!
    {
        let mut st = rep_west
            .backend
            .lock()
            .map_err(|_| "rep_west lock poisoned")?;
        st.refuse_delete = false;
    }
    let mut full_cat = make_catalog(false);
    let final_receipt = coord.execute_remote_deletion_closure_over_tls13(
        &remote_peers,
        &tls_cfg,
        &mut client_entropy,
        &mut full_cat,
        &del_auth,
        TimestampNs(120_000),
    )?;
    assert_eq!(
        final_receipt.state,
        DeletionClosureState::UnreachabilityVerified
    );
    assert_eq!(final_receipt.deleted_digests.len(), 5);
    assert!(final_receipt.indeterminate_digests.is_empty());
    assert!(final_receipt.tombstone_root_digest.is_some());

    // Confirm BOTH remote TLS 1.3 replica backends physically purged chunk, symbols, and root!
    for (label, rep) in [("rep-east", &rep_east), ("rep-west", &rep_west)] {
        let st = rep.backend.lock().map_err(|_| "replica lock poisoned")?;
        assert!(st.chunk.is_none(), "{label} chunk must be purged");
        assert!(st.symbols.is_empty(), "{label} symbols must be purged");
        assert!(st.committed_root.is_none(), "{label} root must be purged");
    }

    logger.emit(
        test_name,
        "graph_complete_remote_deletion_closure_tls13",
        "corr:rc-t11:atp:4",
        1754,
        started.elapsed().as_millis() as u64,
        0,
        &root_digest.to_string(),
        &final_receipt
            .tombstone_root_digest
            .unwrap_or(root_digest)
            .to_string(),
        "pass",
        None,
        "hold_blocked=true partial_remote_refused_complete=true final_state=UnreachabilityVerified replicas_purged=2",
    )?;

    let _ = fs::remove_dir_all(&work_dir);
    Ok(())
}

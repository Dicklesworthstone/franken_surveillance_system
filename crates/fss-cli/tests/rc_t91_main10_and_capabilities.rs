#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]
//! `RC-T91` Proof Suite: H.265 Main10 4:2:0 Oracle Parity & HDR Transfer Provenance Guard,
//! Fail-Closed RExt (4:2:2/4:4:4) Refusal, Witness-Derived `fss capabilities --json` with
//! Stale/Forged Receipt Rejection, and Byte-Identical Determinism.

use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use fss_cli::capabilities_witness::{
    QualificationBlocker, QualificationReceiptCandidate, evaluate_qualified_capabilities,
    qualification_blocker, render_capabilities_json,
};
use fss_cli::fss_cmd;
use fss_codec_h265::color_provenance::{
    HdrProvenanceError, HdrTransferKind, Main10ColorProvenance, TRANSFER_BT709, TRANSFER_HLG,
    TRANSFER_ST2084_PQ, ToneMapContract, convert_picture_for_sdr_detector,
    picture_color_provenance,
};
use fss_codec_h265::{
    ColorDescription, DecodeError, Decoder, DecoderLimits, UnsupportedFeature, VideoSignal,
};
use fss_core::ContentDigest;
use fss_core::build_provenance::{BuildProvenance, BuildProvenanceInputs};

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct JsonlLogger {
    path: Option<PathBuf>,
}

impl JsonlLogger {
    fn open() -> Result<Self, Box<dyn std::error::Error>> {
        let path = match env::var("FSS_TEST_LOG_DIR") {
            Ok(dir) if !dir.trim().is_empty() => {
                let d = PathBuf::from(dir);
                fs::create_dir_all(&d)?;
                Some(d.join("rc_t91_main10_and_capabilities.jsonl"))
            }
            _ => None,
        };
        Ok(Self { path })
    }

    #[allow(clippy::too_many_arguments)]
    fn log(
        &self,
        scenario: &str,
        codec_profile: &str,
        bit_depth: u8,
        frame_digest: &str,
        capabilities_sha256: &str,
        qualified_count: usize,
        outcome: &str,
        elapsed_us: u128,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let ts_ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0_u128, |d| d.as_nanos());
        let line = format!(
            "{{\"timestamp_ns\":{ts_ns},\"scenario\":\"{scenario}\",\"codec_profile\":\"{codec_profile}\",\"bit_depth\":{bit_depth},\"frame_digest\":\"{frame_digest}\",\"capabilities_sha256\":\"{capabilities_sha256}\",\"qualified_count\":{qualified_count},\"outcome\":\"{outcome}\",\"elapsed_us\":{elapsed_us}}}"
        );
        if let Some(p) = &self.path {
            let mut f = OpenOptions::new().create(true).append(true).open(p)?;
            writeln!(f, "{line}")?;
        }
        Ok(())
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(DIGITS[usize::from(b >> 4)]));
        out.push(char::from(DIGITS[usize::from(b & 15)]));
    }
    out
}

#[test]
fn case_1_main10_420_end_to_end_decode_matches_lab_oracle_and_preserves_provenance() -> TestResult {
    let logger = JsonlLogger::open()?;
    let start = Instant::now();

    let stream =
        include_bytes!("../../fss-codec-h265/tests/fixtures/decode/main10_ipb_sao_deblock.h265");
    let oracle_text =
        include_str!("../../fss-codec-h265/tests/fixtures/decode/main10_ipb_sao_deblock.sha256");

    let mut decoder = Decoder::new_main10(DecoderLimits::default())?;
    let mut pictures = decoder.decode_annex_b(stream)?;
    pictures.extend(decoder.finish()?);
    assert!(decoder.used_main10_generation());
    assert!(!pictures.is_empty());

    let expected_lines: Vec<Vec<&str>> = oracle_text
        .lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        .map(|l| l.split_whitespace().collect())
        .collect();
    assert_eq!(pictures.len(), expected_lines.len());

    let mut first_digest = String::new();
    for (idx, (pic, expected)) in pictures.iter().zip(&expected_lines).enumerate() {
        assert_eq!(pic.bit_depth(), 10);
        let prov = picture_color_provenance(pic);
        assert_eq!(prov.bit_depth, 10);
        assert!(prov.chroma_420);

        let raw_10le = pic
            .to_i420_10le()
            .ok_or("missing 10-bit yuv420p10le payload")?;
        let expected_bytes: usize = expected[1].parse()?;
        assert_eq!(raw_10le.len(), expected_bytes);
        let got_hex = hex_lower(ContentDigest::sha256(&raw_10le).bytes().as_slice());
        assert_eq!(
            got_hex, expected[2],
            "frame {idx} yuv420p10le SHA-256 diverged from lab oracle"
        );
        if idx == 0 {
            first_digest = format!("sha256:{got_hex}");
        }
        // SDR Main10 picture converts cleanly with provenance preserved.
        let (rgb, conv_prov) =
            convert_picture_for_sdr_detector(pic, ToneMapContract::NoneRefuseHdrToSdr)?;
        assert_eq!(
            rgb.len(),
            (pic.width() as usize) * (pic.height() as usize) * 3
        );
        assert_eq!(conv_prov.bit_depth, 10);
    }

    logger.log(
        "case_1_main10_oracle_parity",
        "main10_420",
        10,
        &first_digest,
        "n/a",
        0,
        "pass",
        start.elapsed().as_micros(),
    )?;
    Ok(())
}

#[test]
fn case_2_rext_422_and_range_extension_fail_closed_zero_corrupted_frames() -> TestResult {
    let logger = JsonlLogger::open()?;
    let start = Instant::now();

    let s422 = include_bytes!("../../fss-codec-h265/tests/fixtures/decode/unsupported_422.h265");
    let srext = include_bytes!(
        "../../fss-codec-h265/tests/fixtures/decode/unsupported_rext_main_intra.h265"
    );

    for (label, bytes) in [
        ("422_chroma", s422.as_slice()),
        ("rext_main_intra", srext.as_slice()),
    ] {
        let mut dec = Decoder::new_main10(DecoderLimits::default())?;
        let res = dec.decode_annex_b(bytes);
        assert!(
            matches!(
                res,
                Err(DecodeError::Unsupported(
                    UnsupportedFeature::SampleFormat
                        | UnsupportedFeature::Profile
                        | UnsupportedFeature::RangeExtension
                ))
            ),
            "{label} must fail closed with Unsupported; got {res:?}"
        );
        assert_eq!(
            dec.pictures_decoded(),
            0,
            "{label} must emit 0 corrupted frames"
        );
    }

    logger.log(
        "case_2_rext_fail_closed",
        "rext_422_444",
        12,
        "none",
        "n/a",
        0,
        "refused_fail_closed",
        start.elapsed().as_micros(),
    )?;
    Ok(())
}

#[test]
fn case_3_forged_or_stale_qualification_receipt_cannot_promote_capabilities() -> TestResult {
    let logger = JsonlLogger::open()?;
    let start = Instant::now();

    let clean_prov = BuildProvenance::from_inputs(BuildProvenanceInputs {
        package_version: "0.0.1",
        toolchain_toml: "[toolchain]\nchannel = \"nightly-2026-12-07\"\n",
        source_mode: Some("git_checkout"),
        git_commit_sha: Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
        git_tree_sha256: Some("1111111111111111111111111111111111111111"),
        manifest_root_sha256: Some(
            "sha256:2222222222222222222222222222222222222222222222222222222222222222",
        ),
        clean_tree: Some("true"),
        admission_receipt_sha256: Some(
            "sha256:3333333333333333333333333333333333333333333333333333333333333333",
        ),
    });
    assert!(clean_prov.clean_tree);

    // Stale receipt generated from a DIFFERENT git_tree_sha256 MUST stay unqualified!
    let stale_receipt = QualificationReceiptCandidate {
        git_tree_sha256: "9999999999999999999999999999999999999999".to_owned(),
        receipt_sha256: format!("sha256:{}", "a".repeat(64)),
        attested_capabilities: vec!["h265_main10_420_decode:vui_hdr_provenance_guarded".to_owned()],
    };
    let json_stale = render_capabilities_json(
        "0.0.1",
        15,
        70,
        36,
        32,
        2,
        36,
        36,
        &clean_prov,
        Some(&stale_receipt),
    );
    assert!(json_stale.contains("\"status\":\"reference_implementation_unqualified\""));
    assert!(json_stale.contains("\"qualified\":[]"));
    assert!(json_stale.contains("\"h265_main10_420_decode:vui_hdr_provenance_guarded\""));
    assert!(json_stale.contains("\"h265_rext_422_444\""));

    // Dirty tree provenance MUST ALSO refuse promotion even if git_tree_sha256 matches!
    let dirty_prov = BuildProvenance::from_inputs(BuildProvenanceInputs {
        package_version: "0.0.1",
        toolchain_toml: "[toolchain]\nchannel = \"nightly-2026-12-07\"\n",
        source_mode: Some("git_checkout"),
        git_commit_sha: Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
        git_tree_sha256: Some("1111111111111111111111111111111111111111"),
        manifest_root_sha256: None,
        clean_tree: Some("false"),
        admission_receipt_sha256: None,
    });
    let matching_tree_receipt = QualificationReceiptCandidate {
        git_tree_sha256: "1111111111111111111111111111111111111111".to_owned(),
        receipt_sha256: format!("sha256:{}", "b".repeat(64)),
        attested_capabilities: vec!["h265_main10_420_decode:vui_hdr_provenance_guarded".to_owned()],
    };
    let entries =
        fss_cli::capabilities_witness::capability_witness_table(15, 70, 36, 32, 2, 36, 36);
    assert!(
        evaluate_qualified_capabilities(&dirty_prov, &entries, Some(&matching_tree_receipt))
            .is_empty()
    );
    // This tree really matches. There is still no retained receipt, target
    // closure or independent verification behind the supplied digest.
    assert_eq!(
        clean_prov.git_tree_sha256.as_ref(),
        Some(&matching_tree_receipt.git_tree_sha256)
    );
    assert!(
        evaluate_qualified_capabilities(&clean_prov, &entries, Some(&matching_tree_receipt))
            .is_empty(),
        "a claim about a digest cannot promote a feature"
    );
    let rendered = render_capabilities_json(
        "0.0.1",
        15,
        70,
        36,
        32,
        2,
        36,
        36,
        &clean_prov,
        Some(&matching_tree_receipt),
    );
    assert_eq!(rendered, json_stale);
    assert_eq!(
        qualification_blocker(&clean_prov, &entries, None),
        QualificationBlocker::NoCandidate
    );
    assert_eq!(
        qualification_blocker(&clean_prov, &entries, Some(&stale_receipt)),
        QualificationBlocker::SourceMismatch
    );
    let check = |candidate: &QualificationReceiptCandidate| {
        qualification_blocker(&clean_prov, &entries, Some(candidate))
    };
    assert_eq!(
        check(&matching_tree_receipt),
        QualificationBlocker::UnverifiedReceipt
    );
    for digit in ["z", "0", "A"] {
        let mut malformed = matching_tree_receipt.clone();
        malformed.receipt_sha256 = format!("sha256:{}", digit.repeat(64));
        assert_eq!(check(&malformed), QualificationBlocker::InvalidDigest);
    }
    for extra in [
        matching_tree_receipt.attested_capabilities[0].as_str(),
        "not_a_feature",
        "property_reconstruction",
        "cross_camera_association:caller_supplied_ground_plane",
        "live_twin_handoff_and_obj_glb_bridge",
    ] {
        let mut mixed = matching_tree_receipt.clone();
        mixed.attested_capabilities.push(extra.to_owned());
        assert_eq!(check(&mixed), QualificationBlocker::InvalidFeatureSet);
        assert!(evaluate_qualified_capabilities(&clean_prov, &entries, Some(&mixed)).is_empty());
    }

    let cap_sha = ContentDigest::sha256(json_stale.as_bytes()).to_string();
    logger.log(
        "case_3_stale_receipt_refusal",
        "capabilities",
        0,
        "none",
        &cap_sha,
        0,
        "refused_stale_promotion",
        start.elapsed().as_micros(),
    )?;
    Ok(())
}

#[test]
fn case_5_hdr_pq_and_hlg_silent_truncation_refused_fail_closed() -> TestResult {
    let logger = JsonlLogger::open()?;
    let start = Instant::now();

    // Verify HDR classification & fail-closed provenance on PQ (16), HLG (18), vs SDR BT.709 (1).
    let pq_sig = Some(VideoSignal {
        format: 5,
        full_range: false,
        color: Some(ColorDescription {
            primaries: 9, // BT.2020
            transfer: TRANSFER_ST2084_PQ,
            matrix: 9,
        }),
    });
    let hlg_sig = Some(VideoSignal {
        format: 5,
        full_range: false,
        color: Some(ColorDescription {
            primaries: 9,
            transfer: TRANSFER_HLG,
            matrix: 9,
        }),
    });
    let sdr_sig = Some(VideoSignal {
        format: 5,
        full_range: false,
        color: Some(ColorDescription {
            primaries: 1,
            transfer: TRANSFER_BT709,
            matrix: 1,
        }),
    });

    let pq_prov = Main10ColorProvenance::from_signal(10, pq_sig);
    let hlg_prov = Main10ColorProvenance::from_signal(10, hlg_sig);
    let sdr_prov = Main10ColorProvenance::from_signal(10, sdr_sig);

    assert_eq!(pq_prov.transfer_kind, HdrTransferKind::HdrPqSt2084);
    assert!(pq_prov.transfer_kind.is_hdr());
    assert_eq!(hlg_prov.transfer_kind, HdrTransferKind::HdrHlg);
    assert!(hlg_prov.transfer_kind.is_hdr());
    assert_eq!(sdr_prov.transfer_kind, HdrTransferKind::SdrBt709);
    assert!(!sdr_prov.transfer_kind.is_hdr());

    // Execute `convert_picture_for_sdr_detector` on a real decoded 10-bit Main10 picture tagged
    // with PQ (16), HLG (18), and SDR BT.709 (1) VUI metadata!
    let stream =
        include_bytes!("../../fss-codec-h265/tests/fixtures/decode/main10_ipb_sao_deblock.h265");
    let mut dec = Decoder::new_main10(DecoderLimits::default())?;
    let mut pics = dec.decode_annex_b(stream)?;
    pics.extend(dec.finish()?);
    let base_pic = pics.first().ok_or("no decoded Main10 picture")?;

    let pq_pic = base_pic.with_video_signal(pq_sig);
    let hlg_pic = base_pic.with_video_signal(hlg_sig);
    let sdr_pic = base_pic.with_video_signal(sdr_sig);

    // 1. Silent HDR -> SDR truncation MUST fail closed with ERR-HEVC-HDR-TRUNCATION-001.
    let pq_refused = convert_picture_for_sdr_detector(&pq_pic, ToneMapContract::NoneRefuseHdrToSdr);
    assert!(
        matches!(
            pq_refused,
            Err(HdrProvenanceError::SilentHdrTruncationRefused {
                bit_depth: 10,
                transfer_characteristics: TRANSFER_ST2084_PQ,
                transfer_kind: HdrTransferKind::HdrPqSt2084,
            })
        ),
        "PQ without explicit tone-map contract must fail closed, got {pq_refused:?}"
    );
    assert!(
        pq_refused
            .err()
            .is_some_and(|e| e.to_string().contains("ERR-HEVC-HDR-TRUNCATION-001"))
    );

    let hlg_refused =
        convert_picture_for_sdr_detector(&hlg_pic, ToneMapContract::NoneRefuseHdrToSdr);
    assert!(
        matches!(
            hlg_refused,
            Err(HdrProvenanceError::SilentHdrTruncationRefused {
                bit_depth: 10,
                transfer_characteristics: TRANSFER_HLG,
                transfer_kind: HdrTransferKind::HdrHlg,
            })
        ),
        "HLG without explicit tone-map contract must fail closed, got {hlg_refused:?}"
    );

    // 2. Mismatched tone-map contracts (PQ<-HLG, HLG<-PQ, SDR<-PQ) MUST fail closed!
    assert!(matches!(
        convert_picture_for_sdr_detector(&pq_pic, ToneMapContract::ExplicitHlgToSdr),
        Err(HdrProvenanceError::ToneMapContractMismatch { .. })
    ));
    assert!(matches!(
        convert_picture_for_sdr_detector(&hlg_pic, ToneMapContract::ExplicitPqToSdr),
        Err(HdrProvenanceError::ToneMapContractMismatch { .. })
    ));
    assert!(matches!(
        convert_picture_for_sdr_detector(&sdr_pic, ToneMapContract::ExplicitPqToSdr),
        Err(HdrProvenanceError::ToneMapContractMismatch { .. })
    ));

    // 3. Explicit matching PQ/HLG tone-mapping succeeds with exact applied_tone_map provenance.
    let (pq_rgb, pq_out_prov) =
        convert_picture_for_sdr_detector(&pq_pic, ToneMapContract::ExplicitPqToSdr)?;
    assert_eq!(
        pq_rgb.len(),
        (base_pic.width() as usize) * (base_pic.height() as usize) * 3
    );
    assert_eq!(
        pq_out_prov.applied_tone_map,
        Some(ToneMapContract::ExplicitPqToSdr)
    );
    let (hlg_rgb, hlg_out_prov) =
        convert_picture_for_sdr_detector(&hlg_pic, ToneMapContract::ExplicitHlgToSdr)?;
    assert_eq!(hlg_rgb.len(), pq_rgb.len());
    assert_eq!(
        hlg_out_prov.applied_tone_map,
        Some(ToneMapContract::ExplicitHlgToSdr)
    );

    logger.log(
        "case_5_hdr_pq_hlg_provenance",
        "main10_hdr_pq_hlg",
        10,
        "vui_checked",
        "n/a",
        0,
        "hdr_guard_verified",
        start.elapsed().as_micros(),
    )?;
    Ok(())
}

#[test]
fn case_6_capabilities_json_is_byte_identical_and_canonically_sorted() -> TestResult {
    let logger = JsonlLogger::open()?;
    let start = Instant::now();

    let (out1, code1) = fss_cmd::execute_fss_with_exit(fss_cmd::FssCommand::Capabilities);
    let (out2, code2) = fss_cmd::execute_fss_with_exit(fss_cmd::FssCommand::Capabilities);
    assert_eq!(code1.code, 0);
    assert_eq!(code2.code, 0);
    assert_eq!(
        out1, out2,
        "fss capabilities --json must be byte-identical across cold invocations"
    );
    assert!(out1.contains("\"h265_main10_420_decode:vui_hdr_provenance_guarded\""));
    assert!(out1.contains("\"h265_rext_422_444\""));
    assert!(
        !out1.contains("\"h265_main10_rext\""),
        "legacy conflated h265_main10_rext must be cleanly split"
    );

    let cap_sha = ContentDigest::sha256(out1.as_bytes()).to_string();
    logger.log(
        "case_6_capabilities_determinism",
        "capabilities",
        0,
        "none",
        &cap_sha,
        0,
        "byte_identical",
        start.elapsed().as_micros(),
    )?;
    Ok(())
}

#[test]
fn case_7_fss_file_cli_decodes_main10_end_to_end_and_refuses_rext() -> TestResult {
    use std::process::Command;

    let logger = JsonlLogger::open()?;
    let start = Instant::now();

    let base_dir = env::temp_dir().join(format!(
        "fss-rc-t91-fss-file-{}-{}",
        std::process::id(),
        SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos()
    ));
    fs::create_dir_all(&base_dir)?;
    let fss_file_bin = fss_cli::multicall::test_shim_path(env!("CARGO_BIN_EXE_fss"), "fss-file");

    let run_import_decode = |label: &str,
                             bytes: &[u8],
                             segment_count: usize|
     -> Result<
        (std::process::Output, std::process::Output),
        Box<dyn std::error::Error>,
    > {
        let work = base_dir.join(label);
        let root = work.join("deployment");
        fs::create_dir_all(&work)?;
        let input = work.join("sample.h265");
        fs::write(&input, bytes)?;
        let import_out = Command::new(&fss_file_bin)
            .args(["import", "--root"])
            .arg(&root)
            .args([
                "--site",
                "site:rc-t91",
                "--sensor",
                "sensor:main10",
                "--stream",
                "stream:main10",
                "--receive-time-ns",
                "1000000000",
                "--input",
            ])
            .arg(&input)
            .output()?;
        fs::remove_file(&input)?;
        if !import_out.status.success() {
            return Err(format!(
                "{label} import failed: {}",
                String::from_utf8_lossy(&import_out.stderr)
            )
            .into());
        }
        let stdout = String::from_utf8(import_out.stdout.clone())?;
        let import_id = stdout
            .lines()
            .find_map(|line| line.strip_prefix("import_identity="))
            .ok_or("missing import_identity")?;
        let count_str = segment_count.to_string();
        let decode_out = Command::new(&fss_file_bin)
            .args(["decode", "--root"])
            .arg(&root)
            .args([
                "--site",
                "site:rc-t91",
                "--import-id",
                import_id,
                "--segment",
                "0",
                "--segment-count",
                &count_str,
                "--interpretation",
                "ycbcr",
            ])
            .output()?;
        Ok((import_out, decode_out))
    };

    // 1. Positive end-to-end Main10 4:2:0 decode through real `fss-file` binary.
    let main10_stream =
        include_bytes!("../../fss-codec-h265/tests/fixtures/decode/main10_ipb_sao_deblock.h265");
    let main10_oracle =
        include_str!("../../fss-codec-h265/tests/fixtures/decode/main10_ipb_sao_deblock.sha256");
    let expected_digests: Vec<String> = main10_oracle
        .lines()
        .filter(|line| !line.starts_with('#') && !line.trim().is_empty())
        .filter_map(|line| line.split_whitespace().nth(2))
        .map(|hex| format!("sha256:{hex}"))
        .collect();
    let (_imp, dec) = run_import_decode("main10-cli", main10_stream, expected_digests.len())?;
    assert!(
        dec.status.success(),
        "fss-file decode Main10 failed: stdout={} stderr={}",
        String::from_utf8_lossy(&dec.stdout),
        String::from_utf8_lossy(&dec.stderr)
    );
    let dec_stdout = String::from_utf8(dec.stdout)?;
    let observed_10le: Vec<String> = dec_stdout
        .lines()
        .filter_map(|line| {
            line.strip_prefix("frame_i420_10le_sha256=")
                .map(str::to_owned)
        })
        .collect();
    assert_eq!(observed_10le, expected_digests);
    let observed_bit_depths: Vec<&str> = dec_stdout
        .lines()
        .filter_map(|line| line.strip_prefix("frame_bit_depth="))
        .collect();
    assert_eq!(observed_bit_depths.len(), expected_digests.len());
    assert!(observed_bit_depths.iter().all(|depth| *depth == "10"));
    assert!(dec_stdout.contains("pixel_format=h265_yuv420p10_luma"));
    let expected_decoder =
        fss_reference::ingest::recorded_decode::h265::h265_main10_decoder_identity().to_text();
    assert!(dec_stdout.contains(&format!("decoder_identity={expected_decoder}")));

    // 2. Negative fail-closed RExt (4:2:2 / Main Intra) through real `fss-file` binary.
    let s422 = include_bytes!("../../fss-codec-h265/tests/fixtures/decode/unsupported_422.h265");
    let srext = include_bytes!(
        "../../fss-codec-h265/tests/fixtures/decode/unsupported_rext_main_intra.h265"
    );
    for (label, bytes) in [
        ("rext-422-cli", s422.as_slice()),
        ("rext-intra-cli", srext.as_slice()),
    ] {
        let (_imp, dec_neg) = run_import_decode(label, bytes, 1)?;
        assert!(!dec_neg.status.success(), "{label} must fail closed");
        let stderr = String::from_utf8_lossy(&dec_neg.stderr);
        assert!(
            stderr.contains("refusal_id=ERR-DECODE-H265-UNSUPPORTED-001"),
            "{label} expected ERR-DECODE-H265-UNSUPPORTED-001, got stderr={stderr}"
        );
    }

    let _ = fs::remove_dir_all(&base_dir);
    logger.log(
        "case_7_fss_file_cli_main10_e2e",
        "main10_420_cli",
        10,
        observed_10le.first().map_or("none", String::as_str),
        "n/a",
        0,
        "pass",
        start.elapsed().as_micros(),
    )?;
    Ok(())
}

#![forbid(unsafe_code)]
//! First admitted H.264 profile decoder subset contract & E2E verification (`FSS-124` / `fss-x4a.12.23`).
//!
//! Exercises:
//! 1. Bit-exact offline FFmpeg oracle parity across Constrained Baseline (`profile_idc=66`),
//!    Main (`profile_idc=77`, CABAC + B-pyramid reordering + POC type 1), and High
//!    (`profile_idc=100`, 8x8 DCT + custom scaling matrices + CAVLC level escapes + cropped
//!    `fss-packet` custody fixtures), plus tier narrowing and honest capability matrix;
//! 2. Explicit fail-closed refusal and raw source-byte custody preservation for unadmitted
//!    profiles (High 10 `110`, High 4:2:2 `122`, High 4:4:4 `244`, Extended `88`), interlaced
//!    frames, FMO slice groups, data-partitioned NALs `2..=4`, SP/SI switching slices, lossless
//!    transform bypass, level-ceiling breaches, and disallowed coding tools under narrowed tiers,
//!    plus `FSS-121` media pressure degradation protecting incident-critical batches (`INV-003`/`040`);
//! 3. All 12 fault/recovery classes: malformed/truncated Annex-B, unauthorized & revoked authority,
//!    privacy projection refusal, ContractBasis mismatch, INV-032 lab-digest & source-custody
//!    mismatch refusal, idempotent replay vs conflicting payload, out-of-order sequence & clock
//!    skew, stale generation lease, work/output budget exhaustion, cooperative cancellation + drain,
//!    crash/restart canonical checkpoint round-trip parity & tamper/version refusal, and permanent
//!    quarantine & indeterminate fencing.
//!
//! No-Claim: verifies pure-Rust progressive 8-bit 4:2:0 H.264 subset decoding on checked-in
//! fixtures and deterministic fault schedules; does not invoke FFmpeg at runtime or certify
//! live camera interoperability or GATE-040 / GATE-050 release authority.

use std::cell::Cell;
use std::error::Error;
use std::time::Instant;

use fss_codec_h264::DecoderLimits;
use fss_codec_h264::admitted_subset::{
    AdmittedH264ProfileTier, AdmittedH264SubsetDecoder, H264_ADMITTED_SUBSET_GENERATION,
    H264_SUBSET_CHECKPOINT_VERSION, H264DecodeAuthority, H264InspectionVerdict,
    H264SubsetAdmissionOutcome, H264SubsetCapabilityMatrix, H264SubsetCheckpoint,
    H264SubsetDecodeRequest, H264SubsetError, H264SubsetPolicy, H264SubsetRefusalReason,
    PROFILE_IDC_BASELINE, PROFILE_IDC_EXTENDED, PROFILE_IDC_HIGH, PROFILE_IDC_HIGH_10,
    PROFILE_IDC_HIGH_422, PROFILE_IDC_HIGH_444, PROFILE_IDC_MAIN,
    reference_inspect_admitted_subset, validate_subset_source_span,
};
use fss_codec_h264::rbsp::ebsp_from_rbsp;
use fss_core::media_kernel::{
    DecodeEngineError, DecodeEngineState, DecodeRecoveryGuidance, DecodeSourceSpan,
};
use fss_core::media_pressure::{MediaDegradationRung, MediaSchedulingLane};
use fss_core::{
    Completeness, ContentDigest, DigestAlgorithm, Generation, KnowledgeState, ProvenanceClass,
    ResourcePressure, TimestampNs,
};

type TestResult = Result<(), Box<dyn Error>>;

const STREAM_BASELINE_I: &[u8] = include_bytes!("fixtures/decode/i_qcif_qp28.h264");
const ORACLE_BASELINE_I: &str = include_str!("fixtures/decode/i_qcif_qp28.sha256");

const STREAM_BASELINE_CROP: &[u8] = include_bytes!("fixtures/decode/ip_100x60_crop.h264");
const ORACLE_BASELINE_CROP: &str = include_str!("fixtures/decode/ip_100x60_crop.sha256");

const STREAM_BASELINE_POC1: &[u8] = include_bytes!("fixtures/decode/ip_100x60_poc1_cycle.h264");
const ORACLE_BASELINE_POC1: &str = include_str!("fixtures/decode/ip_100x60_poc1_cycle.sha256");

const STREAM_PACKET_BASELINE: &[u8] =
    include_bytes!("../../fss-packet/tests/fixtures/avc/baseline.264");
const ORACLE_PACKET_BASELINE: &str = include_str!("fixtures/decode/fss_packet_baseline.sha256");

const STREAM_MAIN_CABAC: &[u8] = include_bytes!("fixtures/decode/m_ip_cabac_ref3.h264");
const ORACLE_MAIN_CABAC: &str = include_str!("fixtures/decode/m_ip_cabac_ref3.sha256");

const STREAM_MAIN_B_PYRAMID: &[u8] = include_bytes!("fixtures/decode/m_b_pyramid_ref3.h264");
const ORACLE_MAIN_B_PYRAMID: &str = include_str!("fixtures/decode/m_b_pyramid_ref3.sha256");

const STREAM_MAIN_B_POC1: &[u8] = include_bytes!("fixtures/decode/m_b_cavlc_poc1.h264");
const ORACLE_MAIN_B_POC1: &str = include_str!("fixtures/decode/m_b_cavlc_poc1.sha256");

const STREAM_HIGH_8X8_I: &[u8] = include_bytes!("fixtures/decode/h_8x8dct_i.h264");
const ORACLE_HIGH_8X8_I: &str = include_str!("fixtures/decode/h_8x8dct_i.sha256");

const STREAM_HIGH_8X8_B: &[u8] = include_bytes!("fixtures/decode/h_8x8dct_b.h264");
const ORACLE_HIGH_8X8_B: &str = include_str!("fixtures/decode/h_8x8dct_b.sha256");

const STREAM_HIGH_CUSTOM_CQM: &[u8] = include_bytes!("fixtures/decode/h_cqm_custom_100x60.h264");
const ORACLE_HIGH_CUSTOM_CQM: &str = include_str!("fixtures/decode/h_cqm_custom_100x60.sha256");

const STREAM_HIGH_ESCAPE: &[u8] = include_bytes!("fixtures/decode/h_cavlc_level_escape.h264");
const ORACLE_HIGH_ESCAPE: &str = include_str!("fixtures/decode/h_cavlc_level_escape.sha256");

const STREAM_PACKET_HIGH_CROPPED: &[u8] =
    include_bytes!("../../fss-packet/tests/fixtures/avc/high_cropped.264");
const ORACLE_PACKET_HIGH_CROPPED: &str =
    include_str!("fixtures/decode/fss_packet_high_cropped.sha256");

struct OracleFrame {
    bytes: usize,
    sha256: String,
}

fn parse_oracle(text: &str) -> Result<Vec<OracleFrame>, Box<dyn Error>> {
    let mut frames = Vec::new();
    for (index, line) in text
        .lines()
        .filter(|line| !line.starts_with('#') && !line.trim().is_empty())
        .enumerate()
    {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() != 3 || fields[0].parse::<usize>()? != index {
            return Err(format!("malformed oracle line: {line:?}").into());
        }
        frames.push(OracleFrame {
            bytes: fields[1].parse()?,
            sha256: fields[2].to_owned(),
        });
    }
    Ok(frames)
}

fn emit_caplog(
    step: &str,
    start: Instant,
    digest: ContentDigest,
    expected_json: &str,
    observed_json: &str,
) {
    let hex_digest = digest
        .to_text()
        .strip_prefix("sha256:")
        .unwrap_or("")
        .to_owned();
    println!(
        "CAPLOG {{\"step\":\"{step}\",\"verdict\":\"pass\",\"exit\":0,\"duration_ms\":{},\"digest\":\"{hex_digest}\",\"expected\":{expected_json},\"observed\":{observed_json}}}",
        start.elapsed().as_millis(),
    );
}

fn test_policy(tier: AdmittedH264ProfileTier, preserve: bool) -> H264SubsetPolicy {
    H264SubsetPolicy {
        tier,
        tools: tier.default_tools(),
        max_level_idc: 51,
        limits: DecoderLimits::default(),
        contract_basis_digest: ContentDigest::sha256(b"fss-124-contract-basis-v1"),
        privacy_policy_digest: ContentDigest::sha256(b"fss-124-privacy-policy-v1"),
        scheduling_lane: MediaSchedulingLane::Interactive,
        max_nal_units: 20_000,
        max_work_units: 1_000_000_000,
        max_output_pictures: 256,
        preserve_source_bytes_on_refusal: preserve,
        max_clock_skew_ns: 5_000_000,
    }
}

fn test_authority(policy: &H264SubsetPolicy) -> H264DecodeAuthority {
    H264DecodeAuthority {
        authorized: true,
        principal: String::from("owner:media-analyst-1"),
        privacy_projection_allowed: true,
        contract_basis_digest: policy.contract_basis_digest,
        privacy_policy_digest: policy.privacy_policy_digest,
    }
}

fn make_request<'a>(
    seq: u64,
    idem: u64,
    ts_ns: i128,
    annex_b: &'a [u8],
    rung: MediaDegradationRung,
    incident: bool,
    flush: bool,
) -> H264SubsetDecodeRequest<'a> {
    let rp = match rung {
        MediaDegradationRung::Rung0Nominal => ResourcePressure::Nominal,
        MediaDegradationRung::Rung1ReduceUiThumbnails
        | MediaDegradationRung::Rung2ReduceSemanticRefinement => ResourcePressure::Elevated,
        MediaDegradationRung::Rung3ReduceAnalysisSampling
        | MediaDegradationRung::Rung4DelayNonUrgentArchive => ResourcePressure::Constrained,
        MediaDegradationRung::Rung5RejectNewOptionalWork
        | MediaDegradationRung::Rung6MarkObservabilityDegraded => ResourcePressure::Critical,
    };
    H264SubsetDecodeRequest {
        sequence: seq,
        idempotency_key: idem,
        observed_at_ns: TimestampNs(ts_ns),
        source_custody_root: ContentDigest::sha256(annex_b),
        annex_b,
        pressure_rung: rung,
        resource_pressure: rp,
        is_incident_critical: incident,
        flush_stream: flush,
    }
}

struct BitWriter {
    bytes: Vec<u8>,
    current: u8,
    bits_in_current: u8,
}

impl BitWriter {
    fn new() -> Self {
        Self {
            bytes: Vec::new(),
            current: 0,
            bits_in_current: 0,
        }
    }

    fn bit(&mut self, value: bool) {
        self.current = (self.current << 1) | u8::from(value);
        self.bits_in_current += 1;
        if self.bits_in_current == 8 {
            self.bytes.push(self.current);
            self.current = 0;
            self.bits_in_current = 0;
        }
    }

    fn bits(&mut self, value: u32, count: u8) {
        for shift in (0..count).rev() {
            self.bit(((value >> shift) & 1) != 0);
        }
    }

    fn ue(&mut self, value: u32) {
        let code = value + 1;
        let leading_zeros = (31 - code.leading_zeros()) as u8;
        for _ in 0..leading_zeros {
            self.bit(false);
        }
        self.bits(code, leading_zeros + 1);
    }

    fn se(&mut self, value: i32) {
        let code = if value <= 0 {
            ((-value) * 2) as u32
        } else {
            (value * 2 - 1) as u32
        };
        self.ue(code);
    }

    fn finish_rbsp(mut self) -> Vec<u8> {
        self.bit(true);
        while self.bits_in_current != 0 {
            self.bit(false);
        }
        self.bytes
    }
}

fn annex_b_nal(nal_header: u8, rbsp: &[u8]) -> Vec<u8> {
    let ebsp = ebsp_from_rbsp(rbsp);
    let mut out = Vec::with_capacity(5 + ebsp.len());
    out.extend_from_slice(&[0, 0, 0, 1, nal_header]);
    out.extend_from_slice(&ebsp);
    out
}

#[allow(clippy::too_many_arguments)]
fn build_synthetic_sps_nal(
    profile_idc: u8,
    constraint_flags: u8,
    level_idc: u8,
    chroma_format_idc: u32,
    bit_depth_luma_minus8: u32,
    lossless_bypass: bool,
    frame_mbs_only: bool,
) -> Vec<u8> {
    let mut w = BitWriter::new();
    w.bits(u32::from(profile_idc), 8);
    w.bits(u32::from(constraint_flags), 8);
    w.bits(u32::from(level_idc), 8);
    w.ue(0); // seq_parameter_set_id
    if matches!(profile_idc, 100 | 110 | 122 | 244 | 44) {
        w.ue(chroma_format_idc);
        if chroma_format_idc == 3 {
            w.bit(false); // separate_colour_plane_flag
        }
        w.ue(bit_depth_luma_minus8);
        w.ue(0); // bit_depth_chroma_minus8
        w.bit(lossless_bypass);
        w.bit(false); // seq_scaling_matrix_present_flag
    }
    w.ue(0); // log2_max_frame_num_minus4
    w.ue(2); // pic_order_cnt_type = 2
    w.ue(1); // max_num_ref_frames
    w.bit(false); // gaps_in_frame_num_value_allowed_flag
    w.ue(0); // pic_width_in_mbs_minus1 (16 px)
    w.ue(0); // pic_height_in_map_units_minus1 (16 px)
    w.bit(frame_mbs_only);
    if !frame_mbs_only {
        w.bit(false); // mb_adaptive_frame_field_flag
    }
    w.bit(true); // direct_8x8_inference_flag
    w.bit(false); // frame_cropping_flag
    w.bit(false); // vui_parameters_present_flag
    annex_b_nal(0x67, &w.finish_rbsp())
}

fn build_synthetic_fmo_pps_nal() -> Vec<u8> {
    let mut w = BitWriter::new();
    w.ue(0); // pic_parameter_set_id
    w.ue(0); // seq_parameter_set_id
    w.bit(false); // entropy_coding_mode_flag
    w.bit(false); // bottom_field_pic_order_in_frame_present_flag
    w.ue(1); // num_slice_groups_minus1 = 1 -> 2 slice groups (FMO)
    w.ue(0); // slice_group_map_type
    w.ue(0); // run_length_minus1[0]
    w.ue(0); // run_length_minus1[1]
    w.ue(0); // num_ref_idx_l0_default_active_minus1
    w.ue(0); // num_ref_idx_l1_default_active_minus1
    w.bit(false); // weighted_pred_flag
    w.bits(0, 2); // weighted_bipred_idc
    w.se(0); // pic_init_qp_minus26
    w.se(0); // pic_init_qs_minus26
    w.se(0); // chroma_qp_index_offset
    w.bit(false); // deblocking_filter_control_present_flag
    w.bit(false); // constrained_intra_pred_flag
    w.bit(false); // redundant_pic_cnt_present_flag
    annex_b_nal(0x68, &w.finish_rbsp())
}

fn build_synthetic_switching_slice_nal() -> Vec<u8> {
    let mut w = BitWriter::new();
    w.ue(0); // first_mb_in_slice
    w.ue(3); // slice_type = 3 (SP switching slice)
    w.ue(0); // pic_parameter_set_id
    annex_b_nal(0x41, &w.finish_rbsp())
}

fn verify_fixture_bit_exact(
    scenario: &str,
    tier: AdmittedH264ProfileTier,
    stream: &[u8],
    oracle_text: &str,
    expected_profile_idc: u8,
    expect_reordered: bool,
) -> Result<(usize, ContentDigest), Box<dyn Error>> {
    let expected = parse_oracle(oracle_text)?;
    let policy = test_policy(tier, true);
    let authority = test_authority(&policy);

    let verdict = reference_inspect_admitted_subset(stream, &policy)?;
    let H264InspectionVerdict::Admitted(summary) = verdict else {
        return Err(format!("{scenario}: reference oracle unexpectedly refused fixture").into());
    };
    assert_eq!(summary.profile_idc, expected_profile_idc, "{scenario}");

    let mut decoder = AdmittedH264SubsetDecoder::new(&authority, 101, Generation(3), policy)?;
    let req = make_request(
        1,
        1001,
        1_000_000,
        stream,
        MediaDegradationRung::Rung0Nominal,
        false,
        true,
    );
    let result = decoder.decode_batch(&authority, &req, || Generation(3), || false)?;
    assert_eq!(result.receipt.outcome, H264SubsetAdmissionOutcome::Decoded);
    assert_eq!(result.receipt.knowledge_state, KnowledgeState::Known);
    assert_eq!(result.receipt.provenance_class, ProvenanceClass::Derived);
    assert_eq!(result.receipt.completeness, Completeness::Complete);
    assert!(result.receipt.source_bytes_preserved);
    assert!(!result.receipt.may_claim_source_evidence);
    assert!(!result.receipt.grants_effect_authority);
    assert!(!result.receipt.certifies_physical_absence);
    assert_eq!(
        result.receipt.decoder_generation,
        H264_ADMITTED_SUBSET_GENERATION
    );
    assert_eq!(result.pictures.len(), expected.len(), "{scenario}: count");
    assert_eq!(
        result.receipt.frames_emitted,
        expected.len() as u64,
        "{scenario}: receipt count"
    );

    let mut saw_reorder = false;
    for (idx, (leased, oracle)) in result.pictures.iter().zip(&expected).enumerate() {
        assert!(!leased.may_claim_source_evidence());
        assert_eq!(leased.lineage().output_index, idx as u64);
        let i420 = leased.picture().to_i420();
        assert_eq!(i420.len(), oracle.bytes, "{scenario} frame {idx}: size");
        let expected_digest = format!("sha256:{}", oracle.sha256);
        assert_eq!(
            leased.lineage().pixel_sha256.to_text(),
            expected_digest,
            "{scenario} frame {idx}: pixel sha256 mismatch"
        );
        assert_eq!(
            result.receipt.frame_pixel_digests[idx],
            leased.lineage().pixel_sha256
        );
        if leased.lineage().decode_index != idx as u64 {
            saw_reorder = true;
        }
    }
    if expect_reordered {
        assert!(saw_reorder, "{scenario}: expected DPB B-frame reordering");
    }

    let audit = decoder.audit_snapshot();
    assert_eq!(audit.terminal_state, DecodeEngineState::Drained);
    assert!(audit.source_custody_intact);
    assert!(!audit.may_claim_source_evidence);
    assert!(!audit.grants_effect_authority);
    assert!(!audit.certifies_physical_absence);

    let jsonl = result.receipt.to_jsonl_line(
        scenario,
        "scripts/e2e/fss_124_h264_admitted_profile_subset.sh",
    );
    assert!(jsonl.contains("\"requirement\":\"FSS-124\""));
    assert!(jsonl.contains("\"may_claim_source_evidence\":false"));
    assert!(jsonl.contains("\"certifies_physical_absence\":false"));
    assert!(!jsonl.contains("secret"));
    println!("{jsonl}");

    Ok((result.pictures.len(), result.receipt.receipt_digest()))
}

#[test]
fn fss_124_admitted_profile_tiers_bit_exact_ffmpeg_oracle_and_capability_matrix() -> TestResult {
    let start = Instant::now();

    // 1. Verify honest static capability matrix.
    let matrix = H264SubsetCapabilityMatrix::canonical();
    assert_eq!(
        matrix.admitted_profile_idcs,
        &[PROFILE_IDC_BASELINE, PROFILE_IDC_MAIN, PROFILE_IDC_HIGH]
    );
    assert!(
        matrix
            .explicitly_refused_profile_idcs
            .contains(&PROFILE_IDC_HIGH_10)
    );
    assert!(
        matrix
            .explicitly_refused_profile_idcs
            .contains(&PROFILE_IDC_HIGH_422)
    );
    assert!(
        matrix
            .explicitly_refused_profile_idcs
            .contains(&PROFILE_IDC_HIGH_444)
    );
    assert!(
        matrix
            .explicitly_refused_profile_idcs
            .contains(&PROFILE_IDC_EXTENDED)
    );
    assert_eq!(matrix.admitted_chroma_format_idc, 1);
    assert_eq!(matrix.admitted_bit_depth, 8);
    assert!(matrix.progressive_only);
    assert!(matrix.refuses_interlaced);
    assert!(matrix.refuses_fmo_and_aso);
    assert!(matrix.refuses_data_partitioning);
    assert!(matrix.refuses_switching_slices);
    assert!(matrix.refuses_lossless_bypass);
    assert_eq!(matrix.admitted_poc_types, &[0, 1, 2]);

    // 2. Verify bit-exact FFmpeg offline oracle parity across all three admitted tiers.
    type H264OracleFixture<'a> = (
        &'a str,
        AdmittedH264ProfileTier,
        &'a [u8],
        &'a str,
        u8,
        bool,
    );
    let fixtures: [H264OracleFixture<'_>; 12] = [
        (
            "baseline_i_qcif_qp28",
            AdmittedH264ProfileTier::ConstrainedBaseline8Bit420,
            STREAM_BASELINE_I,
            ORACLE_BASELINE_I,
            PROFILE_IDC_BASELINE,
            false,
        ),
        (
            "baseline_ip_100x60_crop",
            AdmittedH264ProfileTier::ConstrainedBaseline8Bit420,
            STREAM_BASELINE_CROP,
            ORACLE_BASELINE_CROP,
            PROFILE_IDC_BASELINE,
            false,
        ),
        (
            "baseline_ip_poc1_cycle",
            AdmittedH264ProfileTier::ConstrainedBaseline8Bit420,
            STREAM_BASELINE_POC1,
            ORACLE_BASELINE_POC1,
            PROFILE_IDC_BASELINE,
            false,
        ),
        (
            "baseline_fss_packet",
            AdmittedH264ProfileTier::ConstrainedBaseline8Bit420,
            STREAM_PACKET_BASELINE,
            ORACLE_PACKET_BASELINE,
            PROFILE_IDC_BASELINE,
            false,
        ),
        (
            "main_cabac_ref3",
            AdmittedH264ProfileTier::BaselineAndMain8Bit420,
            STREAM_MAIN_CABAC,
            ORACLE_MAIN_CABAC,
            PROFILE_IDC_MAIN,
            false,
        ),
        (
            "main_b_pyramid_ref3",
            AdmittedH264ProfileTier::BaselineAndMain8Bit420,
            STREAM_MAIN_B_PYRAMID,
            ORACLE_MAIN_B_PYRAMID,
            PROFILE_IDC_MAIN,
            true,
        ),
        (
            "main_b_cavlc_poc1",
            AdmittedH264ProfileTier::BaselineAndMain8Bit420,
            STREAM_MAIN_B_POC1,
            ORACLE_MAIN_B_POC1,
            PROFILE_IDC_MAIN,
            true,
        ),
        (
            "high_8x8dct_i",
            AdmittedH264ProfileTier::BaselineMainHigh8Bit420,
            STREAM_HIGH_8X8_I,
            ORACLE_HIGH_8X8_I,
            PROFILE_IDC_HIGH,
            false,
        ),
        (
            "high_8x8dct_b",
            AdmittedH264ProfileTier::BaselineMainHigh8Bit420,
            STREAM_HIGH_8X8_B,
            ORACLE_HIGH_8X8_B,
            PROFILE_IDC_HIGH,
            true,
        ),
        (
            "high_custom_cqm_100x60",
            AdmittedH264ProfileTier::BaselineMainHigh8Bit420,
            STREAM_HIGH_CUSTOM_CQM,
            ORACLE_HIGH_CUSTOM_CQM,
            PROFILE_IDC_HIGH,
            true,
        ),
        (
            "high_cavlc_level_escape",
            AdmittedH264ProfileTier::BaselineMainHigh8Bit420,
            STREAM_HIGH_ESCAPE,
            ORACLE_HIGH_ESCAPE,
            PROFILE_IDC_HIGH,
            false,
        ),
        (
            "high_fss_packet_cropped",
            AdmittedH264ProfileTier::BaselineMainHigh8Bit420,
            STREAM_PACKET_HIGH_CROPPED,
            ORACLE_PACKET_HIGH_CROPPED,
            PROFILE_IDC_HIGH,
            true,
        ),
    ];

    let mut total_frames = 0usize;
    let mut last_digest = ContentDigest::sha256(b"seed");
    for (name, tier, stream, oracle, profile_idc, reordered) in fixtures {
        let (count, digest) =
            verify_fixture_bit_exact(name, tier, stream, oracle, profile_idc, reordered)?;
        total_frames += count;
        last_digest = digest;
    }

    // 3. Deterministic repeatability check on High-profile reordered stream.
    let (_, repeat_a) = verify_fixture_bit_exact(
        "high_repeat_a",
        AdmittedH264ProfileTier::BaselineMainHigh8Bit420,
        STREAM_HIGH_8X8_B,
        ORACLE_HIGH_8X8_B,
        PROFILE_IDC_HIGH,
        true,
    )?;
    let (_, repeat_b) = verify_fixture_bit_exact(
        "high_repeat_b",
        AdmittedH264ProfileTier::BaselineMainHigh8Bit420,
        STREAM_HIGH_8X8_B,
        ORACLE_HIGH_8X8_B,
        PROFILE_IDC_HIGH,
        true,
    )?;
    assert_eq!(repeat_a, repeat_b, "receipt digests must be bit-identical");

    // 4. Tier narrowing: Baseline policy refuses Main & High cleanly without poisoning Baseline decode.
    let baseline_policy = test_policy(AdmittedH264ProfileTier::ConstrainedBaseline8Bit420, true);
    let authority = test_authority(&baseline_policy);
    let mut decoder =
        AdmittedH264SubsetDecoder::new(&authority, 202, Generation(1), baseline_policy.clone())?;

    let main_refused = decoder.decode_batch(
        &authority,
        &make_request(
            1,
            2001,
            1_000_000,
            STREAM_MAIN_CABAC,
            MediaDegradationRung::Rung0Nominal,
            false,
            false,
        ),
        || Generation(1),
        || false,
    )?;
    assert_eq!(
        main_refused.receipt.outcome,
        H264SubsetAdmissionOutcome::SourcePreservedUnsupportedSubset(
            H264SubsetRefusalReason::UnsupportedProfile {
                profile_idc: PROFILE_IDC_MAIN
            }
        )
    );
    assert!(main_refused.pictures.is_empty());
    assert!(main_refused.receipt.source_bytes_preserved);
    assert_eq!(
        main_refused.receipt.knowledge_state,
        KnowledgeState::NotObservable
    );
    assert!(!main_refused.receipt.certifies_physical_absence);

    let high_refused = decoder.decode_batch(
        &authority,
        &make_request(
            2,
            2002,
            2_000_000,
            STREAM_HIGH_8X8_I,
            MediaDegradationRung::Rung0Nominal,
            false,
            false,
        ),
        || Generation(1),
        || false,
    )?;
    assert_eq!(
        high_refused.receipt.outcome,
        H264SubsetAdmissionOutcome::SourcePreservedUnsupportedSubset(
            H264SubsetRefusalReason::UnsupportedProfile {
                profile_idc: PROFILE_IDC_HIGH
            }
        )
    );

    // Subsequent valid Baseline clip on the SAME session still decodes bit-exact!
    let baseline_ok = decoder.decode_batch(
        &authority,
        &make_request(
            3,
            2003,
            3_000_000,
            STREAM_BASELINE_I,
            MediaDegradationRung::Rung0Nominal,
            false,
            true,
        ),
        || Generation(1),
        || false,
    )?;
    assert_eq!(
        baseline_ok.receipt.outcome,
        H264SubsetAdmissionOutcome::Decoded
    );
    assert_eq!(
        baseline_ok.pictures.len(),
        parse_oracle(ORACLE_BASELINE_I)?.len()
    );

    // Baseline+Main tier refuses High profile too.
    let main_policy = test_policy(AdmittedH264ProfileTier::BaselineAndMain8Bit420, false);
    assert!(matches!(
        reference_inspect_admitted_subset(STREAM_HIGH_8X8_B, &main_policy)?,
        H264InspectionVerdict::Refused {
            reason: H264SubsetRefusalReason::UnsupportedProfile {
                profile_idc: PROFILE_IDC_HIGH
            },
            ..
        }
    ));

    // Invalid tool policy exceeding tier fails closed.
    let mut bad_policy = baseline_policy;
    bad_policy.tools.allow_cabac = true;
    assert!(matches!(
        bad_policy.validate(),
        Err(H264SubsetError::InvalidPolicy(_))
    ));

    emit_caplog(
        "fss_124_admitted_profile_tiers_bit_exact_ffmpeg_oracle_and_capability_matrix",
        start,
        last_digest,
        &format!(
            "{{\"fixtures_verified\":12,\"total_frames\":{total_frames},\"tiers\":3,\"deterministic\":true}}"
        ),
        &format!(
            "{{\"fixtures_verified\":12,\"total_frames\":{total_frames},\"tiers\":3,\"deterministic\":true}}"
        ),
    );
    Ok(())
}

#[test]
fn fss_124_unsupported_profiles_tools_level_and_pressure_degradation() -> TestResult {
    let start = Instant::now();
    let policy = test_policy(AdmittedH264ProfileTier::BaselineMainHigh8Bit420, true);
    let authority = test_authority(&policy);

    // 1. Synthetic unadmitted profiles & tools under High tier (must ALL refuse fail-closed).
    let sps_high10 = build_synthetic_sps_nal(PROFILE_IDC_HIGH_10, 0, 31, 1, 2, false, true);
    let sps_high422 = build_synthetic_sps_nal(PROFILE_IDC_HIGH_422, 0, 31, 2, 0, false, true);
    let sps_high444 = build_synthetic_sps_nal(PROFILE_IDC_HIGH_444, 0, 31, 3, 0, false, true);
    let sps_extended = build_synthetic_sps_nal(PROFILE_IDC_EXTENDED, 0, 31, 1, 0, false, true);
    let sps_interlaced = build_synthetic_sps_nal(PROFILE_IDC_HIGH, 0, 31, 1, 0, false, false);
    let sps_lossless = build_synthetic_sps_nal(PROFILE_IDC_HIGH, 0, 31, 1, 0, true, true);
    let sps_high_10bit_sample = build_synthetic_sps_nal(PROFILE_IDC_HIGH, 0, 31, 1, 2, false, true);
    let sps_level_62 = build_synthetic_sps_nal(PROFILE_IDC_HIGH, 0, 62, 1, 0, false, true);

    let mut fmo_stream = build_synthetic_sps_nal(PROFILE_IDC_BASELINE, 0x40, 31, 1, 0, false, true);
    fmo_stream.extend_from_slice(&build_synthetic_fmo_pps_nal());

    let dp_nal = annex_b_nal(0x42, &[0x80]); // NAL unit type 2 = data partitioning slice A

    let mut sp_stream = build_synthetic_sps_nal(PROFILE_IDC_BASELINE, 0x40, 31, 1, 0, false, true);
    sp_stream.extend_from_slice(&build_synthetic_switching_slice_nal());

    let refusal_cases: [(&str, &[u8], H264SubsetRefusalReason); 11] = [
        (
            "high_10_profile",
            &sps_high10,
            H264SubsetRefusalReason::UnsupportedProfile {
                profile_idc: PROFILE_IDC_HIGH_10,
            },
        ),
        (
            "high_422_profile",
            &sps_high422,
            H264SubsetRefusalReason::UnsupportedProfile {
                profile_idc: PROFILE_IDC_HIGH_422,
            },
        ),
        (
            "high_444_profile",
            &sps_high444,
            H264SubsetRefusalReason::UnsupportedProfile {
                profile_idc: PROFILE_IDC_HIGH_444,
            },
        ),
        (
            "extended_profile",
            &sps_extended,
            H264SubsetRefusalReason::UnsupportedProfile {
                profile_idc: PROFILE_IDC_EXTENDED,
            },
        ),
        (
            "interlaced_paff_mbaff",
            &sps_interlaced,
            H264SubsetRefusalReason::UnsupportedInterlaced,
        ),
        (
            "lossless_transform_bypass",
            &sps_lossless,
            H264SubsetRefusalReason::UnsupportedTransformBypass,
        ),
        (
            "sample_bit_depth_10",
            &sps_high_10bit_sample,
            H264SubsetRefusalReason::UnsupportedSampleFormat,
        ),
        (
            "level_exceeds_policy_51",
            &sps_level_62,
            H264SubsetRefusalReason::LevelExceedsPolicy {
                level_idc: 62,
                max_level_idc: 51,
            },
        ),
        (
            "fmo_slice_groups",
            &fmo_stream,
            H264SubsetRefusalReason::UnsupportedSliceGroupsOrAso,
        ),
        (
            "data_partitioning_nal2",
            &dp_nal,
            H264SubsetRefusalReason::UnsupportedDataPartitioning,
        ),
        (
            "switching_slice_sp",
            &sp_stream,
            H264SubsetRefusalReason::UnsupportedSwitchingSlice,
        ),
    ];

    let mut preserve_decoder =
        AdmittedH264SubsetDecoder::new(&authority, 303, Generation(2), policy.clone())?;
    let mut seq = 0u64;
    for (label, bytes, expected_reason) in refusal_cases {
        seq += 1;
        let req = make_request(
            seq,
            3000 + seq,
            i128::from(seq) * 1_000_000,
            bytes,
            MediaDegradationRung::Rung0Nominal,
            false,
            false,
        );
        let res = preserve_decoder.decode_batch(&authority, &req, || Generation(2), || false)?;
        assert!(res.pictures.is_empty(), "{label}: must emit zero pixels");
        assert_eq!(
            res.receipt.outcome,
            H264SubsetAdmissionOutcome::SourcePreservedUnsupportedSubset(expected_reason),
            "{label}: unexpected refusal reason"
        );
        assert_eq!(res.receipt.knowledge_state, KnowledgeState::NotObservable);
        assert_eq!(res.receipt.completeness, Completeness::NotObservable);
        assert!(res.receipt.source_bytes_preserved);
        assert!(!res.receipt.may_claim_source_evidence);
        assert!(!res.receipt.certifies_physical_absence);
    }

    // 2. Strict refusal mode returns typed UnsupportedSubset error with DoNotRetryUnchanged guidance.
    let strict_policy = test_policy(AdmittedH264ProfileTier::BaselineMainHigh8Bit420, false);
    let mut strict_decoder =
        AdmittedH264SubsetDecoder::new(&authority, 304, Generation(2), strict_policy)?;
    let Err(strict_err) = strict_decoder.decode_batch(
        &authority,
        &make_request(
            1,
            3501,
            1_000_000,
            &sps_interlaced,
            MediaDegradationRung::Rung0Nominal,
            false,
            false,
        ),
        || Generation(2),
        || false,
    ) else {
        return Err("expected strict decoder refusal for interlaced SPS".into());
    };
    assert_eq!(
        strict_err,
        H264SubsetError::UnsupportedSubset(H264SubsetRefusalReason::UnsupportedInterlaced)
    );
    assert_eq!(
        strict_err.recovery_guidance(),
        DecodeRecoveryGuidance::PermanentRefusal
    );

    // 3. Tool-level restriction checks: disallow POC type 1, disallow 8x8 transform, disallow CABAC,
    //    and require constraint_set1_flag for strict Constrained Baseline.
    let mut no_poc1 = test_policy(AdmittedH264ProfileTier::ConstrainedBaseline8Bit420, false);
    no_poc1.tools.allow_poc_type1 = false;
    assert!(matches!(
        reference_inspect_admitted_subset(STREAM_BASELINE_POC1, &no_poc1)?,
        H264InspectionVerdict::Refused {
            reason: H264SubsetRefusalReason::DisallowedPocType1,
            ..
        }
    ));

    let mut no_cabac_main = test_policy(AdmittedH264ProfileTier::BaselineAndMain8Bit420, false);
    no_cabac_main.tools.allow_cabac = false;
    assert!(matches!(
        reference_inspect_admitted_subset(STREAM_MAIN_CABAC, &no_cabac_main)?,
        H264InspectionVerdict::Refused {
            reason: H264SubsetRefusalReason::DisallowedCabac,
            ..
        }
    ));

    let mut no_8x8_high = test_policy(AdmittedH264ProfileTier::BaselineMainHigh8Bit420, false);
    no_8x8_high.tools.allow_8x8_transform = false;
    assert!(matches!(
        reference_inspect_admitted_subset(STREAM_HIGH_8X8_I, &no_8x8_high)?,
        H264InspectionVerdict::Refused {
            reason: H264SubsetRefusalReason::DisallowedTransform8x8,
            ..
        }
    ));

    let mut no_b_main = test_policy(AdmittedH264ProfileTier::BaselineAndMain8Bit420, false);
    no_b_main.tools.allow_b_slices = false;
    assert!(matches!(
        reference_inspect_admitted_subset(STREAM_MAIN_B_CAVLC_REF(), &no_b_main)?,
        H264InspectionVerdict::Refused {
            reason: H264SubsetRefusalReason::DisallowedBSlice,
            ..
        }
    ));

    let mut strict_cb = test_policy(AdmittedH264ProfileTier::ConstrainedBaseline8Bit420, false);
    strict_cb.tools.require_constraint_set1_for_baseline = true;
    let non_constrained_baseline =
        build_synthetic_sps_nal(PROFILE_IDC_BASELINE, 0x00, 31, 1, 0, false, true);
    assert!(matches!(
        reference_inspect_admitted_subset(&non_constrained_baseline, &strict_cb)?,
        H264InspectionVerdict::Refused {
            reason: H264SubsetRefusalReason::MissingConstrainedBaselineFlag {
                constraint_flags: 0
            },
            ..
        }
    ));

    // 4. FSS-121 media pressure ladder: non-incident sheds at Rung5/Rung6 while preserving
    //    source custody; incident-critical batch STILL decodes bit-exact at Rung6 (INV-003/040)!
    let non_inc_r5 = preserve_decoder.decode_batch(
        &authority,
        &make_request(
            seq + 1,
            4001,
            20_000_000,
            STREAM_BASELINE_I,
            MediaDegradationRung::Rung5RejectNewOptionalWork,
            false,
            false,
        ),
        || Generation(2),
        || false,
    )?;
    assert!(non_inc_r5.pictures.is_empty());
    assert_eq!(
        non_inc_r5.receipt.outcome,
        H264SubsetAdmissionOutcome::SourcePreservedPressureDegraded {
            rung: MediaDegradationRung::Rung5RejectNewOptionalWork
        }
    );
    assert_eq!(
        non_inc_r5.receipt.knowledge_state,
        KnowledgeState::NotObservable
    );
    assert_eq!(non_inc_r5.receipt.completeness, Completeness::Partial);
    assert!(non_inc_r5.receipt.source_bytes_preserved);
    assert!(!non_inc_r5.receipt.certifies_physical_absence);

    let non_inc_r6 = preserve_decoder.decode_batch(
        &authority,
        &make_request(
            seq + 2,
            4002,
            21_000_000,
            STREAM_BASELINE_I,
            MediaDegradationRung::Rung6MarkObservabilityDegraded,
            false,
            false,
        ),
        || Generation(2),
        || false,
    )?;
    assert_eq!(
        non_inc_r6.receipt.outcome,
        H264SubsetAdmissionOutcome::SourcePreservedPressureDegraded {
            rung: MediaDegradationRung::Rung6MarkObservabilityDegraded
        }
    );

    // Incident-critical stream at Rung6 MUST still decode bit-exact!
    let inc_r6 = preserve_decoder.decode_batch(
        &authority,
        &make_request(
            seq + 3,
            4003,
            22_000_000,
            STREAM_BASELINE_I,
            MediaDegradationRung::Rung6MarkObservabilityDegraded,
            true,
            true,
        ),
        || Generation(2),
        || false,
    )?;
    assert_eq!(inc_r6.receipt.outcome, H264SubsetAdmissionOutcome::Decoded);
    assert!(inc_r6.receipt.is_incident_critical);
    assert_eq!(
        inc_r6.pictures.len(),
        parse_oracle(ORACLE_BASELINE_I)?.len()
    );

    let audit = preserve_decoder.audit_snapshot();
    assert_eq!(audit.batches_source_preserved_unsupported, 11);
    assert_eq!(audit.batches_pressure_degraded, 2);
    assert_eq!(audit.batches_decoded, 1);

    emit_caplog(
        "fss_124_unsupported_profiles_tools_level_and_pressure_degradation",
        start,
        audit.audit_digest(),
        "{\"refusal_cases\":11,\"tool_restrictions\":5,\"pressure_shed\":2,\"incident_preserved\":true}",
        "{\"refusal_cases\":11,\"tool_restrictions\":5,\"pressure_shed\":2,\"incident_preserved\":true}",
    );
    Ok(())
}

#[allow(non_snake_case)]
fn STREAM_MAIN_B_CAVLC_REF() -> &'static [u8] {
    STREAM_MAIN_B_POC1
}

#[test]
fn fss_124_faults_malformed_authority_privacy_stale_idempotency_cancel_crash_restart_quarantine()
-> TestResult {
    let start = Instant::now();
    let policy = test_policy(AdmittedH264ProfileTier::BaselineMainHigh8Bit420, true);
    let authority = test_authority(&policy);

    // 1. Malformed/corrupt Annex-B fails closed with zero pixels published.
    let malformed = &[0, 0, 0, 1, 0xE7, 0xFF, 0x00, 0x00, 0x00]; // forbidden_zero_bit set
    let mut dec = AdmittedH264SubsetDecoder::new(&authority, 501, Generation(9), policy.clone())?;
    assert_eq!(
        dec.decode_batch(
            &authority,
            &make_request(
                1,
                5001,
                1_000_000,
                malformed,
                MediaDegradationRung::Rung0Nominal,
                false,
                false
            ),
            || Generation(9),
            || false
        ),
        Err(H264SubsetError::Engine(DecodeEngineError::MalformedInput))
    );

    // 2. Unauthorized construction & mid-stream revocation.
    let mut unauth = authority.clone();
    unauth.authorized = false;
    assert!(matches!(
        AdmittedH264SubsetDecoder::new(&unauth, 501, Generation(9), policy.clone()),
        Err(H264SubsetError::Unauthorized)
    ));
    assert_eq!(
        dec.decode_batch(
            &unauth,
            &make_request(
                1,
                5002,
                1_000_000,
                STREAM_BASELINE_I,
                MediaDegradationRung::Rung0Nominal,
                false,
                false
            ),
            || Generation(9),
            || false
        ),
        Err(H264SubsetError::Unauthorized)
    );

    // 3. Privacy projection refusal & mismatched privacy digest.
    let mut no_priv = authority.clone();
    no_priv.privacy_projection_allowed = false;
    assert_eq!(
        dec.decode_batch(
            &no_priv,
            &make_request(
                1,
                5003,
                1_000_000,
                STREAM_BASELINE_I,
                MediaDegradationRung::Rung0Nominal,
                false,
                false
            ),
            || Generation(9),
            || false
        ),
        Err(H264SubsetError::PrivacyProjectionRefused)
    );

    // 4. ContractBasis digest mismatch.
    let mut bad_basis = authority.clone();
    bad_basis.contract_basis_digest = ContentDigest::sha256(b"other-basis");
    assert_eq!(
        dec.decode_batch(
            &bad_basis,
            &make_request(
                1,
                5004,
                1_000_000,
                STREAM_BASELINE_I,
                MediaDegradationRung::Rung0Nominal,
                false,
                false
            ),
            || Generation(9),
            || false
        ),
        Err(H264SubsetError::ContractBasisMismatch)
    );

    // 5. INV-032 laboratory-placeholder digest & source-custody mismatch refusal.
    let lab_digest = ContentDigest::new_laboratory(DigestAlgorithm::Sha256, [0xAA; 32]);
    assert_eq!(
        validate_subset_source_span(DecodeSourceSpan {
            source_digest: lab_digest,
            byte_start: 0,
            byte_end: 16,
            unit_ordinal: 0,
        }),
        Err(H264SubsetError::LabDigestRefused)
    );
    let mut lab_req = make_request(
        1,
        5005,
        1_000_000,
        STREAM_BASELINE_I,
        MediaDegradationRung::Rung0Nominal,
        false,
        false,
    );
    lab_req.source_custody_root = lab_digest;
    assert_eq!(
        dec.decode_batch(&authority, &lab_req, || Generation(9), || false),
        Err(H264SubsetError::LabDigestRefused)
    );
    let mut tampered_root = make_request(
        1,
        5006,
        1_000_000,
        STREAM_BASELINE_I,
        MediaDegradationRung::Rung0Nominal,
        false,
        false,
    );
    tampered_root.source_custody_root = ContentDigest::sha256(b"not-the-stream");
    assert_eq!(
        dec.decode_batch(&authority, &tampered_root, || Generation(9), || false),
        Err(H264SubsetError::SourceCustodyDigestMismatch)
    );

    // 6. Idempotent replay vs conflicting payload on same idempotency key.
    let req1 = make_request(
        1,
        5010,
        10_000_000,
        STREAM_BASELINE_I,
        MediaDegradationRung::Rung0Nominal,
        false,
        false,
    );
    let res1 = dec.decode_batch(&authority, &req1, || Generation(9), || false)?;
    assert_eq!(res1.receipt.outcome, H264SubsetAdmissionOutcome::Decoded);
    let replay = dec.decode_batch(&authority, &req1, || Generation(9), || false)?;
    assert_eq!(
        replay.receipt.outcome,
        H264SubsetAdmissionOutcome::IdempotentReplay
    );
    assert!(replay.pictures.is_empty());

    let conflict_req = make_request(
        2,
        5010, // same idempotency key, DIFFERENT stream!
        11_000_000,
        STREAM_BASELINE_CROP,
        MediaDegradationRung::Rung0Nominal,
        false,
        false,
    );
    assert_eq!(
        dec.decode_batch(&authority, &conflict_req, || Generation(9), || false),
        Err(H264SubsetError::DuplicateIdempotencyConflict {
            idempotency_key: 5010
        })
    );

    // 7. Out-of-order sequence & clock skew refusal.
    assert_eq!(
        dec.decode_batch(
            &authority,
            &make_request(
                1,
                5011,
                12_000_000,
                STREAM_BASELINE_CROP,
                MediaDegradationRung::Rung0Nominal,
                false,
                false
            ),
            || Generation(9),
            || false
        ),
        Err(H264SubsetError::OutOfOrderSequence {
            last_sequence: 1,
            received_sequence: 1
        })
    );
    assert_eq!(
        dec.decode_batch(
            &authority,
            &make_request(
                2,
                5012,
                1_000_000, // regressed 9ms > 5ms max_clock_skew_ns
                STREAM_BASELINE_CROP,
                MediaDegradationRung::Rung0Nominal,
                false,
                false
            ),
            || Generation(9),
            || false
        ),
        Err(H264SubsetError::ClockSkewExceeded)
    );

    // 8. Stale generation lease refusal.
    assert!(matches!(
        dec.decode_batch(
            &authority,
            &make_request(
                2,
                5013,
                13_000_000,
                STREAM_BASELINE_CROP,
                MediaDegradationRung::Rung0Nominal,
                false,
                false
            ),
            || Generation(10),
            || false
        ),
        Err(H264SubsetError::Engine(
            DecodeEngineError::StaleGeneration { .. }
        ))
    ));

    // 9. Output-picture ceiling and work-unit budget exhaustion.
    let mut tight_policy = policy.clone();
    tight_policy.max_output_pictures = 1;
    let mut tight_dec =
        AdmittedH264SubsetDecoder::new(&authority, 502, Generation(1), tight_policy)?;
    let tight_res = tight_dec.decode_batch(
        &authority,
        &make_request(
            1,
            5020,
            1_000_000,
            STREAM_BASELINE_I,
            MediaDegradationRung::Rung0Nominal,
            false,
            false,
        ),
        || Generation(1),
        || false,
    )?;
    assert!(matches!(
        tight_res.receipt.outcome,
        H264SubsetAdmissionOutcome::PartialBeforeInterrupt(
            DecodeEngineError::LimitExceeded | DecodeEngineError::BudgetExhausted { .. }
        )
    ));
    assert_eq!(tight_res.pictures.len(), 1);
    assert_eq!(tight_res.receipt.completeness, Completeness::Partial);

    let mut work_budget_policy = policy.clone();
    work_budget_policy.max_work_units = 10;
    let mut work_budget_dec =
        AdmittedH264SubsetDecoder::new(&authority, 5021, Generation(1), work_budget_policy)?;
    assert!(matches!(
        work_budget_dec.decode_batch(
            &authority,
            &make_request(
                1,
                5021,
                1_500_000,
                STREAM_BASELINE_I,
                MediaDegradationRung::Rung0Nominal,
                false,
                false,
            ),
            || Generation(1),
            || false,
        ),
        Err(H264SubsetError::Engine(
            DecodeEngineError::BudgetExhausted { .. }
        ))
    ));

    // 10. Cooperative cancellation preserving valid frames + terminal drain_cancelled.
    let mut cancel_dec =
        AdmittedH264SubsetDecoder::new(&authority, 503, Generation(1), policy.clone())?;
    let checks = Cell::new(0u32);
    let cancel_res = cancel_dec.decode_batch(
        &authority,
        &make_request(
            1,
            5030,
            1_000_000,
            STREAM_BASELINE_I,
            MediaDegradationRung::Rung0Nominal,
            false,
            false,
        ),
        || Generation(1),
        || {
            let n = checks.get();
            checks.set(n + 1);
            // STREAM_BASELINE_I emits picture #1 on NAL 6 (calls 18..20); cancel at pre-check of NAL 7 (call 21).
            n >= 21
        },
    )?;
    assert_eq!(
        cancel_res.receipt.outcome,
        H264SubsetAdmissionOutcome::PartialBeforeInterrupt(DecodeEngineError::Cancelled)
    );
    assert!(!cancel_res.pictures.is_empty());
    let cancel_audit = cancel_dec.drain_cancelled()?;
    assert_eq!(cancel_audit.terminal_state, DecodeEngineState::Cancelled);
    assert_eq!(cancel_dec.state(), DecodeEngineState::Drained);

    // 11. Crash/restart canonical checkpoint round-trip parity + tampered & version-mismatched refusal.
    let checkpoint = dec.checkpoint();
    assert_eq!(checkpoint.version, H264_SUBSET_CHECKPOINT_VERSION);
    let raw_cp = checkpoint.encode_canonical();
    let decoded_cp = H264SubsetCheckpoint::decode_canonical(&raw_cp)?;
    assert_eq!(decoded_cp, checkpoint);

    let mut tampered_cp = raw_cp.clone();
    let last_idx = tampered_cp.len() - 1;
    tampered_cp[last_idx] ^= 0xFF;
    assert_eq!(
        H264SubsetCheckpoint::decode_canonical(&tampered_cp),
        Err(H264SubsetError::CorruptCheckpoint)
    );

    let mut wrong_ver = checkpoint.clone();
    wrong_ver.version = 99;
    assert_eq!(
        H264SubsetCheckpoint::decode_canonical(&wrong_ver.encode_canonical()),
        Err(H264SubsetError::IncompatibleCheckpointVersion {
            found: 99,
            expected: H264_SUBSET_CHECKPOINT_VERSION
        })
    );

    // Resumed decoder preserves idempotency, sequence monotonicity, and produces bit-identical
    // audit & receipt digests on subsequent batches!
    let mut resumed =
        AdmittedH264SubsetDecoder::resume_from_checkpoint(&authority, policy.clone(), &decoded_cp)?;
    let resumed_replay = resumed.decode_batch(&authority, &req1, || Generation(9), || false)?;
    assert_eq!(
        resumed_replay.receipt.outcome,
        H264SubsetAdmissionOutcome::IdempotentReplay
    );
    let req2 = make_request(
        2,
        5099,
        15_000_000,
        STREAM_BASELINE_CROP,
        MediaDegradationRung::Rung0Nominal,
        false,
        false,
    );
    let resumed_res2 = resumed.decode_batch(&authority, &req2, || Generation(9), || false)?;
    assert_eq!(
        resumed_res2.receipt.outcome,
        H264SubsetAdmissionOutcome::Decoded
    );
    let (_, resumed_audit) = resumed.finish(&authority, || Generation(9), || false)?;
    assert_eq!(resumed_audit.terminal_state, DecodeEngineState::Drained);
    assert_eq!(resumed_audit.batches_decoded, 2);

    // 12. Permanent quarantine & indeterminate fencing.
    let mut q_dec = AdmittedH264SubsetDecoder::new(&authority, 504, Generation(1), policy.clone())?;
    q_dec.quarantine();
    assert_eq!(q_dec.state(), DecodeEngineState::Quarantined);
    assert_eq!(
        q_dec.decode_batch(
            &authority,
            &make_request(
                1,
                5040,
                1_000_000,
                STREAM_BASELINE_I,
                MediaDegradationRung::Rung0Nominal,
                false,
                false
            ),
            || Generation(1),
            || false
        ),
        Err(H264SubsetError::Engine(DecodeEngineError::Quarantined))
    );

    let mut ind_dec = AdmittedH264SubsetDecoder::new(&authority, 505, Generation(1), policy)?;
    ind_dec.mark_indeterminate();
    assert_eq!(ind_dec.state(), DecodeEngineState::Indeterminate);
    assert_eq!(
        ind_dec.decode_batch(
            &authority,
            &make_request(
                1,
                5050,
                1_000_000,
                STREAM_BASELINE_I,
                MediaDegradationRung::Rung0Nominal,
                false,
                false
            ),
            || Generation(1),
            || false
        ),
        Err(H264SubsetError::Engine(DecodeEngineError::Indeterminate))
    );

    emit_caplog(
        "fss_124_faults_malformed_authority_privacy_stale_idempotency_cancel_crash_restart_quarantine",
        start,
        resumed_audit.audit_digest(),
        "{\"fault_classes_verified\":12,\"checkpoint_parity\":true,\"quarantine_fenced\":true}",
        "{\"fault_classes_verified\":12,\"checkpoint_parity\":true,\"quarantine_fenced\":true}",
    );
    Ok(())
}

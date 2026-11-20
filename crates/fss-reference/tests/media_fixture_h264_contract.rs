#![forbid(unsafe_code)]
//! Integration contract tests for CAP- fixtures H.264/rtpdump (fss-2h5zq.4).
//!
//! Acceptance criteria:
//! - cargo test -p fss-reference --test media_fixture_h264_contract passes
//! - regeneration identity for committed fixtures byte-for-byte against pinned hashes
//! - F2: asserts S on first FU-A fragment, E on last, and fragment contiguity (mutant M1 killer)
//! - F3: non-default params (gop_size < frame_count) exact NAL equivalence
//! - Tamper detection: mutating any fixture byte fails verification

use std::error::Error;

mod caplog_support;
use caplog_support::Record;
use std::fs;
use std::path::PathBuf;

use fss_core::ContentDigest;
use fss_packet::{
    H264Depacketizer, H264Limits, H264Mode, PacketLimits, RtpPacket, SequenceTracker, StreamKey,
};
use fss_reference::media_fixture::{
    H264FixtureParams, MEDIA_FIXTURE_NOTE, MediaFixtureError, RD_HDR_LEN, RD_PKT_HDR_LEN,
    RTPDUMP_MAGIC_HEADER, RtpdumpFixture, RtpdumpParams, build_h264_manifest_json,
    build_rtp_manifest_json, generate_h264_annexb, generate_rtpdump_clean,
    generate_rtpdump_duplicate, generate_rtpdump_large_gap, generate_rtpdump_loss,
    generate_rtpdump_reorder, generate_rtpdump_ssrc_reset, generate_rtpdump_truncated_last_record,
    verify_fixture_manifest,
};

const PINNED_SHA256_H264_CLEAN: &str =
    "8c306a4717970585256481714c96b1e868206c83f7cfa964602878276a09eff8";
const PINNED_SHA256_RTP_CLEAN: &str =
    "273e5af560d81731b4d8c2bf8f98c5275f0162b44863fbf47e3174a30b2b8ea6";
const PINNED_SHA256_RTP_LOSS: &str =
    "906d031f04e70369162c08d1f17096a6933eccba8e7f0744aebe489911548fa2";
const PINNED_SHA256_RTP_REORDER: &str =
    "737bf714b7e8c7530eb5e6f42edb8e6d581916f63c3cb9f6346a115315429ce1";
const PINNED_SHA256_RTP_DUPLICATE: &str =
    "02be7735e662cfd3ca8092837bb3b0f35601d5ebc87d29131b2e2600e4cbb0ab";
const PINNED_SHA256_RTP_SSRC_RESET: &str =
    "24b0cecc209a1fb46e4d99eb6f888d7fe1a928b9610ec409b0a662c5b0e4a0ed";
const PINNED_SHA256_RTP_TRUNCATED: &str =
    "a625bd71db64a2eb3d88aef1f8a27b1b0492b52cc9cfc3bbe80617677c585660";
const PINNED_SHA256_RTP_LARGE_GAP: &str =
    "13b695dd9b62bf66072ccb1508f32636e4f135d1b184a16f3caab8226f13c142";

/// Independent Annex-B start-code split: NAL units delimited by 000001/00000001,
/// with each NAL ending where the next start code begins (trailing zeros belong to
/// the code, not the NAL — the fss-vnn0q rule).
fn split_annexb_start_codes(bytes: &[u8]) -> Vec<Vec<u8>> {
    let mut codes: Vec<(usize, usize)> = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i..].len() >= 4 && bytes[i..].starts_with(&[0, 0, 0, 1]) {
            codes.push((i, 4));
            i += 4;
        } else if bytes[i..].len() >= 3 && bytes[i..].starts_with(&[0, 0, 1]) {
            codes.push((i, 3));
            i += 3;
        } else {
            i += 1;
        }
    }
    codes
        .iter()
        .enumerate()
        .map(|(index, &(begin, len))| {
            let start = begin + len;
            let end = codes
                .get(index + 1)
                .map_or(bytes.len(), |&(next_begin, _)| next_begin);
            // Canonical Annex-B rule: zero bytes immediately preceding a start code
            // are padding (trailing_zero_8bits), not NAL payload. The generator
            // writes >=1 such pad zero between NALs, so trimming them recovers
            // exactly the wire_bytes the RTP path carries.
            let mut nal_end = end;
            while nal_end > start && bytes[nal_end - 1] == 0 {
                nal_end -= 1;
            }
            bytes[start..nal_end].to_vec()
        })
        .collect()
}

fn repo_root() -> Result<PathBuf, Box<dyn Error>> {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .map(PathBuf::from)
        .ok_or("cannot find repo root")?;
    Ok(p)
}

fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn parse_rtpdump_records(bytes: &[u8]) -> (Vec<Vec<u8>>, bool) {
    let mut o = match bytes.iter().position(|&b| b == b'\n') {
        Some(p) => p + 1 + 16,
        None => return (Vec::new(), true),
    };
    let mut out = Vec::new();
    while o < bytes.len() {
        if o + 8 > bytes.len() {
            return (out, true);
        }
        let len = usize::from(u16::from_be_bytes([bytes[o], bytes[o + 1]]));
        if o + len > bytes.len() || len < 8 {
            return (out, true);
        }
        out.push(bytes[o + 8..o + len].to_vec());
        o += len;
    }
    (out, false)
}

#[test]
fn test_media_fixture_h264_regeneration_identity() -> Result<(), Box<dyn Error>> {
    let h264_params = H264FixtureParams::default();
    let annexb = generate_h264_annexb(&h264_params)?;
    let rtp_params = RtpdumpParams::default();

    let clean = generate_rtpdump_clean(&annexb, &rtp_params)?;
    let loss = generate_rtpdump_loss(&annexb, &rtp_params)?;
    let reorder = generate_rtpdump_reorder(&annexb, &rtp_params)?;
    let duplicate = generate_rtpdump_duplicate(&annexb, &rtp_params)?;
    let ssrc_reset = generate_rtpdump_ssrc_reset(&annexb, &rtp_params)?;
    let truncated = generate_rtpdump_truncated_last_record(&annexb, &rtp_params)?;
    let large_gap = generate_rtpdump_large_gap(&annexb, &rtp_params)?;

    let root = repo_root()?;

    // Check clean.264
    let h264_file = root.join("tests/fixtures/media/h264/clean.264");
    assert!(h264_file.is_file(), "clean.264 must exist on disk");
    let on_disk_264 = fs::read(&h264_file)?;
    assert_eq!(
        on_disk_264, annexb.bytes,
        "clean.264 must match regenerated bytes"
    );
    let digest_264 = to_hex(&ContentDigest::sha256(&on_disk_264).bytes());
    assert_eq!(digest_264, PINNED_SHA256_H264_CLEAN);

    // Check all 7 RTP fixtures
    let rtp_fixtures: [(&str, &RtpdumpFixture, &str); 7] = [
        ("clean.rtp", &clean, PINNED_SHA256_RTP_CLEAN),
        ("loss.rtp", &loss, PINNED_SHA256_RTP_LOSS),
        ("reorder.rtp", &reorder, PINNED_SHA256_RTP_REORDER),
        ("duplicate.rtp", &duplicate, PINNED_SHA256_RTP_DUPLICATE),
        ("ssrc_reset.rtp", &ssrc_reset, PINNED_SHA256_RTP_SSRC_RESET),
        (
            "truncated_last_record.rtp",
            &truncated,
            PINNED_SHA256_RTP_TRUNCATED,
        ),
        ("large_gap.rtp", &large_gap, PINNED_SHA256_RTP_LARGE_GAP),
    ];

    for (fname, fix, pinned_sha) in rtp_fixtures {
        let rtp_path = root.join("tests/fixtures/media/rtp").join(fname);
        assert!(rtp_path.is_file(), "{fname} must exist on disk");
        let on_disk = fs::read(&rtp_path)?;
        assert_eq!(
            on_disk, fix.bytes,
            "committed {fname} must match regenerated bytes byte-for-byte"
        );
        let digest_on_disk = to_hex(&ContentDigest::sha256(&on_disk).bytes());
        assert_eq!(digest_on_disk, pinned_sha);
    }
    Record::new("media_fixture_h264_regeneration_identity")
        .check("annexb_disk_digest", PINNED_SHA256_H264_CLEAN, digest_264)
        .check("rtp_fixtures_verified", 7_usize, rtp_fixtures.len())
        .emit_checked(0, true);
    Ok(())
}

#[test]
fn test_media_fixture_h264_manifest_integrity() -> Result<(), Box<dyn Error>> {
    let root = repo_root()?;
    let h264_params = H264FixtureParams::default();
    let annexb = generate_h264_annexb(&h264_params)?;
    let h264_man_path = root.join("tests/fixtures/media/h264/fixture_manifest.json");
    let h264_man_disk = fs::read_to_string(&h264_man_path)?;
    let h264_man_regen = build_h264_manifest_json(&annexb, &h264_params, "clean.264");
    assert_eq!(h264_man_disk, h264_man_regen);
    assert!(h264_man_disk.contains(MEDIA_FIXTURE_NOTE));

    let rtp_params = RtpdumpParams::default();
    let clean = generate_rtpdump_clean(&annexb, &rtp_params)?;
    let loss = generate_rtpdump_loss(&annexb, &rtp_params)?;
    let reorder = generate_rtpdump_reorder(&annexb, &rtp_params)?;
    let duplicate = generate_rtpdump_duplicate(&annexb, &rtp_params)?;
    let ssrc_reset = generate_rtpdump_ssrc_reset(&annexb, &rtp_params)?;
    let truncated = generate_rtpdump_truncated_last_record(&annexb, &rtp_params)?;
    let large_gap = generate_rtpdump_large_gap(&annexb, &rtp_params)?;
    let all_fixtures = [
        clean, loss, reorder, duplicate, ssrc_reset, truncated, large_gap,
    ];

    let rtp_man_path = root.join("tests/fixtures/media/rtp/fixture_manifest.json");
    let rtp_man_disk = fs::read_to_string(&rtp_man_path)?;
    let rtp_man_regen = build_rtp_manifest_json(&all_fixtures, &rtp_params);
    assert_eq!(rtp_man_disk, rtp_man_regen);
    assert!(rtp_man_disk.contains(MEDIA_FIXTURE_NOTE));

    Record::new("media_fixture_h264_manifest_integrity")
        .check("manifests_rebuilt", 2_usize, 2_usize)
        .check("rtp_fixtures_in_manifest", 7_usize, all_fixtures.len())
        .emit_checked(0, true);
    Ok(())
}

#[test]
fn committed_rtp_headers_match_manifest_rows() -> Result<(), Box<dyn Error>> {
    use fss_core::json_input::{Value, parse};
    use std::collections::BTreeMap;

    let dir = repo_root()?.join("tests/fixtures/media/rtp");
    let manifest = parse(&fs::read_to_string(dir.join("fixture_manifest.json"))?)?;
    let fixtures = manifest.object().ok_or("manifest object")?["fixtures"]
        .array()
        .ok_or("fixture list")?;
    let mut sequences = BTreeMap::new();
    let mut missing = Vec::new();
    for fixture in fixtures {
        let f = fixture.object().ok_or("fixture object")?;
        let name = f["name"].text().ok_or("fixture name")?;
        let bytes = fs::read(dir.join(name))?;
        let records = f["expected_packets"].array().ok_or("packet list")?;
        let mut tail = bytes
            .strip_prefix(b"#!rtpplay1.0 0.0.0.0/0\n")
            .and_then(|rest| rest.strip_prefix(&[0_u8; 16]))
            .ok_or("rtpdump header")?;
        let mut observed = Vec::new();
        for (index, expected) in records.iter().enumerate() {
            let p = expected.object().ok_or("packet object")?;
            let header = tail.get(..8).ok_or("short record header")?;
            let len = usize::from(u16::from_be_bytes(header[..2].try_into()?));
            let plen = usize::from(u16::from_be_bytes(header[2..4].try_into()?));
            assert_eq!(len, 8 + plen, "{name} record {index} length");
            let rtp = tail.get(8..len).ok_or("short RTP record")?;
            assert!(rtp.len() >= 12, "{name} record {index} short RTP header");
            assert_eq!(rtp[0] >> 6, 2, "{name} record {index} RTP version");
            assert_eq!(rtp[1] & 0x7f, 96, "{name} record {index} payload type");
            let sequence = u16::from_be_bytes(rtp[2..4].try_into()?);
            for (field, value) in [
                ("index", index as u64),
                (
                    "offset_ms",
                    u32::from_be_bytes(header[4..8].try_into()?).into(),
                ),
                ("packet_len", plen as u64),
                ("payload_type", (rtp[1] & 0x7f).into()),
                ("sequence", sequence.into()),
                (
                    "timestamp",
                    u32::from_be_bytes(rtp[4..8].try_into()?).into(),
                ),
                ("ssrc", u32::from_be_bytes(rtp[8..12].try_into()?).into()),
            ] {
                assert_eq!(
                    p[field],
                    Value::Number(value.to_string()),
                    "{name} record {index} {field}"
                );
            }
            assert_eq!(
                p["marker"],
                Value::Bool(rtp[1] & 0x80 != 0),
                "{name} record {index} marker"
            );
            tail = &tail[len..];
            observed.push(sequence);
        }
        if name == "truncated_last_record.rtp" {
            assert_eq!(f.get("is_truncated"), Some(&Value::Bool(true)));
            // This fixture retains the last record's two length fields, but no clock or RTP bytes.
            assert_eq!(tail.len(), 4, "{name} partial header");
            let len = usize::from(u16::from_be_bytes(tail[..2].try_into()?));
            let plen = usize::from(u16::from_be_bytes(tail[2..].try_into()?));
            assert!(
                plen >= 12 && len == 8 + plen,
                "{name} partial record lengths"
            );
        } else {
            assert!(tail.is_empty(), "{name} bytes after declared records");
        }
        if name == "loss.rtp" {
            for value in f["missing_sequences"]
                .array()
                .ok_or("missing sequence list")?
            {
                missing.push(u16::try_from(
                    value.integer().ok_or("missing sequence number")?,
                )?);
            }
        }
        assert_eq!(
            f["expected_packet_count"],
            Value::Number(observed.len().to_string()),
            "{name} packet count"
        );
        Record::new(&format!("fixture_wire_{}", name.replace('.', "_")))
            .check("records", records.len(), observed.len())
            .emit_checked(0, true);
        sequences.insert(name, observed);
    }
    let clean = &sequences["clean.rtp"];
    let loss = &sequences["loss.rtp"];
    let absent: Vec<_> = clean
        .iter()
        .copied()
        .filter(|s| !loss.contains(s))
        .collect();
    assert_eq!(
        absent, missing,
        "loss manifest must list every absent clean sequence"
    );
    let retained: Vec<_> = clean
        .iter()
        .copied()
        .filter(|s| !missing.contains(s))
        .collect();
    assert_eq!(
        loss, &retained,
        "loss must otherwise preserve clean packet order and multiplicity"
    );
    Ok(())
}

#[test]
fn test_media_fixture_h264_fua_contiguity_and_markers() -> Result<(), Box<dyn Error>> {
    let h264_params = H264FixtureParams::default();
    let annexb = generate_h264_annexb(&h264_params)?;
    let rtp_params = RtpdumpParams::default();
    let clean = generate_rtpdump_clean(&annexb, &rtp_params)?;

    let mut offset = RTPDUMP_MAGIC_HEADER.len() + RD_HDR_LEN;
    let mut rtp_packets = Vec::new();
    while offset + RD_PKT_HDR_LEN <= clean.bytes.len() {
        let length = u16::from_be_bytes([clean.bytes[offset], clean.bytes[offset + 1]]) as usize;
        let rtp_bytes = &clean.bytes[offset + RD_PKT_HDR_LEN..offset + length];
        rtp_packets.push(rtp_bytes);
        offset += length;
    }

    assert_eq!(rtp_packets.len(), clean.packets.len());

    let mut found_fua = false;
    let mut in_fua = false;
    let mut fua_inner_type = 0u8;
    for (idx, rtp_wire) in rtp_packets.iter().enumerate() {
        assert!(rtp_wire.len() >= 12);
        let m_bit = (rtp_wire[1] & 0x80) != 0;
        let payload = &rtp_wire[12..];
        assert!(!payload.is_empty());

        let nal_header = payload[0];
        let nal_type = nal_header & 0x1f;

        if nal_type == 28 {
            found_fua = true;
            assert!(payload.len() >= 2);
            let fu_header = payload[1];
            let s_bit = (fu_header & 0x80) != 0;
            let e_bit = (fu_header & 0x40) != 0;
            let r_bit = (fu_header & 0x20) != 0;

            assert!(!r_bit, "pkt {idx}: FU-A reserved bit must be 0");
            assert!(
                !(s_bit && e_bit),
                "pkt {idx}: FU-A S and E cannot both be set"
            );
            let inner_type = fu_header & 0x1f;
            assert!(
                (1..=23).contains(&inner_type),
                "pkt {idx}: FU-A inner type {inner_type} must be valid"
            );

            // F2 / M1 guard: assert S on first fragment, E on last, and fragment contiguity
            if !in_fua {
                assert!(
                    s_bit,
                    "pkt {idx}: first FU-A fragment must have S bit set (M1 guard)"
                );
                assert!(
                    !e_bit,
                    "pkt {idx}: first FU-A fragment must not have E bit set"
                );
                in_fua = true;
                fua_inner_type = inner_type;
            } else {
                assert!(
                    !s_bit,
                    "pkt {idx}: continuation FU-A fragment must not have S bit set (M1 guard)"
                );
                assert_eq!(
                    inner_type, fua_inner_type,
                    "pkt {idx}: FU-A continuation fragment inner type {inner_type} differs from start {fua_inner_type}"
                );
                if e_bit {
                    in_fua = false;
                }
            }

            if m_bit {
                assert!(
                    e_bit,
                    "pkt {idx}: RTP marker bit on FU-A packet may only be set if FU-A E bit is set"
                );
            }
        } else {
            assert!(
                !in_fua,
                "pkt {idx}: non-FU-A packet while FU-A sequence is incomplete"
            );
        }
    }
    assert!(!in_fua, "FU-A sequence did not terminate with an E bit");
    assert!(found_fua, "clean.rtp must exercise FU-A fragmentation");

    Record::new("media_fixture_h264_fua_contiguity_and_markers")
        .check("fua_present", true, found_fua)
        .check("fua_terminated", false, in_fua)
        .emit_checked(0, true);
    Ok(())
}

#[test]
fn test_media_fixture_h264_non_default_params_nal_equivalence() -> Result<(), Box<dyn Error>> {
    let test_configs = [(6, 2), (5, 1), (7, 3)];

    for (frame_count, gop_size) in test_configs {
        let hp = H264FixtureParams {
            seed: 9999,
            frame_count,
            gop_size,
            include_aud: true,
            include_sei: true,
            two_slice_au: true,
            force_emulation_prevention: true,
            trailing_zeros: 1,
        };
        let annexb = generate_h264_annexb(&hp)?;
        let rp = RtpdumpParams::default();
        let clean = generate_rtpdump_clean(&annexb, &rp)?;

        let (recs, trunc) = parse_rtpdump_records(&clean.bytes);
        assert!(!trunc);

        let key = StreamKey {
            ingress: 1,
            generation: 1,
            ssrc: rp.ssrc,
        };
        let mut tracker = SequenceTracker::new(key, rp.payload_type).map_err(|e| format!("{e}"))?;
        let mut depack = H264Depacketizer::new(
            key,
            rp.payload_type,
            H264Mode::NonInterleaved,
            H264Limits::default(),
        )
        .map_err(|e| format!("{e}"))?;

        let mut delivered = Vec::new();
        for (idx, rec) in recs.iter().enumerate() {
            let pkt = RtpPacket::parse(rec, PacketLimits::default())?;
            let obs = tracker.observe(key, pkt).map_err(|e| format!("{e}"))?;
            if let Some(ext) = obs.extended_sequence {
                let out = depack
                    .push(key, ext, pkt, idx as u64 * 1_000_000)
                    .map_err(|e| format!("{e}"))?;
                for n in &out.nals {
                    delivered.push(n.bytes().to_vec());
                }
            }
        }

        // Independent ground truth: split the annexb bytes on start codes ourselves
        // instead of trusting the generator's own nals[] bookkeeping.
        let annex: Vec<Vec<u8>> = split_annexb_start_codes(&annexb.bytes);
        assert_eq!(
            delivered, annex,
            "exact NAL equivalence failed for frame_count={frame_count}, gop_size={gop_size}"
        );
    }

    println!(
        r#"CAPLOG {{"step": "media_fixture_h264_non_default_params_nal_equivalence", "verdict": "pass"}}"#
    );
    Ok(())
}

#[test]
fn test_media_fixture_h264_tamper_detection() -> Result<(), Box<dyn Error>> {
    let root = repo_root()?;
    let h264_man_path = root.join("tests/fixtures/media/h264/fixture_manifest.json");
    let h264_manifest = fs::read_to_string(&h264_man_path)?;
    let h264_file = root.join("tests/fixtures/media/h264/clean.264");
    let clean_264 = fs::read(&h264_file)?;

    // Untampered Annex-B fixture verification succeeds
    verify_fixture_manifest(&h264_manifest, "clean.264", &clean_264)?;

    // Mutating a single byte in Annex-B stream causes typed DigestMismatch
    let mut tampered_bytes = clean_264;
    assert!(!tampered_bytes.is_empty());
    tampered_bytes[10] ^= 0xff;
    let err_264 = verify_fixture_manifest(&h264_manifest, "clean.264", &tampered_bytes);
    assert!(
        matches!(err_264, Err(MediaFixtureError::DigestMismatch { .. })),
        "tampered Annex-B fixture must fail manifest check with typed DigestMismatch, got: {err_264:?}"
    );

    let rtp_man_path = root.join("tests/fixtures/media/rtp/fixture_manifest.json");
    let rtp_manifest = fs::read_to_string(&rtp_man_path)?;
    let rtp_file = root.join("tests/fixtures/media/rtp/clean.rtp");
    let clean_rtp = fs::read(&rtp_file)?;

    // Untampered RTP fixture verification succeeds
    verify_fixture_manifest(&rtp_manifest, "clean.rtp", &clean_rtp)?;

    // Mutating a single byte in clean.rtp causes typed DigestMismatch
    let mut tampered_rtp = clean_rtp.clone();
    assert!(!tampered_rtp.is_empty());
    tampered_rtp[50] ^= 0x01;
    let err_rtp = verify_fixture_manifest(&rtp_manifest, "clean.rtp", &tampered_rtp);
    assert!(
        matches!(err_rtp, Err(MediaFixtureError::DigestMismatch { .. })),
        "tampered RTP fixture must fail manifest check with typed DigestMismatch, got: {err_rtp:?}"
    );

    // Untampered non-first RTP fixture (loss.rtp) verification succeeds (kills mutant M9)
    let loss_file = root.join("tests/fixtures/media/rtp/loss.rtp");
    let loss_rtp = fs::read(&loss_file)?;
    verify_fixture_manifest(&rtp_manifest, "loss.rtp", &loss_rtp)?;

    // Mutating a single byte in loss.rtp causes typed DigestMismatch
    let mut tampered_loss = loss_rtp;
    assert!(!tampered_loss.is_empty());
    tampered_loss[50] ^= 0x01;
    let err_loss = verify_fixture_manifest(&rtp_manifest, "loss.rtp", &tampered_loss);
    assert!(
        matches!(err_loss, Err(MediaFixtureError::DigestMismatch { .. })),
        "tampered loss.rtp must fail manifest check with typed DigestMismatch, got: {err_loss:?}"
    );

    // clean.rtp bytes presented under the name loss.rtp return DigestMismatch (kills mutant M9)
    let err_mismatch = verify_fixture_manifest(&rtp_manifest, "loss.rtp", &clean_rtp);
    assert!(
        matches!(err_mismatch, Err(MediaFixtureError::DigestMismatch { .. })),
        "clean.rtp bytes presented under name loss.rtp must return DigestMismatch, got: {err_mismatch:?}"
    );

    Record::new("media_fixture_h264_tamper_detection")
        .check(
            "typed_digest_mismatch_refusals",
            3_usize,
            [
                matches!(err_264, Err(MediaFixtureError::DigestMismatch { .. })),
                matches!(err_rtp, Err(MediaFixtureError::DigestMismatch { .. })),
                matches!(err_loss, Err(MediaFixtureError::DigestMismatch { .. })),
            ]
            .iter()
            .filter(|r| **r)
            .count(),
        )
        .emit_checked(0, true);
    Ok(())
}

/// Property over many generator configurations: every synthesized NAL ends in a nonzero byte
/// (the rbsp_stop_one_bit plus alignment guarantee it), and an INDEPENDENT Annex-B start-code
/// scan (the production splitter, not the generator's own NAL list) reproduces the generator's
/// NAL sequence exactly: count, types, and emulation-prevention-retaining wire bytes.
#[test]
fn nal_list_matches_independent_start_code_scan_across_configs() -> Result<(), Box<dyn Error>> {
    use fss_core::{BudgetVector, ContextAuthority, OperationId, RootAuthoritySpec};
    use fss_reference::{AnnexBLimits, ReplayCx, ReplayIoAuthority, split_annexb};

    fn test_cx(label: &str) -> Result<ReplayCx, Box<dyn Error>> {
        let spec = RootAuthoritySpec {
            trace_id: format!("trace:fixture-scan-{label}"),
            operation_id: OperationId::parse(format!("operation:fixture-scan-{label}"))?,
            principal: format!("operator:fixture-scan-{label}"),
            capabilities: vec![fss_reference::ADP_REPLAY_ROW_ID.to_string()],
            deadline: None,
            priority: 10,
            budgets: BudgetVector::default(),
            privacy_scope: "privacy:internal".to_string(),
            retention_scope: "retention:ephemeral".to_string(),
            anchor_universe: ContentDigest::sha256(b"fixture-scan-anchor-universe"),
            generation: 1,
        };
        let root_auth = ContextAuthority::new_root(spec)?;
        let scratch_root = std::env::var_os("CARGO_TARGET_TMPDIR")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir)
            .join(format!("test-replay-cx-fixture-scan-{label}"));
        let io = ReplayIoAuthority::from_context_authority(&root_auth, scratch_root)?;
        Ok(ReplayCx::new(io))
    }

    // (seed, gop_size, frame_count, include_aud, include_sei, two_slice_au)
    let configs = [
        (42u64, 5usize, 5usize, true, true, true),
        (42, 5, 5, true, true, false),
        (0, 3, 4, false, false, false),
        (1, 7, 9, true, false, true),
        (7, 2, 6, false, true, false),
        (99, 7, 8, true, true, false),
        (99, 3, 5, false, false, true),
        (1234, 7, 3, true, true, false),
        (u64::MAX, 4, 7, true, true, true),
    ];
    for (idx, &(seed, gop_size, frame_count, aud, sei, two_slice)) in configs.iter().enumerate() {
        let params = H264FixtureParams {
            seed,
            frame_count,
            gop_size,
            include_aud: aud,
            include_sei: sei,
            two_slice_au: two_slice,
            force_emulation_prevention: true,
            trailing_zeros: 1,
        };
        let stream = generate_h264_annexb(&params)?;

        // The pinned defect (fss-vnn0q): a NAL whose last byte is 0x00 loses that byte to any
        // Annex-B parser's trailing_zero_8bits handling, so the Annex-B form and the RTP form
        // stop being NAL-equivalent. A real encoder's rbsp_stop_one_bit makes this impossible.
        for nal in &stream.nals {
            assert_ne!(
                nal.wire_bytes.last(),
                Some(&0x00),
                "config {idx}: NAL type {} ends in 0x00",
                nal.nal_unit_type
            );
        }

        // Independent scan: the production splitter locates NAL boundaries from start codes
        // alone and must agree with the generator's own bookkeeping everywhere.
        let cx = test_cx(&format!("config-{idx}"))?;
        let scan = split_annexb(&stream.bytes, AnnexBLimits::default(), &cx)?;
        assert_eq!(
            scan.nal_count(),
            stream.nals.len(),
            "config {idx}: independent scan NAL count"
        );
        for (i, (scanned, generated)) in scan.nals.iter().zip(stream.nals.iter()).enumerate() {
            assert_eq!(
                scanned.nal_unit_type, generated.nal_unit_type,
                "config {idx} NAL {i}: type mismatch"
            );
            let scanned_bytes = &stream.bytes
                [scanned.nal_span.offset..scanned.nal_span.offset + scanned.nal_span.len];
            assert_eq!(
                scanned_bytes, generated.wire_bytes,
                "config {idx} NAL {i}: wire bytes diverge between scan and generator"
            );
        }
    }
    Ok(())
}

#[test]
fn verify_manifest_binds_the_digest_to_one_named_row() -> Result<(), Box<dyn Error>> {
    let hash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    let row = format!(r#"{{"sha256":"{hash}","name":"clip"}}"#);
    verify_fixture_manifest(&format!(r#"{{"fixtures":[{row}]}}"#), "clip", b"")?;
    let invalid_manifests = [
        format!(r#"{{"fixtures":[{row},{row}]}}"#),
        format!(r#"{{"fixtures":[{{"name":"clip","metadata":{{"sha256":"{hash}"}}}}]}}"#),
        format!(r#"{{"fixtures":[],"metadata":{row}}}"#),
        format!(r#"{{"fixtures":[{{"name":"clip","sha256":"other","sha256":"{hash}"}}]}}"#),
    ];
    for invalid in &invalid_manifests {
        assert!(matches!(
            verify_fixture_manifest(invalid, "clip", b""),
            Err(MediaFixtureError::InvalidParam(_))
        ));
    }
    Record::new("media_fixture_h264_named_manifest_row")
        .check(
            "ambiguous_manifests_refused",
            4_usize,
            invalid_manifests.len(),
        )
        .emit_checked(0, true);
    Ok(())
}

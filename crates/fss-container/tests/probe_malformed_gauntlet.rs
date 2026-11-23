#![forbid(unsafe_code)]
//! Malformed-media gauntlet and generation-lease contract suite for bounded media probing (FSS-053).
//!
//! Exercises `probe`, `probe_parameters`, `probe_leased_family`, and `probe_leased_parameters`
//! over deterministic stacked mutations of checked-in Annex-B, MP4, Matroska, MPEG-TS, and JPEG
//! fixtures, explicit hostile headers, budget-tail non-interference, stale-generation refusal,
//! prefix-digest verification, and INV-010 derived-metadata provenance guards.
//!
//! No-Claim: deterministic mutation gauntlet evidence covers these mutation classes over the
//! checked-in seed corpus only; it is not coverage-guided fuzzing, decoder certification, or
//! aggregate GATE-040 release authority.

#[path = "../../fss-packet/tests/media_mutation/mod.rs"]
mod media_mutation;

use std::cell::Cell;
use std::ops::Range;

use fss_container::probe::lease::{
    ProbeFamilyRefusal, ProbeLeaseError, SourceGenerationLease, probe_leased_family,
    probe_leased_parameters,
};
use fss_container::probe::parameters::{
    ParameterCodec, ParameterError, ParameterLimits, VideoParameters, probe_parameters,
};
use fss_container::probe::{
    ContainerKind, MAX_PREFIX, MAX_PROBE_BYTES, ProbeLimits, ProbeOutcome, TRANSPORT_PREFIX, probe,
};
use fss_core::identity::MediaKind;
use fss_core::{ContentDigest, DigestAlgorithm, Generation};
use media_mutation::{
    CLASSES, Failure, LengthField, Rng, Seed, Tally, annex_b_markers, annex_b_units, check,
    mutate_stacked, report,
};

const ANNEX_B_AVC: &[u8] = include_bytes!("../../fss-packet/tests/fixtures/avc/baseline.264");
const BASELINE_PREFIX: &[u8] = include_bytes!("fixtures/baseline_prefix.bin");
const HIGH_CROPPED_PREFIX: &[u8] = include_bytes!("fixtures/high_cropped_prefix.bin");

const MP4_FIXTURES: [(&str, &[u8]); 6] = [
    (
        "baseline_init.bin",
        include_bytes!("fixtures/baseline_init.bin"),
    ),
    (
        "high_cropped_init.bin",
        include_bytes!("fixtures/high_cropped_init.bin"),
    ),
    (
        "fragmented_av.mp4",
        include_bytes!("fixtures/fragmented_av.mp4"),
    ),
    (
        "hevc_fragmented_av.mp4",
        include_bytes!("fixtures/hevc_fragmented_av.mp4"),
    ),
    (
        "indexed_avc.mp4",
        include_bytes!("fixtures/indexed_avc.mp4"),
    ),
    ("qt_av.mov", include_bytes!("fixtures/qt_av.mov")),
];

const MKV_FIXTURES: [(&str, &[u8]); 3] = [
    ("avc_av.mkv", include_bytes!("fixtures/avc_av.mkv")),
    ("avc_live.mkv", include_bytes!("fixtures/avc_live.mkv")),
    ("hevc_av.mkv", include_bytes!("fixtures/hevc_av.mkv")),
];

const TS_AVC: &[u8] = include_bytes!("fixtures/avc_i64.ts");
const TS_HEVC: &[u8] = include_bytes!("fixtures/hevc_i64.ts");
const JPEG_FLAT: &[u8] = include_bytes!("../../../tests/fixtures/media/jpeg/gray_16x16_flat.jpg");

const ANNEX_B_MUTANTS: usize = 3_600;
const MP4_MUTANTS: usize = 4_500;
const MKV_MUTANTS: usize = 4_500;
const MIXED_FAMILY_MUTANTS: usize = 2_700;

fn mp4_boxes(bytes: &[u8], range: Range<usize>, depth: usize, seed: &mut Seed) {
    let mut at = range.start;
    while at + 8 <= range.end {
        let size = u32::from_be_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]]);
        let size = size as usize;
        if size < 8 || at + size > range.end {
            return;
        }
        seed.units.push(at..at + size);
        seed.length_fields.push(LengthField::Binary {
            offset: at,
            width: 4,
        });
        let kind = &bytes[at + 4..at + 8];
        if depth < 8
            && matches!(
                kind,
                b"moov" | b"trak" | b"mdia" | b"minf" | b"stbl" | b"dinf" | b"edts" | b"mvex"
            )
        {
            mp4_boxes(bytes, at + 8..at + size, depth + 1, seed);
        }
        at += size;
    }
}

fn mp4_seed(name: &str, bytes: &[u8]) -> Seed {
    let prefix = &bytes[..bytes.len().min(MAX_PROBE_BYTES)];
    let mut seed = Seed::new(name, prefix.to_vec());
    mp4_boxes(prefix, 0..prefix.len(), 0, &mut seed);
    seed.units.sort_by_key(|unit| (unit.start, unit.end));
    seed.markers = [
        b"ftyp", b"moov", b"trak", b"mdia", b"minf", b"stbl", b"stsd", b"avc1", b"hvc1", b"avcC",
        b"hvcC", b"mdat", b"encv", b"sinf", b"cmov",
    ]
    .iter()
    .map(|kind| {
        let mut marker = vec![0, 0, 0, 8];
        marker.extend_from_slice(*kind);
        marker
    })
    .collect();
    seed
}

fn vint(bytes: &[u8], at: usize, keep_marker: bool) -> Option<(usize, u64)> {
    let first = *bytes.get(at)?;
    if first == 0 {
        return None;
    }
    let width = first.leading_zeros() as usize + 1;
    let raw = bytes.get(at..at + width)?;
    let value = raw.iter().fold(0_u64, |v, &b| (v << 8) | u64::from(b));
    Some(if keep_marker {
        (width, value)
    } else {
        (width, value & ((1_u64 << (7 * width)) - 1))
    })
}

fn ebml_elements(bytes: &[u8], range: Range<usize>, depth: usize, seed: &mut Seed) {
    let mut at = range.start;
    while at < range.end {
        let Some((id_width, id)) = vint(bytes, at, true) else {
            return;
        };
        let Some((size_width, size)) = vint(bytes, at + id_width, false) else {
            return;
        };
        let data = at + id_width + size_width;
        let unknown = size == (1_u64 << (7 * size_width)) - 1;
        let end = if unknown {
            range.end
        } else {
            match usize::try_from(size).ok().and_then(|s| data.checked_add(s)) {
                Some(end) if end <= range.end => end,
                _ => return,
            }
        };
        seed.units.push(at..end);
        if size_width <= 4 {
            seed.length_fields.push(LengthField::Binary {
                offset: at + id_width,
                width: size_width,
            });
        }
        let master = matches!(
            id,
            0x1A45_DFA3 | 0x1853_8067 | 0x1654_AE6B | 0xAE | 0xE0 | 0x6D80 | 0x6240
        );
        if master && depth < 6 {
            ebml_elements(bytes, data..end, depth + 1, seed);
        }
        if unknown {
            return;
        }
        at = end;
    }
}

fn mkv_seed(name: &str, bytes: &[u8]) -> Seed {
    let prefix = &bytes[..bytes.len().min(MAX_PROBE_BYTES)];
    let mut seed = Seed::new(name, prefix.to_vec());
    ebml_elements(prefix, 0..prefix.len(), 0, &mut seed);
    seed.units.sort_by_key(|unit| (unit.start, unit.end));
    seed.markers = vec![
        vec![0x1A, 0x45, 0xDF, 0xA3],
        vec![
            0x18, 0x53, 0x80, 0x67, 0x01, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        ],
        vec![0x16, 0x54, 0xAE, 0x6B, 0x80],
        vec![0x1F, 0x43, 0xB6, 0x75, 0x80],
        vec![0x63, 0xA2, 0x80],
        vec![0xBF, 0x84, 0, 0, 0, 0],
    ];
    seed
}

fn annex_b_seed(name: &str, bytes: &[u8]) -> Seed {
    let prefix = &bytes[..bytes.len().min(MAX_PROBE_BYTES)];
    let mut seed = Seed::new(name, prefix.to_vec());
    seed.units = annex_b_units(prefix);
    seed.markers = annex_b_markers();
    seed
}

fn without_mkv_crcs(bytes: &[u8]) -> Vec<u8> {
    let prefix = &bytes[..bytes.len().min(MAX_PROBE_BYTES)];
    let mut seed = Seed::new("", prefix.to_vec());
    ebml_elements(prefix, 0..prefix.len(), 0, &mut seed);
    let mut out = prefix.to_vec();
    for unit in &seed.units {
        if unit.len() == 6 && out[unit.start] == 0xBF && out[unit.start + 1] == 0x84 {
            out[unit.start..unit.end].copy_from_slice(&[0xEC, 0x84, 0, 0, 0, 0]);
        }
    }
    out
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum OwnedFamily {
    Identified {
        container: ContainerKind,
        media: MediaKind,
        brand: Option<Vec<u8>>,
    },
    Insufficient {
        needed: usize,
    },
    Contradictory,
    Unsupported,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct OwnedParamSummary {
    container: ContainerKind,
    track_id: Option<u32>,
    track_number: Option<u64>,
    codec: ParameterCodec,
    coded_dimensions: (u32, u32),
    display_dimensions: (u32, u32),
    bit_depth: u8,
    profile: u8,
    level: u8,
    vps_range: Option<Range<usize>>,
    sps_range: Range<usize>,
    pps_range: Range<usize>,
    inspected_bytes: usize,
    inspected_units: usize,
}

fn verify_family_outcome(
    bytes: &[u8],
    limits: &ProbeLimits,
    outcome: ProbeOutcome<'_>,
) -> Result<OwnedFamily, String> {
    let effective_window = bytes.len().min(limits.max_bytes).min(MAX_PROBE_BYTES);
    match outcome {
        ProbeOutcome::Identified {
            container,
            media,
            brand,
        } => {
            if media != container.media() {
                return Err(format!("media mismatch: {media:?} vs {container:?}"));
            }
            if let Some(brand_bytes) = brand {
                if container != ContainerKind::IsoBmff {
                    return Err(format!("unexpected brand for {container:?}"));
                }
                if brand_bytes.len() != 4 {
                    return Err(format!("invalid brand len {}", brand_bytes.len()));
                }
                if effective_window < MAX_PREFIX {
                    return Err(format!(
                        "identified ISO-BMFF with tiny window {effective_window}"
                    ));
                }
            }
            Ok(OwnedFamily::Identified {
                container,
                media,
                brand: brand.map(<[u8]>::to_vec),
            })
        }
        ProbeOutcome::Insufficient { needed } => {
            if needed == 0 || needed > MAX_PROBE_BYTES {
                return Err(format!("out-of-range needed={needed}"));
            }
            Ok(OwnedFamily::Insufficient { needed })
        }
        ProbeOutcome::Contradictory => Ok(OwnedFamily::Contradictory),
        ProbeOutcome::Unsupported => Ok(OwnedFamily::Unsupported),
    }
}

fn verify_parameters(
    bytes: &[u8],
    limits: ParameterLimits,
    params: &VideoParameters<'_>,
) -> Result<OwnedParamSummary, String> {
    let ceiling = bytes.len().min(limits.max_bytes);
    if params.inspected_bytes == 0 || params.inspected_bytes > ceiling {
        return Err(format!(
            "inspected_bytes {} out of bounds 1..={ceiling}",
            params.inspected_bytes
        ));
    }
    if params.inspected_units == 0 || params.inspected_units > limits.max_units {
        return Err(format!(
            "inspected_units {} out of bounds 1..={}",
            params.inspected_units, limits.max_units
        ));
    }
    let (cw, ch) = params.coded_dimensions;
    let (dw, dh) = params.display_dimensions;
    if cw == 0 || ch == 0 || dw == 0 || dh == 0 {
        return Err(format!(
            "zero dimension coded=({cw},{ch}) display=({dw},{dh})"
        ));
    }
    if cw > limits.max_width || ch > limits.max_height {
        return Err(format!(
            "coded ({cw},{ch}) exceeds limits ({},{})",
            limits.max_width, limits.max_height
        ));
    }
    if dw > cw || dh > ch {
        return Err(format!("display ({dw},{dh}) exceeds coded ({cw},{ch})"));
    }
    if u64::from(cw).saturating_mul(u64::from(ch)) > limits.max_luma_samples {
        return Err(format!(
            "luma samples exceed ceiling {}",
            limits.max_luma_samples
        ));
    }
    for (label, src) in [
        ("sps", Some(&params.sps)),
        ("pps", Some(&params.pps)),
        ("vps", params.vps.as_ref()),
    ] {
        if let Some(src) = src {
            if src.range.is_empty() || src.range.end > params.inspected_bytes {
                return Err(format!(
                    "{label} range {:?} outside 0..{}",
                    src.range, params.inspected_bytes
                ));
            }
            let Some(slice) = bytes.get(src.range.clone()) else {
                return Err(format!("{label} range {:?} outside input", src.range));
            };
            if slice != src.bytes() {
                return Err(format!("{label} borrowed bytes diverged from source slice"));
            }
        }
    }
    match params.codec {
        ParameterCodec::Avc if params.vps.is_some() => {
            return Err("AVC tuple unexpectedly reported a VPS".to_string());
        }
        ParameterCodec::Hevc if params.vps.is_none() => {
            return Err("HEVC tuple missing required VPS".to_string());
        }
        _ => {}
    }
    Ok(OwnedParamSummary {
        container: params.container,
        track_id: params.track_id,
        track_number: params.track_number,
        codec: params.codec,
        coded_dimensions: params.coded_dimensions,
        display_dimensions: params.display_dimensions,
        bit_depth: params.bit_depth,
        profile: params.profile,
        level: params.level,
        vps_range: params.vps.as_ref().map(|v| v.range.clone()),
        sps_range: params.sps.range.clone(),
        pps_range: params.pps.range.clone(),
        inspected_bytes: params.inspected_bytes,
        inspected_units: params.inspected_units,
    })
}

fn evaluate_mutant(
    bytes: &[u8],
    end_of_source: bool,
    family_limits: &ProbeLimits,
    param_limits: ParameterLimits,
) -> Result<(OwnedFamily, Result<OwnedParamSummary, ParameterError>), String> {
    let family = verify_family_outcome(bytes, family_limits, probe(bytes, family_limits))?;
    let params = match probe_parameters(bytes, end_of_source, param_limits, || false) {
        Ok(report) => Ok(verify_parameters(bytes, param_limits, &report)?),
        Err(err) => Err(err),
    };
    Ok((family, params))
}

fn run_gauntlet(target_name: &'static str, rng_seed: u64, seeds: &[Seed], mutants: usize) {
    let mut rng = Rng::new(rng_seed);
    let mut tally = Tally::default();
    let mut failures: Vec<Failure> = Vec::new();
    let family_limits = ProbeLimits::default();
    let param_limits = ParameterLimits::default();

    for index in 0..mutants {
        let seed = &seeds[index % seeds.len()];
        let class = CLASSES[index % CLASSES.len()];
        let (mutation, bytes) = mutate_stacked(seed, seeds, class, &mut rng);
        let end_of_source = (index & 1) == 0;
        tally.note(&mutation);
        tally.count(class);
        if let Some((_, param_res)) = check(
            target_name,
            &seed.name,
            rng_seed,
            index,
            &mutation,
            &mut failures,
            || evaluate_mutant(&bytes, end_of_source, &family_limits, param_limits),
        ) {
            if param_res.is_ok() {
                tally.ok += 1;
            } else {
                tally.refused += 1;
            }
        }
    }

    report(target_name, &tally);
    assert_eq!(
        tally.mutants, mutants,
        "{target_name}: mutant count drifted"
    );
    assert!(
        tally.refused > 0,
        "{target_name}: expected malformed mutants to trigger typed refusals"
    );
    assert!(failures.is_empty(), "{target_name}: {failures:#?}");
}

#[test]
fn annex_b_probe_survives_malformed_gauntlet() {
    let seeds = vec![
        annex_b_seed("baseline.264", ANNEX_B_AVC),
        annex_b_seed("baseline_prefix.bin", BASELINE_PREFIX),
        annex_b_seed("high_cropped_prefix.bin", HIGH_CROPPED_PREFIX),
    ];
    run_gauntlet(
        "probe-annex-b",
        0x0F55_0053_0001_0001,
        &seeds,
        ANNEX_B_MUTANTS,
    );
}

#[test]
fn mp4_probe_survives_malformed_gauntlet() {
    let seeds: Vec<Seed> = MP4_FIXTURES
        .iter()
        .map(|(name, bytes)| mp4_seed(name, bytes))
        .collect();
    run_gauntlet("probe-mp4", 0x0F55_0053_0001_0002, &seeds, MP4_MUTANTS);
}

#[test]
fn matroska_probe_survives_malformed_gauntlet() {
    let mut seeds: Vec<Seed> = MKV_FIXTURES
        .iter()
        .map(|(name, bytes)| mkv_seed(name, bytes))
        .collect();
    for (name, bytes) in MKV_FIXTURES {
        let plain = without_mkv_crcs(bytes);
        seeds.push(mkv_seed(&format!("{name}:no-crc"), &plain));
    }
    run_gauntlet("probe-mkv", 0x0F55_0053_0001_0003, &seeds, MKV_MUTANTS);
}

#[test]
fn mixed_family_probe_survives_malformed_gauntlet() {
    let mut seeds = vec![
        Seed::new(
            "avc_i64.ts",
            TS_AVC[..TS_AVC.len().min(MAX_PROBE_BYTES)].to_vec(),
        ),
        Seed::new(
            "hevc_i64.ts",
            TS_HEVC[..TS_HEVC.len().min(MAX_PROBE_BYTES)].to_vec(),
        ),
        Seed::new(
            "gray_16x16_flat.jpg",
            JPEG_FLAT[..JPEG_FLAT.len().min(MAX_PROBE_BYTES)].to_vec(),
        ),
        mp4_seed("fragmented_av.mp4", MP4_FIXTURES[2].1),
        mkv_seed("avc_live.mkv", MKV_FIXTURES[1].1),
        annex_b_seed("baseline.264", ANNEX_B_AVC),
    ];
    for seed in &mut seeds {
        if seed.markers.is_empty() {
            seed.markers = vec![
                vec![0x47],
                b"ftyp".to_vec(),
                b"FLV".to_vec(),
                vec![0xFF, 0xD8, 0xFF],
                vec![0x1A, 0x45, 0xDF, 0xA3],
                vec![0x00, 0x00, 0x00, 0x01],
                vec![0x00, 0x00, 0x01],
            ];
        }
    }
    run_gauntlet(
        "probe-mixed-family",
        0x0F55_0053_0001_0004,
        &seeds,
        MIXED_FAMILY_MUTANTS,
    );
}

#[test]
fn hostile_headers_and_boundary_prefixes_fail_closed() {
    let family_limits = ProbeLimits::default();
    let param_limits = ParameterLimits::default();

    // Empty and 0..=24 byte all-zero / all-0xFF heads never panic.
    for fill in [0x00u8, 0xFFu8, 0x47u8, 0x1Au8] {
        for len in 0..=24 {
            let head = vec![fill; len];
            let fam = probe(&head, &family_limits);
            if len < MAX_PREFIX {
                assert_eq!(fam, ProbeOutcome::Insufficient { needed: MAX_PREFIX });
            }
            let _ = probe_parameters(&head, true, param_limits, || false);
            let _ = probe_parameters(&head, false, param_limits, || false);
        }
    }

    // Mutually exclusive overlapping signatures always report Contradictory.
    let mut jpeg_ftyp = [0u8; 24];
    jpeg_ftyp[..4].copy_from_slice(&[0xFF, 0xD8, 0xFF, 0xE0]);
    jpeg_ftyp[4..8].copy_from_slice(b"ftyp");
    assert_eq!(
        probe(&jpeg_ftyp, &family_limits),
        ProbeOutcome::Contradictory
    );

    let mut flv_ftyp = [0u8; 24];
    flv_ftyp[..4].copy_from_slice(b"FLV\x01");
    flv_ftyp[4..8].copy_from_slice(b"ftyp");
    assert_eq!(
        probe(&flv_ftyp, &family_limits),
        ProbeOutcome::Contradictory
    );

    let mut ebml_ftyp = [0u8; 24];
    ebml_ftyp[..4].copy_from_slice(&[0x1A, 0x45, 0xDF, 0xA3]);
    ebml_ftyp[4..8].copy_from_slice(b"ftyp");
    assert_eq!(
        probe(&ebml_ftyp, &family_limits),
        ProbeOutcome::Contradictory
    );

    let annex_b3_ftyp = b"\x00\x00\x01\x67ftypisomxxxx";
    assert_eq!(
        probe(annex_b3_ftyp, &family_limits),
        ProbeOutcome::Contradictory
    );

    let mut ts_ftyp = [0u8; TRANSPORT_PREFIX];
    ts_ftyp[0] = 0x47;
    ts_ftyp[188] = 0x47;
    ts_ftyp[4..8].copy_from_slice(b"ftyp");
    assert_eq!(probe(&ts_ftyp, &family_limits), ProbeOutcome::Contradictory);

    // Extended ISO-BMFF ftyp size edge values: u64::MAX, 23 (too small), 24 (valid), ordinary 15 (too small).
    let ext_max = b"\x00\x00\x00\x01ftyp\xff\xff\xff\xff\xff\xff\xff\xffisom\x00\x00\x00\x00";
    assert!(matches!(
        probe(ext_max, &family_limits),
        ProbeOutcome::Identified {
            container: ContainerKind::IsoBmff,
            brand: Some(b"isom"),
            ..
        }
    ));
    assert!(probe_parameters(ext_max, true, param_limits, || false).is_err());

    let ext_23 = b"\x00\x00\x00\x01ftyp\x00\x00\x00\x00\x00\x00\x00\x17isom\x00\x00\x00\x00";
    assert_eq!(probe(ext_23, &family_limits), ProbeOutcome::Unsupported);

    let ordinary_15 = b"\x00\x00\x00\x0fftypisom\x00\x00\x00\x00";
    assert_eq!(
        probe(ordinary_15, &family_limits),
        ProbeOutcome::Unsupported
    );

    // Huge EBML VINT / all-0xFF size fields fail closed without panicking.
    let hostile_ebml = [
        0x1A, 0x45, 0xDF, 0xA3, 0x01, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x18, 0x53, 0x80,
        0x67, 0x01, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    ];
    assert!(probe_parameters(&hostile_ebml, true, param_limits, || false).is_err());
    assert!(probe_parameters(&hostile_ebml, false, param_limits, || false).is_err());
}

#[test]
fn budget_tail_non_interference_holds_for_family_and_parameters() {
    let fixtures: &[&[u8]] = &[
        ANNEX_B_AVC,
        MP4_FIXTURES[2].1,
        MP4_FIXTURES[3].1,
        MKV_FIXTURES[0].1,
        MKV_FIXTURES[1].1,
        MKV_FIXTURES[2].1,
        TS_AVC,
    ];

    for &fixture in fixtures {
        if fixture.len() <= 64 {
            continue;
        }
        for budget in [12usize, 64, 189, 512, 1500] {
            if fixture.len() <= budget {
                continue;
            }
            let mut altered = fixture.to_vec();
            for byte in &mut altered[budget..] {
                *byte ^= 0xA5;
            }

            let fam_limits = ProbeLimits::new(budget);
            assert_eq!(
                probe(fixture, &fam_limits),
                probe(&altered, &fam_limits),
                "family probe observed bytes beyond budget={budget}"
            );

            let param_limits = ParameterLimits {
                max_bytes: budget,
                ..ParameterLimits::default()
            };
            for eof in [false, true] {
                assert_eq!(
                    probe_parameters(fixture, eof, param_limits, || false),
                    probe_parameters(&altered, eof, param_limits, || false),
                    "parameter probe observed bytes beyond budget={budget} (eof={eof})"
                );
            }
        }
    }
}

#[test]
fn source_generation_lease_validates_bounds_and_digests() -> Result<(), Box<dyn std::error::Error>>
{
    // Reject zero generation.
    assert_eq!(
        SourceGenerationLease::new(Generation(0), 64, None),
        Err(ProbeLeaseError::InvalidLease)
    );
    // Reject zero and oversized max_bytes.
    assert_eq!(
        SourceGenerationLease::new(Generation(1), 0, None),
        Err(ProbeLeaseError::InvalidLease)
    );
    assert_eq!(
        SourceGenerationLease::new(Generation(1), MAX_PROBE_BYTES + 1, None),
        Err(ProbeLeaseError::InvalidLease)
    );
    // Reject all-zero SHA-256, laboratory-quarantined SHA-256, and Blake3 digests.
    let zero_sha = ContentDigest::new(DigestAlgorithm::Sha256, [0u8; 32]);
    assert_eq!(
        SourceGenerationLease::new(Generation(1), 64, Some(zero_sha)),
        Err(ProbeLeaseError::InvalidLease)
    );
    let lab_sha = ContentDigest::new_laboratory(
        DigestAlgorithm::Sha256,
        ContentDigest::sha256(b"lab-fixture").bytes(),
    );
    assert_eq!(
        SourceGenerationLease::new(Generation(1), 64, Some(lab_sha)),
        Err(ProbeLeaseError::InvalidLease)
    );
    let blake3 = ContentDigest::new(
        DigestAlgorithm::Blake3,
        ContentDigest::sha256(b"not-sha256").bytes(),
    );
    assert_eq!(
        SourceGenerationLease::new(Generation(1), 64, Some(blake3)),
        Err(ProbeLeaseError::InvalidLease)
    );

    // Valid lease preserves fields exactly.
    let pinned = ContentDigest::sha256(b"hello-prefix");
    let lease = SourceGenerationLease::new(Generation(7), 256, Some(pinned))?;
    assert_eq!(lease.stream_generation(), Generation(7));
    assert_eq!(lease.max_bytes(), 256);
    assert_eq!(lease.expected_prefix_digest(), Some(pinned));
    Ok(())
}

#[test]
fn leased_family_probe_enforces_generation_bounds_digest_and_provenance()
-> Result<(), Box<dyn std::error::Error>> {
    let mp4_head = b"\x00\x00\x00\x18ftypavc1xxxx";
    let expected = ContentDigest::sha256(mp4_head);
    let lease = SourceGenerationLease::new(Generation(42), 64, Some(expected))?;
    let limits = ProbeLimits::new(64);

    let result = probe_leased_family(mp4_head, &lease, || Generation(42), &limits)?;
    assert_eq!(result.stream_generation(), Generation(42));
    assert_eq!(result.container(), ContainerKind::IsoBmff);
    assert_eq!(result.media(), MediaKind::Video);
    assert_eq!(result.brand(), Some(&b"avc1"[..]));
    assert_eq!(result.inspected_bytes(), mp4_head.len());
    assert_eq!(result.prefix_digest(), expected);
    assert!(!result.may_claim_source_evidence());

    // MPEG-TS and JPEG families under lease.
    let ts_lease = SourceGenerationLease::new(Generation(9), TRANSPORT_PREFIX, None)?;
    let ts_res = probe_leased_family(
        TS_AVC,
        &ts_lease,
        || Generation(9),
        &ProbeLimits::new(TRANSPORT_PREFIX),
    )?;
    assert_eq!(ts_res.container(), ContainerKind::MpegTs);
    assert_eq!(ts_res.inspected_bytes(), TRANSPORT_PREFIX);
    assert_eq!(
        ts_res.prefix_digest(),
        ContentDigest::sha256(&TS_AVC[..TRANSPORT_PREFIX])
    );
    assert!(!ts_res.may_claim_source_evidence());

    let jpg_lease = SourceGenerationLease::new(Generation(10), 64, None)?;
    let jpg_res = probe_leased_family(
        JPEG_FLAT,
        &jpg_lease,
        || Generation(10),
        &ProbeLimits::new(64),
    )?;
    assert_eq!(jpg_res.container(), ContainerKind::Jpeg);
    assert_eq!(jpg_res.media(), MediaKind::Image);
    assert!(!jpg_res.may_claim_source_evidence());

    // Widening limits past lease bound refuses with LeaseLimitExceeded.
    assert_eq!(
        probe_leased_family(mp4_head, &lease, || Generation(42), &ProbeLimits::new(65)),
        Err(ProbeLeaseError::LeaseLimitExceeded {
            lease_max_bytes: 64,
            requested_max_bytes: 65,
        })
    );

    // Directly constructed invalid ProbeLimits refuses with InvalidLease.
    assert_eq!(
        probe_leased_family(
            mp4_head,
            &lease,
            || Generation(42),
            &ProbeLimits { max_bytes: 0 }
        ),
        Err(ProbeLeaseError::InvalidLease)
    );
    assert_eq!(
        probe_leased_family(
            mp4_head,
            &lease,
            || Generation(42),
            &ProbeLimits {
                max_bytes: MAX_PROBE_BYTES + 1
            }
        ),
        Err(ProbeLeaseError::InvalidLease)
    );

    // Pre-probe stale generation refuses.
    assert_eq!(
        probe_leased_family(mp4_head, &lease, || Generation(43), &limits),
        Err(ProbeLeaseError::StaleGeneration {
            leased: Generation(42),
            current: Generation(43),
        })
    );

    // Mid-probe generation rotation (42 -> 43) and rollback (42 -> 41) refuse after probing.
    for rotated in [Generation(43), Generation(41)] {
        let calls = Cell::new(0u8);
        let err = probe_leased_family(
            mp4_head,
            &lease,
            || {
                let n = calls.get();
                calls.set(n + 1);
                if n == 0 { Generation(42) } else { rotated }
            },
            &limits,
        );
        assert_eq!(
            err,
            Err(ProbeLeaseError::StaleGeneration {
                leased: Generation(42),
                current: rotated,
            })
        );
        assert_eq!(calls.get(), 2);
    }

    // Prefix digest mismatch refuses on 1-bit flip.
    let mut flipped = *mp4_head;
    flipped[15] ^= 0x01;
    assert_eq!(
        probe_leased_family(&flipped, &lease, || Generation(42), &limits),
        Err(ProbeLeaseError::PrefixDigestMismatch {
            expected,
            actual: ContentDigest::sha256(&flipped),
        })
    );

    // Non-identified family outcomes map to typed ProbeFamilyRefusal variants.
    let unpinned = SourceGenerationLease::new(Generation(42), 64, None)?;
    assert_eq!(
        probe_leased_family(b"FLV", &unpinned, || Generation(42), &limits),
        Err(ProbeLeaseError::Family(ProbeFamilyRefusal::Insufficient {
            needed: MAX_PREFIX
        }))
    );
    assert_eq!(
        probe_leased_family(b"RIFFxxxxWAVE", &unpinned, || Generation(42), &limits),
        Err(ProbeLeaseError::Family(ProbeFamilyRefusal::Unsupported))
    );
    assert_eq!(
        probe_leased_family(
            b"\x00\x00\x01\x67ftypisom",
            &unpinned,
            || Generation(42),
            &limits
        ),
        Err(ProbeLeaseError::Family(ProbeFamilyRefusal::Contradictory))
    );
    Ok(())
}

#[test]
fn leased_parameter_probe_enforces_generation_cancellation_digest_and_provenance()
-> Result<(), Box<dyn std::error::Error>> {
    let cases: [(&str, &[u8], ContainerKind, ParameterCodec); 6] = [
        (
            "annex-b-avc",
            ANNEX_B_AVC,
            ContainerKind::AnnexB,
            ParameterCodec::Avc,
        ),
        (
            "mp4-avc",
            MP4_FIXTURES[2].1,
            ContainerKind::IsoBmff,
            ParameterCodec::Avc,
        ),
        (
            "mp4-hevc",
            MP4_FIXTURES[3].1,
            ContainerKind::IsoBmff,
            ParameterCodec::Hevc,
        ),
        (
            "mkv-avc",
            MKV_FIXTURES[0].1,
            ContainerKind::Matroska,
            ParameterCodec::Avc,
        ),
        (
            "mkv-live",
            MKV_FIXTURES[1].1,
            ContainerKind::Matroska,
            ParameterCodec::Avc,
        ),
        (
            "mkv-hevc",
            MKV_FIXTURES[2].1,
            ContainerKind::Matroska,
            ParameterCodec::Hevc,
        ),
    ];

    for (label, bytes, expected_container, expected_codec) in cases {
        let limits = ParameterLimits::default();
        let window = &bytes[..bytes.len().min(limits.max_bytes)];
        let lease = SourceGenerationLease::new(
            Generation(101),
            limits.max_bytes,
            Some(ContentDigest::sha256(window)),
        )?;
        let leased =
            probe_leased_parameters(bytes, &lease, || Generation(101), false, limits, || false)?;
        assert_eq!(leased.stream_generation(), Generation(101), "{label}");
        assert!(!leased.may_claim_source_evidence(), "{label}");
        assert_eq!(leased.parameters().container, expected_container, "{label}");
        assert_eq!(leased.parameters().codec, expected_codec, "{label}");
        assert_eq!(
            leased.prefix_digest(),
            ContentDigest::sha256(&bytes[..leased.parameters().inspected_bytes]),
            "{label}"
        );
        assert_eq!(
            leased.parameters().sps.bytes(),
            &bytes[leased.parameters().sps.range.clone()],
            "{label}"
        );
        assert_eq!(
            leased.parameters().pps.bytes(),
            &bytes[leased.parameters().pps.range.clone()],
            "{label}"
        );
    }

    // Widening limits past lease max_bytes fails closed.
    let tight_lease = SourceGenerationLease::new(Generation(5), 512, None)?;
    assert_eq!(
        probe_leased_parameters(
            MP4_FIXTURES[2].1,
            &tight_lease,
            || Generation(5),
            false,
            ParameterLimits {
                max_bytes: 1024,
                ..ParameterLimits::default()
            },
            || false,
        ),
        Err(ProbeLeaseError::LeaseLimitExceeded {
            lease_max_bytes: 512,
            requested_max_bytes: 1024,
        })
    );

    // Pre-probe and mid-probe stale generation refuse.
    let mp4 = MP4_FIXTURES[2].1;
    let lease = SourceGenerationLease::new(Generation(55), MAX_PROBE_BYTES, None)?;
    assert_eq!(
        probe_leased_parameters(
            mp4,
            &lease,
            || Generation(54),
            false,
            ParameterLimits::default(),
            || false,
        ),
        Err(ProbeLeaseError::StaleGeneration {
            leased: Generation(55),
            current: Generation(54),
        })
    );

    let gen_calls = Cell::new(0u8);
    assert_eq!(
        probe_leased_parameters(
            mp4,
            &lease,
            || {
                let n = gen_calls.get();
                gen_calls.set(n + 1);
                if n == 0 {
                    Generation(55)
                } else {
                    Generation(56)
                }
            },
            false,
            ParameterLimits::default(),
            || false,
        ),
        Err(ProbeLeaseError::StaleGeneration {
            leased: Generation(55),
            current: Generation(56),
        })
    );
    assert_eq!(gen_calls.get(), 2);

    // Prefix digest mismatch refuses before parameter parsing.
    let wrong_digest = ContentDigest::sha256(b"different-stream-bytes");
    let bad_digest_lease =
        SourceGenerationLease::new(Generation(55), MAX_PROBE_BYTES, Some(wrong_digest))?;
    assert_eq!(
        probe_leased_parameters(
            mp4,
            &bad_digest_lease,
            || Generation(55),
            false,
            ParameterLimits::default(),
            || false,
        ),
        Err(ProbeLeaseError::PrefixDigestMismatch {
            expected: wrong_digest,
            actual: ContentDigest::sha256(&mp4[..mp4.len().min(MAX_PROBE_BYTES)]),
        })
    );

    // Pre-probe and post-probe cancellation fail closed with Parameter(Cancelled).
    assert_eq!(
        probe_leased_parameters(
            mp4,
            &lease,
            || Generation(55),
            false,
            ParameterLimits::default(),
            || true,
        ),
        Err(ProbeLeaseError::Parameter(ParameterError::Cancelled))
    );

    let cancel_polls = Cell::new(0u32);
    assert_eq!(
        probe_leased_parameters(
            mp4,
            &lease,
            || Generation(55),
            false,
            ParameterLimits::default(),
            || {
                let n = cancel_polls.get();
                cancel_polls.set(n + 1);
                n >= 2
            },
        ),
        Err(ProbeLeaseError::Parameter(ParameterError::Cancelled))
    );
    Ok(())
}

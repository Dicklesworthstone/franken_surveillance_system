#![forbid(unsafe_code)]
//! FSS-045 (`fss-x4a.11.3`): Two-phase, leased, immutable-generation ONVIF Profile T Media2
//! configuration contract & CAPLOG E2E suite.

use std::time::Instant;

use fss_core::{
    BudgetVector, ContentDigest, EffectState, IdempotencyKey, OperationId, RegionId, RegionKind,
    RegionTree, ResourcePressure, RootAuthoritySpec, TimestampNs,
};
use fss_reference::onvif::profile_t::{
    ProfileTConfigError, ProfileTMediaPolicy, acquire_profile_t_lease,
    cancel_prepared_profile_t_config, commit_profile_t_config, encoder_config_generation_digest,
    prepare_profile_t_config, record_profile_t_adapter_accepted, record_profile_t_indeterminate,
    verify_profile_t_readback,
};
use fss_reference::onvif::wire::{
    ProfileTVideoEncoderConfig, VideoEncoding, get_media2_video_encoder_configurations_request,
    parse_media2_video_encoder_configurations,
};
use fss_runtime::authority::AuthorityCx;
use fss_runtime::effect::{EffectCoordError, EffectCoordinator};
use fss_runtime::lease::LeaseRegistry;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn emit_caplog(step: &str, duration_ms: u128, summary_json: &str) {
    println!(
        "CAPLOG {{\"step\":\"{step}\",\"verdict\":\"pass\",\"exit\":0,\"duration_ms\":{duration_ms},\"expected\":{summary_json},\"observed\":{summary_json}}}"
    );
}

fn make_authority(
    region: &str,
    caps: &[&str],
    now: TimestampNs,
) -> TestResult<(AuthorityCx, RegionTree)> {
    let budgets = BudgetVector::builder()
        .bytes(4 * 1024 * 1024)
        .storage_operations(512)
        .build()?;
    let spec = RootAuthoritySpec {
        trace_id: "trace:fss-045-profile-t".to_owned(),
        operation_id: OperationId::parse("operation:fss-045-root")?,
        principal: "operator:profile-t".to_owned(),
        capabilities: caps.iter().map(|s| (*s).to_owned()).collect(),
        deadline: Some(TimestampNs(now.0 + 60_000_000_000)),
        priority: 10,
        budgets,
        privacy_scope: "privacy:site-perimeter".to_owned(),
        retention_scope: "retention:standard".to_owned(),
        anchor_universe: ContentDigest::sha256(b"site:fss-045-test"),
        generation: 1,
    };
    Ok(AuthorityCx::root(
        spec,
        RegionId::new(region)?,
        RegionKind::Process,
        budgets,
        now,
    )?)
}

const PROFILE_ID: &str = "prof_main_t";
const ENCODER_ID: &str = "enc_main_0";

fn default_policy(policy_generation: u64) -> ProfileTMediaPolicy {
    ProfileTMediaPolicy {
        policy_generation,
        sensor_id: "sensor:front-profile-t".to_owned(),
        profile_token: PROFILE_ID.to_owned(),
        allowed_encodings: vec![VideoEncoding::H265, VideoEncoding::H264],
        width_range: (1280, 3840),
        height_range: (720, 2160),
        fps_millifps_range: (10_000, 30_000),
        max_bitrate_kbps: 8_192,
        gov_length_range: (15, 60),
        max_lease_ttl_ns: 60_000_000_000,
        require_audio_off: true,
    }
}

fn cfg_h264_1080p() -> ProfileTVideoEncoderConfig {
    ProfileTVideoEncoderConfig {
        token: ENCODER_ID.to_owned(),
        name: "MainEncoder".to_owned(),
        encoding: VideoEncoding::H264,
        width: 1920,
        height: 1080,
        quality_milli: 4_000,
        gov_length: Some(30),
        profile_name: Some("High".to_owned()),
        frame_rate_limit_millifps: 20_000,
        bitrate_limit_kbps: 4_096,
        constant_bitrate: Some(false),
        audio_encoder_present: false,
    }
}

fn cfg_h265_4k() -> ProfileTVideoEncoderConfig {
    ProfileTVideoEncoderConfig {
        token: ENCODER_ID.to_owned(),
        name: "MainEncoder".to_owned(),
        encoding: VideoEncoding::H265,
        width: 3840,
        height: 2160,
        quality_milli: 5_000,
        gov_length: Some(30),
        profile_name: Some("Main".to_owned()),
        frame_rate_limit_millifps: 30_000,
        bitrate_limit_kbps: 6_144,
        constant_bitrate: Some(true),
        audio_encoder_present: false,
    }
}

fn set_ok_xml() -> &'static [u8] {
    br#"<?xml version="1.0" encoding="UTF-8"?><s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:tr2="http://www.onvif.org/ver20/media/wsdl"><s:Body><tr2:SetVideoEncoderConfigurationResponse/></s:Body></s:Envelope>"#
}

fn get_configs_xml(
    enc: &str,
    w: u32,
    h: u32,
    fps: &str,
    kbps: u32,
    gov: u32,
    extra: &str,
) -> Vec<u8> {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?><s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:tr2="http://www.onvif.org/ver20/media/wsdl" xmlns:tt="http://www.onvif.org/ver10/schema"><s:Body><tr2:GetVideoEncoderConfigurationsResponse><tr2:Configurations token="enc_main_0" GovLength="{gov}" Profile="Main"><tt:Name>MainEncoder</tt:Name><tt:Encoding>{enc}</tt:Encoding><tt:Resolution><tt:Width>{w}</tt:Width><tt:Height>{h}</tt:Height></tt:Resolution><tt:Quality>5.0</tt:Quality><tt:RateControl ConstantBitRate="true"><tt:FrameRateLimit>{fps}</tt:FrameRateLimit><tt:BitrateLimit>{kbps}</tt:BitrateLimit></tt:RateControl>{extra}</tr2:Configurations></tr2:GetVideoEncoderConfigurationsResponse></s:Body></s:Envelope>"#
    )
    .into_bytes()
}

#[test]
fn fss_045_profile_t_hevc_prepare_commit_readback_verify_and_reconcile_e2e() -> TestResult {
    let start = Instant::now();
    let t0 = TimestampNs(5_000_000_000);
    let (auth, mut tree) = make_authority(
        "region:profile-t-owner",
        &[
            "CAP-CAMERA-SETTING-PREPARE-001",
            "CAP-CAMERA-SETTING-COMMIT-001",
        ],
        t0,
    )?;
    let mut leases = LeaseRegistry::new();
    let mut coord = EffectCoordinator::new();
    let binding = coord.binding();
    let policy = default_policy(1);

    // Wire request + parse check
    let get_req =
        get_media2_video_encoder_configurations_request(Some(&policy.profile_token)).unwrap();
    assert!(get_req.action().ends_with("/GetVideoEncoderConfigurations"));
    let parsed_list = parse_media2_video_encoder_configurations(&get_configs_xml(
        "H265", 3840, 2160, "30", 6144, 30, "",
    ))
    .unwrap();
    assert_eq!(parsed_list.len(), 1);
    assert_eq!(parsed_list[0].encoding, VideoEncoding::H265);
    assert_eq!(
        encoder_config_generation_digest(&parsed_list[0]),
        encoder_config_generation_digest(&cfg_h265_4k())
    );

    let lease = acquire_profile_t_lease(
        &mut leases,
        &policy,
        "region:profile-t-owner",
        30_000_000_000,
        t0,
    )
    .unwrap();

    // 1. Prepare -> Commit -> AdapterAccepted -> Read-back Verified (immutable config generation!)
    let prior = cfg_h264_1080p();
    let target = cfg_h265_4k();
    let prep = prepare_profile_t_config(
        &mut coord,
        &auth,
        &mut tree,
        &mut leases,
        &policy,
        &OperationId::parse("operation:profile-t-001").unwrap(),
        IdempotencyKey::parse("ikey:profile-t-001").unwrap(),
        &prior,
        target.clone(),
        lease.fence,
        TimestampNs(t0.0 + 1_000),
        ResourcePressure::Nominal,
    )
    .expect("prepare Profile T HEVC config");
    assert_ne!(prep.prior_config_generation, prep.target_config_generation);

    let mut comm = commit_profile_t_config(
        &mut coord,
        &auth,
        &tree,
        &mut leases,
        &policy,
        prep,
        TimestampNs(t0.0 + 2_000),
        ResourcePressure::Nominal,
    )
    .expect("commit Profile T config");

    record_profile_t_adapter_accepted(
        &mut coord,
        &mut comm,
        set_ok_xml(),
        TimestampNs(t0.0 + 3_000),
    )
    .expect("record SetVideoEncoderConfiguration accepted");
    assert_eq!(
        coord.state(&comm.committed).unwrap(),
        EffectState::AdapterAccepted
    );

    let readback_ok = get_configs_xml("H265", 3840, 2160, "30", 6144, 30, "");
    let receipt = verify_profile_t_readback(
        &mut coord,
        &mut tree,
        &auth,
        &policy,
        comm,
        &readback_ok,
        TimestampNs(t0.0 + 4_000),
    )
    .expect("verify Profile T readback");
    receipt.verify().expect("receipt verifies");
    assert_eq!(receipt.final_state, EffectState::Verified);
    assert_eq!(
        receipt.observed_config_generation,
        Some(receipt.target_config_generation)
    );
    assert!(receipt.audio_off_verified);

    // 2. Lost ACK -> Indeterminate -> reconciled via read-back without blind re-dispatch!
    let prep2 = prepare_profile_t_config(
        &mut coord,
        &auth,
        &mut tree,
        &mut leases,
        &policy,
        &OperationId::parse("operation:profile-t-002").unwrap(),
        IdempotencyKey::parse("ikey:profile-t-002").unwrap(),
        &prior,
        target,
        lease.fence,
        TimestampNs(t0.0 + 10_000),
        ResourcePressure::Nominal,
    )
    .unwrap();
    let comm2 = commit_profile_t_config(
        &mut coord,
        &auth,
        &tree,
        &mut leases,
        &policy,
        prep2,
        TimestampNs(t0.0 + 11_000),
        ResourcePressure::Nominal,
    )
    .unwrap();
    let (comm2_ret, indet) = record_profile_t_indeterminate(
        &mut coord,
        &mut tree,
        &auth,
        comm2,
        "socket closed waiting for SetVideoEncoderConfigurationResponse",
        TimestampNs(t0.0 + 12_000),
    )
    .unwrap();
    indet.verify().unwrap();
    assert_eq!(indet.final_state, EffectState::Indeterminate);

    let reconciled = verify_profile_t_readback(
        &mut coord,
        &mut tree,
        &auth,
        &policy,
        comm2_ret,
        &readback_ok,
        TimestampNs(t0.0 + 14_000),
    )
    .unwrap();
    reconciled.verify().unwrap();
    assert_eq!(reconciled.final_state, EffectState::Verified);

    // 3. Cooperative cancel before commit -> Cancelled!
    let prep3 = prepare_profile_t_config(
        &mut coord,
        &auth,
        &mut tree,
        &mut leases,
        &policy,
        &OperationId::parse("operation:profile-t-003").unwrap(),
        IdempotencyKey::parse("ikey:profile-t-003").unwrap(),
        &prior,
        cfg_h265_4k(),
        lease.fence,
        TimestampNs(t0.0 + 20_000),
        ResourcePressure::Nominal,
    )
    .unwrap();
    let cancelled = cancel_prepared_profile_t_config(
        &mut coord,
        &mut tree,
        &auth,
        prep3,
        ContentDigest::sha256(b"cancel-profile-t"),
        "cancelled prior to dispatch",
        TimestampNs(t0.0 + 21_000),
    )
    .unwrap();
    cancelled.verify().unwrap();
    assert_eq!(cancelled.final_state, EffectState::Cancelled);

    coord.check_all_terminal(&binding).unwrap();

    emit_caplog(
        "fss_045_profile_t_hevc_prepare_commit_readback_verify_and_reconcile_e2e",
        start.elapsed().as_millis(),
        "{\"verified_configs\":2,\"cancelled_configs\":1,\"hevc_generation_pinned\":true,\"audio_off_verified\":true}",
    );
    Ok(())
}

#[test]
fn fss_045_codec_downgrade_audio_violation_bitrate_clamp_and_stale_fence_fail_closed() -> TestResult
{
    let start = Instant::now();
    let t0 = TimestampNs(6_000_000_000);
    let (auth, mut tree) = make_authority(
        "region:profile-t-faults",
        &[
            "CAP-CAMERA-SETTING-PREPARE-001",
            "CAP-CAMERA-SETTING-COMMIT-001",
        ],
        t0,
    )?;
    let mut leases = LeaseRegistry::new();
    let mut coord = EffectCoordinator::new();
    let policy = default_policy(2);
    let lease = acquire_profile_t_lease(
        &mut leases,
        &policy,
        "region:profile-t-faults",
        20_000_000_000,
        t0,
    )
    .unwrap();

    let prior = cfg_h264_1080p();

    // 1. Disallowed codec (JPEG downgrade) rejected before prepare
    let mut bad_codec = cfg_h265_4k();
    bad_codec.encoding = VideoEncoding::Jpeg;
    assert!(matches!(
        prepare_profile_t_config(
            &mut coord,
            &auth,
            &mut tree,
            &mut leases,
            &policy,
            &OperationId::parse("operation:pt-bad-codec").unwrap(),
            IdempotencyKey::parse("ikey:pt-bad-codec").unwrap(),
            &prior,
            bad_codec,
            lease.fence,
            TimestampNs(t0.0 + 1_000),
            ResourcePressure::Nominal,
        ),
        Err(ProfileTConfigError::CodecNotAdmitted(VideoEncoding::Jpeg))
    ));

    // 2. INV-008: audio encoder attached rejected before prepare!
    let mut bad_audio = cfg_h265_4k();
    bad_audio.audio_encoder_present = true;
    assert_eq!(
        prepare_profile_t_config(
            &mut coord,
            &auth,
            &mut tree,
            &mut leases,
            &policy,
            &OperationId::parse("operation:pt-bad-audio").unwrap(),
            IdempotencyKey::parse("ikey:pt-bad-audio").unwrap(),
            &prior,
            bad_audio,
            lease.fence,
            TimestampNs(t0.0 + 2_000),
            ResourcePressure::Nominal,
        )
        .err(),
        Some(ProfileTConfigError::AudioOptInRequired)
    );

    // 3. Over-ceiling bitrate rejected before prepare!
    let mut bad_bps = cfg_h265_4k();
    bad_bps.bitrate_limit_kbps = 16_384;
    assert!(matches!(
        prepare_profile_t_config(
            &mut coord,
            &auth,
            &mut tree,
            &mut leases,
            &policy,
            &OperationId::parse("operation:pt-bad-bps").unwrap(),
            IdempotencyKey::parse("ikey:pt-bad-bps").unwrap(),
            &prior,
            bad_bps,
            lease.fence,
            TimestampNs(t0.0 + 3_000),
            ResourcePressure::Nominal,
        ),
        Err(ProfileTConfigError::ConfigOutOfPolicy(_))
    ));

    // 4. Camera silently downgrades H265 -> H264 on read-back -> DeviceConfigDriftRejected!
    let prep = prepare_profile_t_config(
        &mut coord,
        &auth,
        &mut tree,
        &mut leases,
        &policy,
        &OperationId::parse("operation:pt-drift").unwrap(),
        IdempotencyKey::parse("ikey:pt-drift").unwrap(),
        &prior,
        cfg_h265_4k(),
        lease.fence,
        TimestampNs(t0.0 + 4_000),
        ResourcePressure::Nominal,
    )
    .unwrap();
    let comm = commit_profile_t_config(
        &mut coord,
        &auth,
        &tree,
        &mut leases,
        &policy,
        prep,
        TimestampNs(t0.0 + 5_000),
        ResourcePressure::Nominal,
    )
    .unwrap();
    let downgraded_readback = get_configs_xml("H264", 1920, 1080, "30", 6144, 30, "");
    assert!(matches!(
        verify_profile_t_readback(
            &mut coord,
            &mut tree,
            &auth,
            &policy,
            comm,
            &downgraded_readback,
            TimestampNs(t0.0 + 6_000),
        ),
        Err(ProfileTConfigError::DeviceConfigDriftRejected(_))
    ));

    // 5. Stale lease fence after revocation refuses commit!
    let prep_stale = prepare_profile_t_config(
        &mut coord,
        &auth,
        &mut tree,
        &mut leases,
        &policy,
        &OperationId::parse("operation:pt-stale").unwrap(),
        IdempotencyKey::parse("ikey:pt-stale").unwrap(),
        &prior,
        cfg_h265_4k(),
        lease.fence,
        TimestampNs(t0.0 + 7_000),
        ResourcePressure::Nominal,
    )
    .unwrap();
    leases.revoke(&lease.id).unwrap();
    assert!(matches!(
        commit_profile_t_config(
            &mut coord,
            &auth,
            &tree,
            &mut leases,
            &policy,
            prep_stale,
            TimestampNs(t0.0 + 8_000),
            ResourcePressure::Nominal,
        ),
        Err(ProfileTConfigError::Coordinator(
            EffectCoordError::Fence { .. }
        ))
    ));

    emit_caplog(
        "fss_045_codec_downgrade_audio_violation_bitrate_clamp_and_stale_fence_fail_closed",
        start.elapsed().as_millis(),
        "{\"codec_downgrade_blocked\":true,\"audio_binding_blocked\":true,\"readback_drift_blocked\":true,\"stale_fence_blocked\":true}",
    );
    Ok(())
}

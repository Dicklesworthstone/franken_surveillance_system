#![forbid(unsafe_code)]

use super::*;

pub(crate) fn args() -> Vec<OsString> {
    [
        "--root",
        "/owner/private/archive",
        "--pins",
        "/owner/private/pins",
        "--peer",
        "127.0.0.1:8554",
        "--authority",
        "camera.test:8554",
        "--presentation",
        "/camera/main",
        "--control-root",
        "/camera",
        "--sensor-id",
        "sensor:camera",
        "--stream-id",
        "stream:main",
        "--generation",
        "1",
        "--ingress",
        "1",
        "--ssrc",
        "7",
        "--anchor",
        "sha256:1111111111111111111111111111111111111111111111111111111111111111",
        "--receive-clock",
        "sha256:2222222222222222222222222222222222222222222222222222222222222222",
        "--timing-evidence",
        "sha256:3333333333333333333333333333333333333333333333333333333333333333",
        "--journal-id",
        "sha256:4444444444444444444444444444444444444444444444444444444444444444",
        "--frame-duration-ticks",
        "3600",
        "--stop-after-pictures",
        "2",
        "--owner-authorized",
        "yes",
        "--plaintext",
        "yes",
        "--retain-originals",
        "yes",
    ]
    .into_iter()
    .map(OsString::from)
    .collect()
}

pub(crate) fn set(args: &mut Vec<OsString>, key: &str, value: &str) {
    if let Some(index) = args.iter().position(|arg| arg == key) {
        args[index + 1] = OsString::from(value);
    } else {
        args.push(OsString::from(key));
        args.push(OsString::from(value));
    }
}

#[test]
fn source_lookahead_requires_explicit_scope_and_has_distinct_approval() -> Result<(), &'static str>
{
    for codec in ["avc", "hevc"] {
        source_lookahead_for_codec(codec)?;
    }
    Ok(())
}

fn source_lookahead_for_codec(codec: &str) -> Result<(), &'static str> {
    let mut input = args();
    set(&mut input, "--codec", codec);
    let fixed = Options::parse(&input)?;
    set(&mut input, "--source-duration-max-ticks", "6000");
    assert!(Options::parse(&input).is_err());
    set(&mut input, "--source-no-reorder", "yes");
    let variable = Options::parse(&input)?;
    assert_ne!(variable.digest()?, fixed.digest()?);
    assert_ne!(
        variable.catalog_scope().decode_clock,
        fixed.catalog_scope().decode_clock
    );
    assert!(
        variable
            .preview()?
            .contains("source-lookahead-relative-dts-asserted-no-reorder")
    );
    assert!(
        variable
            .preview()?
            .contains("\"source_duration_max_ticks\":6000")
    );
    for (key, value) in [
        ("--source-duration-max-ticks", "0"),
        ("--source-duration-max-ticks", "90001"),
        ("--source-no-reorder", "no"),
        ("--max-reorder-pictures", "1"),
    ] {
        let mut refused = input.clone();
        set(&mut refused, key, value);
        assert!(Options::parse(&refused).is_err(), "accepted {key}={value}");
    }
    let approved = variable.digest()?;
    set(&mut input, "--approve", &approved.to_text());
    set(&mut input, "--source-duration-max-ticks", "7000");
    assert_ne!(Options::parse(&input)?.digest()?, approved);
    Ok(())
}

#[test]
fn hevc_source_timing_cannot_reuse_an_avc_or_fixed_cadence_approval() -> Result<(), &'static str> {
    let mut input = args();
    set(&mut input, "--source-duration-max-ticks", "6000");
    set(&mut input, "--source-no-reorder", "yes");
    let avc = Options::parse(&input)?;
    set(&mut input, "--codec", "hevc");
    let hevc = Options::parse(&input)?;
    assert_ne!(hevc.digest()?, avc.digest()?);
    assert_ne!(
        hevc.catalog_scope().decode_clock,
        avc.catalog_scope().decode_clock
    );
    assert!(
        hevc.preview()?
            .contains("source-lookahead-relative-dts-asserted-no-reorder")
    );
    assert!(hevc.preview()?.contains("unwitnessed-tail-omitted"));
    set(&mut input, "--approve", &avc.digest()?.to_text());
    assert_ne!(Options::parse(&input)?.digest()?, avc.digest()?);
    // Source-duration mode retains the existing separate refusal of recorder replay.
    set(&mut input, "--replay-start", "20261101T120000Z");
    set(&mut input, "--replay-end", "20261101T120100Z");
    assert!(Options::parse(&input).is_err());
    Ok(())
}

#[test]
fn automatic_ssrc_has_distinct_approval_clock_and_explicit_unobserved_state()
-> Result<(), &'static str> {
    for codec in ["avc", "hevc"] {
        let mut input = args();
        set(&mut input, "--codec", codec);
        set(&mut input, "--ssrc", "0");
        let pinned = Options::parse(&input)?;
        assert_eq!(pinned.binding().ssrc_policy(), SsrcPolicy::Pinned);
        set(&mut input, "--ssrc", "auto");
        let auto = Options::parse(&input)?;
        assert_eq!(auto.binding().ssrc_policy(), SsrcPolicy::LearnOnce);
        assert_ne!(auto.digest()?, pinned.digest()?);
        assert_ne!(
            auto.catalog_scope().decode_clock,
            pinned.catalog_scope().decode_clock
        );
        assert_eq!(auto.recording.scope, pinned.recording.scope);
        let preview = auto.preview()?;
        assert!(preview.contains("unknown_until_session_observation"));
        assert!(preview.contains("learn_once_from_setup_or_selected_rtp"));
        assert!(!preview.contains("\"ssrc\":0"));
        assert!(pinned.preview()?.contains("\"ssrc\":0"));
        set(&mut input, "--approve", &auto.digest()?.to_text());
        assert_eq!(Options::parse(&input)?.digest()?, auto.digest()?);
        for invalid in ["AUTO", "learn", "-1", "4294967296"] {
            set(&mut input, "--ssrc", invalid);
            assert!(Options::parse(&input).is_err());
        }
    }
    Ok(())
}

#[test]
fn hevc_exact_payload_changes_approval_under_the_explicit_selection_policy()
-> Result<(), &'static str> {
    for ssrc in ["7", "auto"] {
        let mut input = args();
        set(&mut input, "--codec", "hevc");
        set(&mut input, "--ssrc", ssrc);
        set(&mut input, "--payload-type", "98");
        let selected = Options::parse(&input)?;
        assert!(selected.policy().contains("hevc-exact-selected-payload:"));
        assert!(!selected.policy().contains("hevc-single-exact-offer:"));
        let approval = selected.digest()?;
        set(&mut input, "--approve", &approval.to_text());
        set(&mut input, "--payload-type", "99");
        let changed = Options::parse(&input)?;
        assert_eq!(changed.approve, Some(approval));
        assert_ne!(changed.digest()?, approval);
        assert_eq!(selected.recording_config().payload_type, 98);
        assert_eq!(changed.recording_config().payload_type, 99);
    }
    Ok(())
}

#[test]
fn preview_requires_disclosure_permission_and_preserves_recording_identity()
-> Result<(), &'static str> {
    let original = Options::parse(&args())?;
    assert!(original.live_preview.is_none());
    let mut input = args();
    set(&mut input, "--preview-port", "0");
    assert!(Options::parse(&input).is_err());
    set(&mut input, "--allow-local-unredacted-preview", "no");
    assert!(Options::parse(&input).is_err());
    set(&mut input, "--allow-local-unredacted-preview", "yes");
    let enabled = Options::parse(&input)?;
    assert_ne!(original.digest()?, enabled.digest()?);
    assert_eq!(original.recording.scope, enabled.recording.scope);
    assert_eq!(original.catalog_scope(), enabled.catalog_scope());
    assert_eq!(original.pin_scope(), enabled.pin_scope());
    assert!(enabled.authentication.is_none());
    assert!(
        enabled
            .preview()?
            .contains("\"privacy\":\"explicit-local-unredacted\"")
    );
    set(&mut input, "--approve", &enabled.digest()?.to_text());
    assert_eq!(Options::parse(&input)?.digest()?, enabled.digest()?);
    let mut stray = args();
    set(&mut stray, "--allow-local-unredacted-preview", "yes");
    assert!(Options::parse(&stray).is_err());
    Ok(())
}

#[test]
fn every_preview_resource_limit_is_approval_bound_and_hard_bounded() -> Result<(), &'static str> {
    let mut input = args();
    set(&mut input, "--preview-port", "0");
    set(&mut input, "--allow-local-unredacted-preview", "yes");
    let original = Options::parse(&input)?;
    for (key, value) in [
        ("--preview-port", "8555"),
        ("--preview-max-clients", "2"),
        ("--preview-max-bytes", "8388608"),
        ("--preview-max-fragment-bytes", "1048576"),
        ("--preview-max-output-bytes", "1048576"),
        ("--preview-max-age-ms", "1000"),
    ] {
        let mut changed = input.clone();
        set(&mut changed, key, value);
        let plan = Options::parse(&changed)?;
        assert_ne!(plan.digest()?, original.digest()?, "{key}");
        assert_eq!(plan.catalog_scope(), original.catalog_scope());
    }
    for (key, value) in [
        ("--preview-port", "65536"),
        ("--preview-max-clients", "17"),
        ("--preview-max-bytes", "67108865"),
        ("--preview-max-fragment-bytes", "8388609"),
        ("--preview-max-output-bytes", "1073741825"),
        ("--preview-max-age-ms", "60001"),
    ] {
        let mut changed = input.clone();
        set(&mut changed, key, value);
        assert!(Options::parse(&changed).is_err(), "{key}");
    }
    set(&mut input, "--preview-max-fragment-bytes", "1024");
    assert_eq!(
        Options::parse(&input)?
            .live_preview
            .ok_or("preview missing")?
            .limits
            .max_initialization_bytes,
        1024
    );
    Ok(())
}

#[test]
fn exact_approval_excludes_only_approval_itself_and_argument_order() {
    let mut input = args();
    let options = Options::parse(&input).expect("valid plan");
    let approval = options.digest().expect("approval");
    set(&mut input, "--approve", &approval.to_text());
    let approved = Options::parse(&input).expect("approved plan");
    assert_eq!(approved.approve, Some(approval));
    assert_eq!(approved.digest().expect("same plan"), approval);
    let reversed: Vec<_> = input
        .as_chunks::<2>()
        .0
        .iter()
        .rev()
        .flat_map(|pair| pair.iter().cloned())
        .collect();
    assert_eq!(
        Options::parse(&reversed)
            .expect("reordered")
            .digest()
            .expect("digest"),
        approval
    );
    assert!(
        options
            .preview()
            .expect("preview")
            .contains("\"effects\":\"none-until-exact-approval\"")
    );
}

#[test]
fn all_operator_effect_inputs_change_approval() {
    let baseline = Options::parse(&args())
        .expect("plan")
        .digest()
        .expect("digest");
    for (key, value) in [
        ("--root", "/owner/private/another-archive"),
        ("--pins", "/owner/private/another-journal"),
        ("--peer", "127.0.0.2:8554"),
        ("--authority", "other.test:8554"),
        ("--presentation", "/camera/sub"),
        ("--control-root", "/"),
        ("--sensor-id", "sensor:other"),
        ("--stream-id", "stream:other"),
        ("--generation", "2"),
        ("--ingress", "2"),
        ("--ssrc", "8"),
        (
            "--anchor",
            "sha256:5555555555555555555555555555555555555555555555555555555555555555",
        ),
        (
            "--receive-clock",
            "sha256:5555555555555555555555555555555555555555555555555555555555555555",
        ),
        (
            "--timing-evidence",
            "sha256:5555555555555555555555555555555555555555555555555555555555555555",
        ),
        (
            "--journal-id",
            "sha256:5555555555555555555555555555555555555555555555555555555555555555",
        ),
        ("--frame-duration-ticks", "3000"),
        ("--stop-after-pictures", "3"),
        ("--principal", "principal:other"),
        ("--payload-type", "97"),
        ("--media-index", "1"),
        ("--rtp-channel", "2"),
        ("--timeout-ms", "20000"),
        ("--drain-timeout-ms", "5000"),
        ("--connect-timeout-ms", "1000"),
        ("--response-timeout-ms", "1000"),
        ("--max-steps", "10000"),
        ("--max-report-bytes", "131072"),
        ("--max-source-bytes", "8388608"),
        ("--max-io-calls", "10000"),
        ("--read-bytes", "1024"),
        ("--max-window-pictures", "64"),
        ("--max-windows", "16"),
        ("--max-storage-bytes", "268435456"),
        ("--max-storage-pause-ms", "1000"),
    ] {
        let mut input = args();
        set(&mut input, key, value);
        let changed = Options::parse(&input).unwrap_or_else(|reason| panic!("{key}: {reason}"));
        assert_ne!(changed.digest().expect("digest"), baseline, "{key}");
    }
}

#[test]
fn native_default_changes_cannot_reuse_an_approval() {
    let original = Options::parse(&args())
        .expect("plan")
        .digest()
        .expect("digest");
    let mut changed = Options::parse(&args()).expect("plan");
    changed.media.syntax.max_reference_frames -= 1;
    assert_ne!(changed.digest().expect("digest"), original);
    let mut changed = Options::parse(&args()).expect("plan");
    changed.recording.limits.max_age_ns -= 1;
    assert_ne!(changed.digest().expect("digest"), original);
    let mut changed = Options::parse(&args()).expect("plan");
    changed.pin_limits.max_records -= 1;
    assert_ne!(changed.digest().expect("digest"), original);
    let mut changed = Options::parse(&args()).expect("plan");
    changed.work.max_graph_objects -= 1;
    assert_ne!(changed.digest().expect("digest"), original);
    let mut changed = Options::parse(&args()).expect("plan");
    changed.publication.spool.max_objects -= 1;
    assert_ne!(changed.digest().expect("digest"), original);
}

#[test]
fn malformed_or_credential_bearing_routes_fail_before_effects() {
    for (key, value) in [
        ("--peer", "camera.test:8554"),
        ("--peer", "0.0.0.0:8554"),
        ("--peer", "239.1.2.3:8554"),
        ("--peer", "127.0.0.1:0"),
        ("--authority", "user:password@camera.test"),
        ("--authority", "camera.test:0"),
        ("--authority", "camera.test:70000"),
        ("--authority", "camera.test:8554:8555"),
        ("--authority", "-bad.test"),
        ("--authority", "camera..test"),
        ("--authority", "[not-ipv6]:8554"),
        ("--presentation", "/outside"),
        ("--presentation", "/camera/../elsewhere"),
        ("--presentation", "/camera/%2e%2e/elsewhere"),
        ("--presentation", "/camera/main\r\nAuthorization: secret"),
        ("--control-root", "/camera?token=secret"),
    ] {
        let mut input = args();
        set(&mut input, key, value);
        assert!(Options::parse(&input).is_err(), "{key}");
    }
}

#[test]
fn admitted_exact_presentation_routes_preserve_identity_and_private_query_redaction()
-> Result<(), &'static str> {
    for codec in ["avc", "hevc"] {
        let mut query = args();
        set(&mut query, "--codec", codec);
        let original = Options::parse(&query)?.digest()?;
        set(&mut query, "--presentation", "/camera?token=secret");
        let plan = Options::parse(&query)?;
        assert_eq!(
            plan.protocol.presentation_uri,
            "rtsp://camera.test:8554/camera?token=secret"
        );
        assert_ne!(plan.digest()?, original);
        let preview = plan.preview()?;
        assert!(preview.contains("\"presentation_uri\":\"[redacted]\""));
        assert!(preview.contains("\"control_root_uri\":\"[redacted]\""));
        assert!(!preview.contains("token=secret"));
        assert!(
            preview.contains(
                &ContentDigest::sha256(plan.protocol.presentation_uri.as_bytes()).to_text()
            )
        );
        set(&mut query, "--presentation", "/camera?token=different");
        assert_ne!(Options::parse(&query)?.digest()?, plan.digest()?);

        let mut repeated_separator = args();
        set(&mut repeated_separator, "--codec", codec);
        set(&mut repeated_separator, "--presentation", "/camera//main");
        let plan = Options::parse(&repeated_separator)?;
        assert_eq!(
            plan.protocol.presentation_uri,
            "rtsp://camera.test:8554/camera//main"
        );
        assert!(
            plan.preview()?
                .contains("rtsp://camera.test:8554/camera//main")
        );
        set(&mut repeated_separator, "--presentation", "/camera/main");
        assert_ne!(
            Options::parse(&repeated_separator)?.digest()?,
            plan.digest()?
        );
    }
    Ok(())
}

#[test]
fn archive_and_journal_paths_cannot_alias_or_nest_lexically() {
    for (key, value) in [
        ("--root", "."),
        ("--root", "/"),
        ("--root", "relative"),
        ("--root", "/owner/./archive"),
        ("--root", "/owner/private/../archive"),
        ("--root", "/owner/private/pins"),
        ("--root", "/owner/private/pins/archive"),
        ("--pins", "/owner/private/archive/journal"),
        ("--pins", "/owner/private/archive"),
        ("--pins", "/owner/private/archive/"),
        ("--pins", "/owner/private/\nsecret"),
    ] {
        let mut input = args();
        set(&mut input, key, value);
        assert!(Options::parse(&input).is_err(), "{key}");
    }
}

#[test]
fn acknowledgements_unknown_options_and_duplicates_fail_closed() {
    for (key, value) in [
        ("--owner-authorized", "no"),
        ("--plaintext", "no"),
        ("--retain-originals", "no"),
        ("--credentials", "secret"),
        ("--generation", "0"),
        ("--ingress", "0"),
        ("--ssrc", "4294967296"),
        (
            "--journal-id",
            "sha256:0000000000000000000000000000000000000000000000000000000000000000",
        ),
        (
            "--timing-evidence",
            "blake3:1111111111111111111111111111111111111111111111111111111111111111",
        ),
        ("--stop-after-pictures", "-1"),
        ("--frame-duration-ticks", "+3600"),
    ] {
        let mut input = args();
        set(&mut input, key, value);
        assert!(Options::parse(&input).is_err(), "{key}");
    }
    let mut input = args();
    input.extend([OsString::from("--generation"), OsString::from("1")]);
    assert!(Options::parse(&input).is_err());
    input.pop();
    assert!(Options::parse(&input).is_err());
    assert!(Options::parse(&vec![OsString::from("x"); MAX_ARGUMENTS + 2]).is_err());
}

#[test]
fn runtime_and_storage_reservations_have_finite_hard_bounds() {
    for (key, value) in [
        ("--frame-duration-ticks", "0"),
        ("--frame-duration-ticks", "90001"),
        ("--stop-after-pictures", "0"),
        ("--stop-after-pictures", "4097"),
        ("--max-window-pictures", "257"),
        ("--max-windows", "129"),
        ("--read-bytes", "4097"),
        ("--max-source-bytes", "268435457"),
        ("--max-steps", "1000001"),
        ("--timeout-ms", "600001"),
        ("--drain-timeout-ms", "60001"),
        ("--max-storage-pause-ms", "60001"),
        ("--max-storage-bytes", "1073741825"),
        ("--max-report-bytes", "131071"),
        ("--rtp-channel", "255"),
    ] {
        let mut input = args();
        set(&mut input, key, value);
        assert!(Options::parse(&input).is_err(), "{key}");
    }
}

#[test]
fn timing_identity_binds_source_epoch_and_declared_cadence() {
    let first = Options::parse(&args()).expect("plan");
    for (key, value) in [
        ("--generation", "2"),
        ("--ingress", "2"),
        ("--ssrc", "8"),
        ("--frame-duration-ticks", "3000"),
        (
            "--receive-clock",
            "sha256:5555555555555555555555555555555555555555555555555555555555555555",
        ),
        (
            "--timing-evidence",
            "sha256:5555555555555555555555555555555555555555555555555555555555555555",
        ),
    ] {
        let mut input = args();
        set(&mut input, key, value);
        let next = Options::parse(&input).expect("other timing");
        assert_ne!(
            first.archive.namespace.digest(),
            next.archive.namespace.digest(),
            "{key}"
        );
        assert_ne!(
            first.archive.namespace.scope().decode_clock,
            next.archive.namespace.scope().decode_clock,
            "{key}",
        );
    }
}

#[test]
fn explicit_ipv6_authority_and_peer_are_supported_without_dns() {
    let mut input = args();
    set(&mut input, "--peer", "[::1]:8554");
    set(&mut input, "--authority", "[::1]:8554");
    let plan = Options::parse(&input).expect("IPv6 loopback");
    assert_eq!(
        plan.binding.peer(),
        "[::1]:8554".parse::<SocketAddr>().expect("address")
    );
    assert_eq!(plan.binding.authority(), "[::1]:8554");
}

#[test]
fn full_width_ingress_is_preserved_in_binding_and_json_string() {
    for ingress in [u128::from(u64::MAX) + 1, (1_u128 << 127) | 7, u128::MAX] {
        let decimal = ingress.to_string();
        let mut input = args();
        set(&mut input, "--ingress", &decimal);
        let plan = Options::parse(&input).expect("full native ingress width");
        assert_eq!(plan.binding.key().ingress, ingress);
        let preview = plan.preview().expect("exact preview");
        assert!(preview.contains(&format!("\"ingress\":\"{decimal}\"")));
        assert_eq!(preview.matches("\"ingress\":").count(), 1);
    }
}

#[test]
fn ingress_high_half_changes_approval_and_decode_clock() {
    let baseline = Options::parse(&args()).expect("baseline");
    let approval = baseline.digest().expect("baseline approval");
    let clock = baseline.archive.namespace.scope().decode_clock;
    let mut previous_approval = approval;
    let mut previous_clock = clock;
    for ingress in [(1_u128 << 64) | 1, (1_u128 << 127) | 1] {
        let mut input = args();
        set(&mut input, "--ingress", &ingress.to_string());
        set(&mut input, "--approve", &approval.to_text());
        let plan = Options::parse(&input).expect("distinct high half");
        let changed_approval = plan.digest().expect("full width approval");
        let changed_clock = plan.archive.namespace.scope().decode_clock;
        assert_ne!(Some(changed_approval), plan.approve);
        assert_ne!(changed_approval, previous_approval);
        assert_ne!(changed_clock, clock);
        assert_ne!(changed_clock, previous_clock);
        assert_ne!(
            plan.archive.namespace.digest(),
            baseline.archive.namespace.digest()
        );
        previous_approval = changed_approval;
        previous_clock = changed_clock;
    }
}

#[test]
fn ingress_refuses_overflow_zero_signs_and_nondecimal_input() {
    for value in [
        "340282366920938463463374607431768211456",
        "0",
        "-1",
        "+1",
        " 1",
        "1 ",
        "1_0",
        "0x01",
        "١",
    ] {
        let mut input = args();
        set(&mut input, "--ingress", value);
        assert!(Options::parse(&input).is_err(), "{value}");
    }
}

#[test]
fn digest_scope_and_legacy_policy_require_exact_new_approval() -> Result<(), &'static str> {
    let mut input = args();
    let unsigned = Options::parse(&input)?.digest()?;
    set(&mut input, "--credential-file", "/owner/secrets/camera");
    set(&mut input, "--auth-realm", "private camera realm");
    let options = Options::parse(&input)?;
    let expected = options.digest()?;
    assert_ne!(expected, unsigned);
    let preview = options.preview()?;
    assert!(!preview.contains("private camera realm"));
    assert!(preview.contains("\"authentication\":\"digest\""));
    assert!(preview.contains("\"credentials_read\":false"));
    assert!(!options.live_config().digest_policy.allow_legacy_md5);
    for (key, value) in [
        ("--credential-file", "/owner/secrets/other-camera"),
        ("--auth-realm", "other realm"),
        ("--legacy-md5", "yes"),
    ] {
        let mut changed = input.clone();
        set(&mut changed, key, value);
        assert_ne!(Options::parse(&changed)?.digest()?, expected);
    }
    set(&mut input, "--legacy-md5", "yes");
    let qop = Options::parse(&input)?.digest()?;
    set(&mut input, "--legacy-no-qop", "yes");
    assert_ne!(Options::parse(&input)?.digest()?, qop);
    Ok(())
}

#[test]
fn incomplete_or_unsafe_digest_configuration_is_refused_without_effects() {
    for (key, value) in [
        ("--auth-realm", "camera"),
        ("--credential-file", "/owner/secrets/camera"),
        ("--legacy-md5", "yes"),
        ("--legacy-no-qop", "yes"),
    ] {
        let mut input = args();
        set(&mut input, key, value);
        assert!(Options::parse(&input).is_err());
    }
    for (key, value) in [
        ("--credential-file", "relative"),
        ("--credential-file", "/owner/private/archive/camera"),
        ("--credential-file", "/owner/private/pins/camera"),
        ("--auth-realm", "camera\r\nInjected: value"),
        ("--legacy-md5", "true"),
        ("--legacy-no-qop", "yes"),
    ] {
        let mut input = args();
        set(&mut input, "--credential-file", "/owner/secrets/camera");
        set(&mut input, "--auth-realm", "camera");
        set(&mut input, key, value);
        assert!(Options::parse(&input).is_err(), "{key}");
    }
}

#[test]
fn codec_selection_preserves_avc_approval_and_separates_hevc_custody() -> Result<(), &'static str> {
    let mut input = args();
    let original = Options::parse(&input)?;
    let approval = original.digest()?;
    set(&mut input, "--codec", "avc");
    assert_eq!(Options::parse(&input)?.digest()?, approval);
    set(&mut input, "--codec", "hevc");
    let selected = Options::parse(&input)?;
    assert_ne!(selected.digest()?, approval);
    assert_ne!(
        selected.catalog_scope().decode_clock,
        original.catalog_scope().decode_clock
    );
    assert_ne!(
        selected.pin_scope().archive_namespace,
        original.pin_scope().archive_namespace
    );
    assert_eq!(
        selected.pin_scope().archive_namespace,
        selected.hevc_archive_config()?.namespace.digest()
    );
    assert_eq!(selected.hevc_recording_config()?.payload_type, 96);
    assert!(selected.preview()?.contains("\"codec\":\"hevc\""));
    assert!(original.hevc_live_config().is_err());
    for codec in ["auto", "h265", "HEVC", "jpeg"] {
        set(&mut input, "--codec", codec);
        assert!(Options::parse(&input).is_err());
    }
    Ok(())
}

#[test]
fn hevc_effective_native_limits_and_source_witness_policy_bind_approval() -> Result<(), &'static str>
{
    let mut input = args();
    set(&mut input, "--codec", "hevc");
    let baseline = Options::parse(&input)?.digest()?;
    let mutations: [fn(&mut HevcPlan); 5] = [
        |p| p.reorder.max_bytes -= 1,
        |p| p.reconstruction.max_fragment_packets -= 1,
        |p| p.assembly.max_source_spans -= 1,
        |p| p.configuration.max_parameter_bytes -= 1,
        |p| p.configuration.max_luma_samples -= 1,
    ];
    for mutate in mutations {
        let mut selected = Options::parse(&input)?;
        mutate(selected.hevc.as_mut().expect("explicit HEVC"));
        assert_ne!(selected.digest()?, baseline);
    }
    let selected = Options::parse(&input)?;
    let numbers = selected.bound_numbers();
    let unique: std::collections::BTreeSet<_> = numbers.iter().map(|(key, _)| *key).collect();
    assert_eq!(unique.len(), numbers.len());
    assert!(!unique.contains("reference_frames"));
    assert!(unique.contains("assembly_source_spans"));
    assert!(unique.contains("source_only_lookahead_nals"));
    assert!(selected.preview()?.contains("real-boundary-source-witness"));
    Ok(())
}

fn parameter_hex() -> Result<[&'static str; 3], &'static str> {
    let mut lines = include_str!("../../../../../tests/fixtures/media/hevc/remux_main8.nals.hex")
        .lines()
        .filter(|line| !line.is_empty());
    Ok([
        lines.next().ok_or("fixture VPS")?,
        lines.next().ok_or("fixture SPS")?,
        lines.next().ok_or("fixture PPS")?,
    ])
}

#[test]
fn owner_hevc_tuple_binds_exact_bytes_and_preserves_selected_sdp_default()
-> Result<(), &'static str> {
    let mut input = args();
    set(&mut input, "--codec", "hevc");
    let selected = Options::parse(&input)?;
    assert!(selected.hevc_supplied_recording_config()?.is_none());
    assert!(!selected.preview()?.contains("hevc_configuration"));
    let parameters = parameter_hex()?;
    for (key, bytes) in ["--hevc-vps", "--hevc-sps", "--hevc-pps"]
        .into_iter()
        .zip(parameters)
    {
        set(&mut input, key, bytes);
    }
    let supplied = Options::parse(&input)?;
    let approval = supplied.digest()?;
    assert_ne!(approval, selected.digest()?);
    assert_ne!(
        supplied.catalog_scope().decode_clock,
        selected.catalog_scope().decode_clock
    );
    assert_ne!(
        supplied.pin_scope().archive_namespace,
        selected.pin_scope().archive_namespace
    );
    assert!(supplied.hevc_supplied_recording_config()?.is_some());
    let preview = supplied.preview()?;
    assert!(preview.contains("owner-supplied-vps-sps-pps"));
    assert!(!preview.contains(parameters[1]));
    // All uninterpreted source suffixes are still approval-bound, not only parsed prefix fields.
    for (key, bytes) in ["--hevc-vps", "--hevc-sps", "--hevc-pps"]
        .into_iter()
        .zip(parameters)
    {
        let mut changed = input.clone();
        set(&mut changed, key, &format!("{bytes}80"));
        let changed = Options::parse(&changed)?;
        assert_ne!(changed.digest()?, approval);
        assert_ne!(
            changed.catalog_scope().decode_clock,
            supplied.catalog_scope().decode_clock
        );
        let mut uppercase = input.clone();
        set(&mut uppercase, key, &bytes.to_ascii_uppercase());
        assert_eq!(Options::parse(&uppercase)?.digest()?, approval);
    }
    Ok(())
}

#[test]
fn owner_hevc_tuple_refuses_partial_wrong_codec_and_unbounded_nals() -> Result<(), &'static str> {
    let mut input = args();
    set(&mut input, "--codec", "hevc");
    let parameters = parameter_hex()?;
    for (key, bytes) in ["--hevc-vps", "--hevc-sps", "--hevc-pps"]
        .into_iter()
        .zip(parameters)
    {
        set(&mut input, key, bytes);
    }
    for key in ["--hevc-vps", "--hevc-sps", "--hevc-pps"] {
        let mut missing = input.clone();
        let at = missing
            .iter()
            .position(|arg| arg == key)
            .ok_or("parameter option")?;
        missing.drain(at..at + 2);
        assert!(Options::parse(&missing).is_err());
    }
    let mut wrong_codec = input.clone();
    set(&mut wrong_codec, "--codec", "avc");
    assert!(Options::parse(&wrong_codec).is_err());
    for malformed in [
        "zz".to_owned(),
        "40010".to_owned(),
        "4001".to_owned(),
        format!("00000001{}", parameters[0]),
        "40".repeat(2049),
        parameters[1].to_owned(),
    ] {
        let mut changed = input.clone();
        set(&mut changed, "--hevc-vps", &malformed);
        assert!(Options::parse(&changed).is_err());
    }
    Ok(())
}

#[test]
fn replay_request_binds_approval_and_archive_clock_without_replacing_observation_scope()
-> Result<(), &'static str> {
    let mut input = args();
    let live = Options::parse(&input)?;
    assert!(live.replay.is_none());
    set(&mut input, "--replay-start", "20261101T120000Z");
    set(&mut input, "--replay-end", "20261101T120100Z");
    let replay = Options::parse(&input)?;
    let request = replay.replay.as_ref().ok_or("missing replay request")?;
    assert_eq!(live.recording.scope, replay.recording.scope);
    assert_eq!(
        request.base_decode_clock(),
        live.catalog_scope().decode_clock
    );
    assert_eq!(request.decode_clock(), replay.catalog_scope().decode_clock);
    assert_ne!(live.catalog_scope(), replay.catalog_scope());
    assert_ne!(live.digest()?, replay.digest()?);
    assert!(
        replay
            .preview()?
            .contains("\"complete_interval_retrieval\":false")
    );
    assert!(
        replay
            .preview()?
            .contains("\"historical_frame_time\":\"unknown\"")
    );

    // Equivalent spelling is normalized before identity construction.
    set(&mut input, "--replay-start", "20261101T120000.000Z");
    set(&mut input, "--replay-end", "20261101T120100.000000000Z");
    let normalized = Options::parse(&input)?;
    assert_eq!(replay.digest()?, normalized.digest()?);
    assert_eq!(replay.replay, normalized.replay);

    let approved = replay.digest()?;
    set(&mut input, "--approve", &approved.to_text());
    set(&mut input, "--replay-end", "20261101T120101Z");
    let changed = Options::parse(&input)?;
    assert_eq!(changed.approve, Some(approved));
    assert_ne!(changed.digest()?, approved);
    assert_ne!(
        changed.catalog_scope().decode_clock,
        replay.catalog_scope().decode_clock
    );
    assert_ne!(
        changed
            .replay
            .as_ref()
            .ok_or("missing changed request")?
            .digest(),
        request.digest(),
    );
    Ok(())
}

#[test]
fn replay_route_and_fixed_cadence_are_part_of_request_provenance() -> Result<(), &'static str> {
    let mut input = args();
    set(&mut input, "--replay-start", "20261101T120000Z");
    set(&mut input, "--replay-end", "20261101T120100Z");
    let initial = Options::parse(&input)?;
    let request = initial.replay.as_ref().ok_or("missing replay")?;
    set(&mut input, "--peer", "127.0.0.2:8554");
    let route = Options::parse(&input)?;
    assert_ne!(
        route.replay.as_ref().ok_or("missing route replay")?.route(),
        request.route()
    );
    assert_ne!(
        route.catalog_scope().decode_clock,
        initial.catalog_scope().decode_clock
    );
    set(&mut input, "--peer", "127.0.0.1:8554");
    set(&mut input, "--frame-duration-ticks", "3000");
    let cadence = Options::parse(&input)?;
    assert_ne!(
        cadence
            .replay
            .as_ref()
            .ok_or("missing cadence replay")?
            .base_decode_clock(),
        request.base_decode_clock(),
    );
    assert_ne!(
        cadence.catalog_scope().decode_clock,
        initial.catalog_scope().decode_clock
    );
    Ok(())
}

#[test]
fn replay_options_refuse_partial_intervals_and_unimplemented_modes() -> Result<(), &'static str> {
    let mut input = args();
    set(&mut input, "--replay-start", "20261101T120000Z");
    assert!(Options::parse(&input).is_err());
    set(&mut input, "--replay-end", "20261101T120100Z");
    assert!(Options::parse(&input).is_ok());
    for (key, value) in [
        ("--replay-end", "20261108T120000.000000001Z"),
        ("--codec", "jpeg"),
        ("--ssrc", "auto"),
        ("--max-windows", "65"),
    ] {
        let mut refused = input.clone();
        set(&mut refused, key, value);
        assert!(Options::parse(&refused).is_err(), "{key} admitted {value}");
    }
    let mut end_only = args();
    set(&mut end_only, "--replay-end", "20261101T120100Z");
    assert!(Options::parse(&end_only).is_err());
    Ok(())
}

#[test]
fn hevc_replay_is_explicit_and_binds_a_separate_clock_namespace_and_approval()
-> Result<(), &'static str> {
    let mut input = args();
    set(&mut input, "--replay-start", "20261101T120000Z");
    set(&mut input, "--replay-end", "20261101T120100Z");
    let avc = Options::parse(&input)?;
    set(&mut input, "--codec", "hevc");
    let hevc = Options::parse(&input)?;
    let request = hevc.replay.as_ref().ok_or("missing HEVC replay")?;
    assert_eq!(request.codec().as_str(), "hevc");
    assert_eq!(hevc.recording.scope, avc.recording.scope);
    assert_ne!(
        request.digest(),
        avc.replay.as_ref().ok_or("missing AVC replay")?.digest()
    );
    assert_ne!(
        hevc.catalog_scope().decode_clock,
        avc.catalog_scope().decode_clock
    );
    assert_ne!(
        hevc.pin_scope().archive_namespace,
        avc.pin_scope().archive_namespace
    );
    assert_ne!(hevc.digest()?, avc.digest()?);
    assert!(hevc.preview()?.contains("recorder-replay:hevc:"));
    set(&mut input, "--ssrc", "auto");
    assert!(Options::parse(&input).is_err());
    Ok(())
}

#[test]
fn inband_parameter_sets_and_companion_tracks_bind_approval_and_preserve_default()
-> Result<(), &'static str> {
    let default_plan = Options::parse(&args())?;
    let mut explicit_no = args();
    set(&mut explicit_no, "--allow-inband-parameter-sets", "no");
    set(&mut explicit_no, "--setup-companion-tracks", "no");
    let explicit_no_plan = Options::parse(&explicit_no)?;
    assert_eq!(default_plan.digest()?, explicit_no_plan.digest()?);
    assert_eq!(default_plan.preview()?, explicit_no_plan.preview()?);

    let mut inband_args = args();
    set(&mut inband_args, "--allow-inband-parameter-sets", "yes");
    let inband_plan = Options::parse(&inband_args)?;
    assert!(inband_plan.allow_inband_parameter_sets);
    assert!(!inband_plan.setup_companion_tracks);
    assert_ne!(inband_plan.digest()?, default_plan.digest()?);
    assert_ne!(
        inband_plan.catalog_scope().decode_clock,
        default_plan.catalog_scope().decode_clock
    );
    assert!(
        inband_plan
            .preview()?
            .contains("\"inband_parameter_sets\":\"bounded_rtp_preroll\"")
    );

    let mut companion_args = inband_args.clone();
    set(&mut companion_args, "--setup-companion-tracks", "yes");
    let companion_plan = Options::parse(&companion_args)?;
    assert!(companion_plan.setup_companion_tracks);
    assert_ne!(companion_plan.digest()?, inband_plan.digest()?);
    assert!(
        companion_plan
            .preview()?
            .contains("\"companion_tracks\":\"audio_setup_drain\"")
    );

    for (key, value) in [
        ("--allow-inband-parameter-sets", "true"),
        ("--setup-companion-tracks", "1"),
    ] {
        let mut bad = args();
        set(&mut bad, key, value);
        assert!(Options::parse(&bad).is_err(), "accepted {key}={value}");
    }
    let mut hevc_companion = args();
    set(&mut hevc_companion, "--codec", "hevc");
    set(&mut hevc_companion, "--setup-companion-tracks", "yes");
    assert!(Options::parse(&hevc_companion).is_err());
    Ok(())
}

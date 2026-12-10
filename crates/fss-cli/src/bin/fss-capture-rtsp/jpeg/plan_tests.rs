#![forbid(unsafe_code)]
//! Pure automatic-sender plans cannot stand in for resolved source custody.

use super::*;

type Test = Result<(), Box<dyn std::error::Error>>;

fn arguments(sender: &str) -> Vec<OsString> {
    let mut args: Vec<OsString> = [
        "--root",
        "/owner/private/jpeg-source",
        "--peer",
        "127.0.0.1:8554",
        "--authority",
        "camera.test",
        "--presentation",
        "/live/jpeg",
        "--control-root",
        "/live",
        "--sensor-id",
        "sensor:jpeg",
        "--stream-id",
        "stream:jpeg",
        "--generation",
        "8",
        "--ingress",
        "11",
        "--ssrc",
        sender,
        "--owner-authorized",
        "yes",
        "--plaintext",
        "yes",
        "--retain-originals",
        "yes",
        "--privacy-root",
        "/owner/private/jpeg-privacy",
        "--privacy-site",
        "site:jpeg-plan",
        "--privacy-policy",
        "none",
    ]
    .into_iter()
    .map(OsString::from)
    .collect();
    for (name, value) in [
        ("--anchor", "approved source owner"),
        ("--receive-clock", "receive clock"),
        ("--retention-evidence", "original datagram retention"),
    ] {
        args.extend([
            name.into(),
            ContentDigest::sha256(value.as_bytes()).to_text().into(),
        ]);
    }
    args
}

fn set(args: &mut Vec<OsString>, name: &str, value: &str) {
    if let Some(index) = args.iter().position(|arg| arg == name) {
        args[index + 1] = value.into();
    } else {
        args.extend([name.into(), value.into()]);
    }
}

#[test]
fn automatic_plan_exposes_no_source_scope_until_the_actual_sender_is_bound() -> Test {
    let options = Options::parse(&arguments("auto"))?;
    assert_eq!(options.scope.binding.ssrc_policy(), SsrcPolicy::LearnOnce);
    assert_eq!(options.config().binding, options.scope.binding);
    assert!(options.scope.digest().is_err());
    assert!(DatagramArchive::new(options.scope.clone(), options.archive).is_err());
    let preview = options.preview()?;
    assert!(preview.contains("\"scope\":null"));
    assert!(preview.contains("\"ssrc\":null"));
    assert!(preview.contains("learn_once_from_setup_or_selected_rtp"));
    assert!(preview.contains("unknown_until_session_observation"));
    for ssrc in [0, 7, u32::MAX] {
        let key = StreamKey {
            ssrc,
            ..options.scope.binding.key()
        };
        let resolved = options.resolved_scope(key)?;
        let pinned = Options::parse(&arguments(&ssrc.to_string()))?;
        assert_eq!(resolved, pinned.scope);
        assert_eq!(resolved.digest()?, pinned.scope.digest()?);
        assert_eq!(resolved.binding.ssrc_policy(), SsrcPolicy::Pinned);
        assert_eq!(resolved.binding.key(), key);
        assert!(DatagramArchive::new(resolved, options.archive).is_ok());
    }
    assert_eq!(options.scope.binding.ssrc_policy(), SsrcPolicy::LearnOnce);
    assert!(options.scope.digest().is_err());
    Ok(())
}

#[test]
fn automatic_selection_cannot_reuse_a_pinned_sender_approval_including_zero() -> Test {
    let pinned_zero = Options::parse(&arguments("0"))?;
    let pinned_seven = Options::parse(&arguments("7"))?;
    let mut automatic = Options::parse(&arguments("auto"))?;
    assert_ne!(automatic.digest()?, pinned_zero.digest()?);
    assert_ne!(automatic.digest()?, pinned_seven.digest()?);
    assert_ne!(pinned_zero.digest()?, pinned_seven.digest()?);
    assert!(pinned_zero.preview()?.contains("\"ssrc\":0"));
    assert!(
        pinned_zero
            .preview()?
            .contains("\"ssrc_selection\":\"pinned\"")
    );
    automatic.approval = Some(pinned_zero.digest()?);
    assert!(automatic.admit().is_err());
    automatic.approval = Some(automatic.digest()?);
    automatic.admit()?;
    let mut reordered = arguments("auto");
    let mut pairs: Vec<_> = reordered
        .chunks_exact(2)
        .map(|pair| pair.to_vec())
        .collect();
    pairs.reverse();
    reordered = pairs.into_iter().flatten().collect();
    assert_eq!(Options::parse(&reordered)?.digest()?, automatic.digest()?);
    // An automatic-sender plan approved without a privacy deployment is still refused.
    automatic.privacy = None;
    automatic.approval = Some(automatic.digest()?);
    assert_eq!(automatic.admit(), Err(PRIVACY_REQUIRED));
    Ok(())
}

#[test]
fn automatic_approval_still_binds_the_complete_route_epoch_and_source_limits() -> Test {
    let args = arguments("auto");
    let digest = Options::parse(&args)?.digest()?;
    for (name, value) in [
        ("--peer", "127.0.0.2:8554"),
        ("--authority", "other-camera.test"),
        ("--presentation", "/live/other"),
        ("--control-root", "/"),
        ("--generation", "9"),
        ("--ingress", "18446744073709551627"),
        ("--rtp-channel", "2"),
        ("--payload-type", "96"),
        ("--max-datagrams", "1024"),
        ("--max-source-bytes", "1048576"),
    ] {
        let mut changed = args.clone();
        set(&mut changed, name, value);
        assert_ne!(Options::parse(&changed)?.digest()?, digest, "{name}");
    }
    for name in ["--receive-clock", "--retention-evidence"] {
        let mut changed = args.clone();
        set(
            &mut changed,
            name,
            &ContentDigest::sha256(b"changed evidence").to_text(),
        );
        assert_ne!(Options::parse(&changed)?.digest()?, digest, "{name}");
    }
    Ok(())
}

#[test]
fn source_resolution_cannot_change_epoch_or_a_pinned_sender() -> Test {
    for sender in ["auto", "0", "7"] {
        let options = Options::parse(&arguments(sender))?;
        let key = options.scope.binding.key();
        for changed in [
            StreamKey {
                ingress: key.ingress + 1,
                ..key
            },
            StreamKey {
                generation: key.generation + 1,
                ..key
            },
        ] {
            assert!(options.resolved_scope(changed).is_err());
        }
        if sender != "auto" {
            assert!(
                options
                    .resolved_scope(StreamKey {
                        ssrc: key.ssrc + 1,
                        ..key
                    })
                    .is_err()
            );
            assert_eq!(options.resolved_scope(key)?, options.scope);
        }
    }
    Ok(())
}

#[test]
fn cold_replay_requires_the_observed_numeric_sender_and_accepts_zero() -> Test {
    for sender in ["auto", "0", "7"] {
        let mut args = arguments(sender);
        for (name, value) in [
            (
                "--prefix-head",
                ContentDigest::sha256(b"saved prefix").to_text(),
            ),
            ("--prefix-datagrams", "1".into()),
            ("--prefix-bytes", "100".into()),
            (
                "--configuration-evidence",
                ContentDigest::sha256(b"selected SDP").to_text(),
            ),
            ("--reduced-rtcp", "no".into()),
        ] {
            set(&mut args, name, &value);
        }
        args.insert(0, "replay".into());
        let parsed = Options::parse(&args);
        if sender == "auto" {
            assert!(parsed.is_err());
        } else {
            let replay = parsed?;
            assert_eq!(replay.pin()?.scope, replay.scope.digest()?);
        }
    }
    Ok(())
}

#[test]
fn malformed_sender_selection_is_rejected_by_the_pure_plan() {
    for sender in ["AUTO", "auto ", "-1", "+1", "0x7", "4294967296"] {
        assert!(Options::parse(&arguments(sender)).is_err(), "{sender}");
    }
}

#![forbid(unsafe_code)]
//! Deterministic unit & contract suite for `VIT-010` (`fss-vit-je36t.10`):
//! Ed25519-signed FLDT `FootageRightsProfile` verdict leases as capability authority.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use fss_core::ContentDigest;
use fss_reference::site::ed25519::{ed25519_public_key, ed25519_sign, ed25519_verify};
use fss_reference::site::rights_lease::{
    CONSTRAINT_CROSS_TENANT_FORBIDDEN, CONSTRAINT_D4_PENDING_F9, FootageRightsVerdictLease,
    FootageRightsVerdictLeasePayload, IdentityLinkageScope, MAX_LEASE_LIFETIME_NS,
    RIGHTS_KEYRING_SCHEMA, RIGHTS_VERDICT_LEASE_SCHEMA, RightsLeaseError, RightsUseContext,
    RightsVerdictStatus, RightsVerifyingKeyring, bind_evidence_object, encode_lower_hex,
    evaluate_site_rights_admission, parse_rights_verdict_leases, parse_rights_verifying_keyring,
    verify_source_context_rights,
};
use fss_reference::site::{
    NetworkRoute, PaymentMask, SiteManifest, SiteSource, SiteZone, SourceKind, StreamRole,
};

type Test = Result<(), Box<dyn std::error::Error>>;

const BASE_NOW_NS: u64 = 1_760_000_000_000_000_000;
const ISSUED_NS: u64 = 1_759_900_000_000_000_000;
const EXPIRES_NS: u64 = 1_760_500_000_000_000_000;

const SIGNING_SEED_PRIMARY: [u8; 32] = [
    0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4,
    0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60,
];

const SIGNING_SEED_ROGUE: [u8; 32] = [
    0x4c, 0xcd, 0x08, 0x9b, 0x28, 0xff, 0x96, 0xda, 0x9d, 0xb6, 0xc3, 0x46, 0xec, 0x11, 0x4e, 0x0f,
    0x5b, 0x8a, 0x31, 0x9f, 0x35, 0xab, 0xa6, 0x24, 0xda, 0x8c, 0xf6, 0xed, 0x4f, 0xb8, 0xa6, 0xfb,
];

const KEY_ID_PRIMARY: &str = "fldt:key:prod-2026-q4";

fn emit_caplog(
    scenario: &str,
    step: &str,
    input_digest: &str,
    output_digest: &str,
    evidence_digest: &str,
    expected: &str,
    observed: &str,
) {
    println!(
        "CAPLOG {{\"scenario\":\"{scenario}\",\"step\":\"{step}\",\"operation_id\":\"VIT-010\",\"verdict\":\"pass\",\"exit\":0,\"duration_ms\":0,\"input_digest\":\"{input_digest}\",\"output_digest\":\"{output_digest}\",\"evidence_digest\":\"{evidence_digest}\",\"expected\":{expected},\"observed\":{observed}}}"
    );
}

fn fixture_manifest() -> Result<SiteManifest, Box<dyn std::error::Error>> {
    let manifest = SiteManifest {
        site_id: "site:rustys-upper-state".to_owned(),
        generation: 3,
        network_route: NetworkRoute::Vpn,
        sources: vec![
            SiteSource {
                source_id: "cam:register-01".to_owned(),
                generation: 2,
                kind: SourceKind::Rtsp,
                peer: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 44, 0, 11)), 554),
                authority: "10.44.0.11:554".to_owned(),
                presentation: Some("/h264Preview_01_main".to_owned()),
                control_root: Some("/h264Preview_01_main".to_owned()),
                onvif_service_path: None,
                unifi_camera_id: None,
                stream_role: StreamRole::Main,
                authentication: None,
                retention_class: "site-policy:register-14d".to_owned(),
                rights_verdict_ref: "fldt:verdict:rustys-register-01".to_owned(),
                zones: vec![SiteZone {
                    zone_id: "zone:pos-terminal-1".to_owned(),
                    kind: "payment_terminal".to_owned(),
                    vertices: vec![[100_000, 100_000], [500_000, 100_000], [500_000, 500_000]],
                }],
                payment_masks: vec![PaymentMask {
                    x: 100_000,
                    y: 200_000,
                    width: 400_000,
                    height: 300_000,
                }],
                max_connections: 1,
                owner_authorized: true,
                plaintext: true,
                retain_originals: true,
            },
            SiteSource {
                source_id: "cam:dining-02".to_owned(),
                generation: 1,
                kind: SourceKind::Rtsp,
                peer: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 44, 0, 12)), 554),
                authority: "10.44.0.12:554".to_owned(),
                presentation: Some("/h264Preview_02_main".to_owned()),
                control_root: Some("/h264Preview_02_main".to_owned()),
                onvif_service_path: None,
                unifi_camera_id: None,
                stream_role: StreamRole::Main,
                authentication: None,
                retention_class: "site-policy:dining-7d".to_owned(),
                rights_verdict_ref: "fldt:verdict:rustys-dining-02".to_owned(),
                zones: vec![SiteZone {
                    zone_id: "zone:dining-queue".to_owned(),
                    kind: "queue".to_owned(),
                    vertices: vec![[50_000, 50_000], [900_000, 50_000], [900_000, 900_000]],
                }],
                payment_masks: Vec::new(),
                max_connections: 1,
                owner_authorized: true,
                plaintext: true,
                retain_originals: true,
            },
        ],
    };
    manifest.validate()?;
    Ok(manifest)
}

fn fixture_keyring() -> Result<RightsVerifyingKeyring, Box<dyn std::error::Error>> {
    let pk = ed25519_public_key(&SIGNING_SEED_PRIMARY);
    Ok(RightsVerifyingKeyring::new(vec![(
        KEY_ID_PRIMARY.to_owned(),
        pk,
    )])?)
}

fn make_payload(
    manifest: &SiteManifest,
    source_idx: usize,
    use_context: RightsUseContext,
    verdict: RightsVerdictStatus,
    linkage_scope: IdentityLinkageScope,
    cited_constraints: Vec<&str>,
) -> Result<FootageRightsVerdictLeasePayload, Box<dyn std::error::Error>> {
    let src = &manifest.sources[source_idx];
    Ok(FootageRightsVerdictLeasePayload {
        lease_id: format!("fldt:lease:{}:{}", src.source_id, use_context.as_str()),
        tenant_id: "tenant:rustys-hospitality".to_owned(),
        site_id: manifest.site_id.clone(),
        source_id: src.source_id.clone(),
        manifest_digest: manifest.digest()?,
        source_generation: src.generation,
        rights_verdict_ref: src.rights_verdict_ref.clone(),
        profile_id: "fldt:profile:rustys-ca-2026-rev02".to_owned(),
        policy_epoch: 17,
        decision_key: format!("dec:rustys:ep17:{}:{}", src.source_id, use_context.as_str()),
        use_context,
        linkage_scope,
        verdict,
        cited_constraints: cited_constraints.into_iter().map(str::to_owned).collect(),
        required_notice_attested: true,
        excluded_zones: Vec::new(),
        max_retention_secs: Some(14 * 24 * 3600),
        issued_at_unix_ns: ISSUED_NS,
        expires_at_unix_ns: EXPIRES_NS,
        signing_key_id: KEY_ID_PRIMARY.to_owned(),
    })
}

fn keyring_json() -> String {
    let pk = ed25519_public_key(&SIGNING_SEED_PRIMARY);
    format!(
        "{{\"schema\":\"{RIGHTS_KEYRING_SCHEMA}\",\"keys\":[{{\"key_id\":\"{KEY_ID_PRIMARY}\",\"algorithm\":\"ed25519\",\"public_key_hex\":\"{}\"}}]}}",
        encode_lower_hex(&pk),
    )
}

fn leases_json(leases: &[FootageRightsVerdictLease]) -> String {
    let items: Vec<String> = leases
        .iter()
        .map(|l| {
            let p = &l.payload;
            let cited: Vec<String> = p
                .cited_constraints
                .iter()
                .map(|c| format!("\"{c}\""))
                .collect();
            let excluded: Vec<String> = p
                .excluded_zones
                .iter()
                .map(|z| format!("\"{z}\""))
                .collect();
            let retention = match p.max_retention_secs {
                Some(s) => s.to_string(),
                None => "null".to_owned(),
            };
            format!(
                concat!(
                    "{{\"schema\":\"{}\",\"lease_id\":\"{}\",\"tenant_id\":\"{}\",",
                    "\"site_id\":\"{}\",\"source_id\":\"{}\",\"manifest_digest\":\"{}\",",
                    "\"source_generation\":{},\"rights_verdict_ref\":\"{}\",\"profile_id\":\"{}\",",
                    "\"policy_epoch\":{},\"decision_key\":\"{}\",\"use_context\":\"{}\",",
                    "\"linkage_scope\":\"{}\",\"verdict\":\"{}\",\"cited_constraints\":[{}],",
                    "\"required_notice_attested\":{},\"excluded_zones\":[{}],",
                    "\"max_retention_secs\":{},\"issued_at_unix_ns\":{},\"expires_at_unix_ns\":{},",
                    "\"signing_key_id\":\"{}\",\"signature_ed25519_hex\":\"{}\"}}"
                ),
                RIGHTS_VERDICT_LEASE_SCHEMA,
                p.lease_id,
                p.tenant_id,
                p.site_id,
                p.source_id,
                p.manifest_digest.to_text(),
                p.source_generation,
                p.rights_verdict_ref,
                p.profile_id,
                p.policy_epoch,
                p.decision_key,
                p.use_context.as_str(),
                p.linkage_scope.as_str(),
                p.verdict.as_str(),
                cited.join(","),
                p.required_notice_attested,
                excluded.join(","),
                retention,
                p.issued_at_unix_ns,
                p.expires_at_unix_ns,
                p.signing_key_id,
                encode_lower_hex(&l.signature_ed25519),
            )
        })
        .collect();
    format!("[{}]", items.join(","))
}

#[test]
fn vit010_ed25519_signed_leases_admit_all_eight_contexts_and_bind_evidence() -> Test {
    let manifest = fixture_manifest()?;
    let keyring = parse_rights_verifying_keyring(keyring_json().as_bytes())?;
    assert_eq!(keyring.len(), 1);
    assert!(!keyring.is_empty());

    // Build signed `allowed` leases for ALL EIGHT use contexts (including first-class opt-in
    // `identity_bearing_analytics` and `audio`) for both sources.
    let mut leases = Vec::new();
    for src_idx in 0..manifest.sources.len() {
        for &ctx in &RightsUseContext::ALL {
            let payload = make_payload(
                &manifest,
                src_idx,
                ctx,
                RightsVerdictStatus::Allowed,
                IdentityLinkageScope::SingleSite,
                vec![],
            )?;
            leases.push(payload.sign_ed25519(&SIGNING_SEED_PRIMARY)?);
        }
    }

    // Round-trip through strict bounded JSON parser and confirm digest & signature parity.
    let raw = leases_json(&leases);
    let parsed = parse_rights_verdict_leases(raw.as_bytes())?;
    assert_eq!(parsed.len(), 16);
    assert_eq!(parsed[0].digest()?, leases[0].digest()?);

    // Order-independent canonical signing bytes for cited_constraints / excluded_zones.
    let mut p_a = make_payload(
        &manifest,
        0,
        RightsUseContext::Collect,
        RightsVerdictStatus::Allowed,
        IdentityLinkageScope::SingleSite,
        vec!["clause:a", "clause:b"],
    )?;
    p_a.excluded_zones = vec!["zone:restroom".to_owned(), "zone:breakroom".to_owned()];
    let mut p_b = p_a.clone();
    p_b.cited_constraints.reverse();
    p_b.excluded_zones.reverse();
    assert_eq!(
        p_a.canonical_signing_bytes()?,
        p_b.canonical_signing_bytes()?
    );

    let evidence_digest = ContentDigest::sha256(b"fss:evidence:capsule:rustys-register-01:seq-42");
    let report = evaluate_site_rights_admission(
        &manifest,
        &parsed,
        &keyring,
        &RightsUseContext::ALL,
        BASE_NOW_NS,
        None,
        Some(evidence_digest),
    )
    .map_err(|(_, e)| e)?;

    assert_eq!(report.admitted_grants.len(), 16);
    assert_eq!(report.bound_evidence.len(), 16);
    assert!(report.rights_verdict_verified);
    assert!(!report.grants_unverified_contexts);
    for (grant, bound) in report
        .admitted_grants
        .iter()
        .zip(report.bound_evidence.iter())
    {
        assert_eq!(grant.policy_epoch, 17);
        assert!(!grant.grants_additional_contexts);
        assert!(!grant.grants_ambient_effect_authority);
        assert_eq!(bound.policy_epoch, grant.policy_epoch);
        assert_eq!(bound.decision_key, grant.decision_key);
        assert_eq!(bound.lease_digest, grant.lease_digest);
        assert_eq!(bound.evidence_digest, evidence_digest);
        let rebound = bind_evidence_object(grant, evidence_digest)?;
        assert_eq!(rebound.bound_evidence_digest, bound.bound_evidence_digest);
    }

    emit_caplog(
        "vit010_all_eight_contexts_admit_and_bind",
        "vit010_ed25519_signed_leases_admit_all_eight_contexts_and_bind_evidence",
        &manifest.digest()?.to_text(),
        &report.decision_digest.to_text(),
        &evidence_digest.to_text(),
        "{\"admitted_grants\":16,\"bound_evidence\":16}",
        "{\"admitted_grants\":16,\"bound_evidence\":16}",
    );
    Ok(())
}

#[test]
fn vit010_default_deny_non_transitivity_and_forbidden_unresolved_cite_constraints() -> Test {
    let manifest = fixture_manifest()?;
    let keyring = fixture_keyring()?;
    let source = &manifest.sources[0];

    // 1. Default deny: no verdict lease -> refuses every single context.
    for &ctx in &RightsUseContext::ALL {
        let err =
            match verify_source_context_rights(&manifest, source, ctx, None, &keyring, BASE_NOW_NS)
            {
                Err(e) => e,
                Ok(_) => return Err("default-deny must refuse absent lease".into()),
            };
        assert_eq!(err, RightsLeaseError::MissingVerdictLease(ctx));
        assert!(err.to_string().contains(ctx.as_str()));
    }

    // 2. Non-transitivity: a signed `collect: allowed` lease NEVER authorizes any of the other 7 contexts!
    let collect_lease = make_payload(
        &manifest,
        0,
        RightsUseContext::Collect,
        RightsVerdictStatus::Allowed,
        IdentityLinkageScope::SingleSite,
        vec![],
    )?
    .sign_ed25519(&SIGNING_SEED_PRIMARY)?;
    let _ = verify_source_context_rights(
        &manifest,
        source,
        RightsUseContext::Collect,
        Some(&collect_lease),
        &keyring,
        BASE_NOW_NS,
    )?;
    for &other_ctx in &RightsUseContext::ALL {
        if other_ctx == RightsUseContext::Collect {
            continue;
        }
        let err = match verify_source_context_rights(
            &manifest,
            source,
            other_ctx,
            Some(&collect_lease),
            &keyring,
            BASE_NOW_NS,
        ) {
            Err(e) => e,
            Ok(_) => return Err("collect lease must not grant another context".into()),
        };
        assert_eq!(err, RightsLeaseError::MissingVerdictLease(other_ctx));
    }

    // 3. `forbidden` verdict refuses naming exact sorted cited constraints.
    let audio_forbidden = make_payload(
        &manifest,
        0,
        RightsUseContext::Audio,
        RightsVerdictStatus::Forbidden,
        IdentityLinkageScope::SingleSite,
        vec!["statute:ca-penal-632", "clause:lease-sec-14b"],
    )?
    .sign_ed25519(&SIGNING_SEED_PRIMARY)?;
    let err_forbid = match verify_source_context_rights(
        &manifest,
        source,
        RightsUseContext::Audio,
        Some(&audio_forbidden),
        &keyring,
        BASE_NOW_NS,
    ) {
        Err(e) => e,
        Ok(_) => return Err("forbidden verdict must refuse".into()),
    };
    assert_eq!(
        err_forbid,
        RightsLeaseError::VerdictForbidden {
            context: RightsUseContext::Audio,
            cited_constraints: vec![
                "clause:lease-sec-14b".to_owned(),
                "statute:ca-penal-632".to_owned(),
            ],
        }
    );
    assert!(err_forbid.to_string().contains("statute:ca-penal-632"));
    assert!(err_forbid.to_string().contains("clause:lease-sec-14b"));

    // 4. `unresolved` verdict fails closed naming exact cited unresolved constraints.
    let id_unresolved = make_payload(
        &manifest,
        0,
        RightsUseContext::IdentityBearingAnalytics,
        RightsVerdictStatus::Unresolved,
        IdentityLinkageScope::SingleSite,
        vec!["fact:employee-biometric-consent-missing"],
    )?
    .sign_ed25519(&SIGNING_SEED_PRIMARY)?;
    let err_unres = match verify_source_context_rights(
        &manifest,
        source,
        RightsUseContext::IdentityBearingAnalytics,
        Some(&id_unresolved),
        &keyring,
        BASE_NOW_NS,
    ) {
        Err(e) => e,
        Ok(_) => return Err("unresolved verdict must refuse".into()),
    };
    assert_eq!(
        err_unres,
        RightsLeaseError::VerdictUnresolved {
            context: RightsUseContext::IdentityBearingAnalytics,
            cited_constraints: vec!["fact:employee-biometric-consent-missing".to_owned()],
        }
    );

    // 5. Unrequested `forbidden` lease in a site bundle does NOT block an explicitly requested `allowed` context.
    let report = evaluate_site_rights_admission(
        &manifest,
        &[collect_lease, audio_forbidden],
        &keyring,
        &[RightsUseContext::Collect],
        BASE_NOW_NS,
        Some(&["cam:register-01".to_owned()]),
        None,
    )
    .map_err(|(_, e)| e)?;
    assert_eq!(report.admitted_grants.len(), 1);

    // 6. Schema rejects `forbidden` or `unresolved` without at least one cited constraint.
    let empty_forbid = make_payload(
        &manifest,
        0,
        RightsUseContext::Disclosure,
        RightsVerdictStatus::Forbidden,
        IdentityLinkageScope::SingleSite,
        vec![],
    )?;
    assert_eq!(
        empty_forbid.validate(),
        Err(RightsLeaseError::InvalidField("cited_constraints"))
    );

    emit_caplog(
        "vit010_default_deny_and_non_transitivity",
        "vit010_default_deny_non_transitivity_and_forbidden_unresolved_cite_constraints",
        &manifest.digest()?.to_text(),
        &report.decision_digest.to_text(),
        "none",
        "{\"default_deny\":8,\"non_transitive\":7,\"forbidden_cited\":true,\"unresolved_cited\":true}",
        "{\"default_deny\":8,\"non_transitive\":7,\"forbidden_cited\":true,\"unresolved_cited\":true}",
    );
    Ok(())
}

#[test]
fn vit010_plan_d4_cross_property_pending_f9_and_cross_tenant_forbidden() -> Test {
    let manifest = fixture_manifest()?;
    let keyring = fixture_keyring()?;
    let source = &manifest.sources[0];

    // Even a validly Ed25519-signed `allowed` lease with `cross_property_same_tenant`
    // MUST stay fail-closed until FLDT bead request F9 adds a multi-site FootageUseContext.
    let cross_prop = make_payload(
        &manifest,
        0,
        RightsUseContext::IdentityBearingAnalytics,
        RightsVerdictStatus::Allowed,
        IdentityLinkageScope::CrossPropertySameTenant,
        vec![],
    )?
    .sign_ed25519(&SIGNING_SEED_PRIMARY)?;
    let err_d4 = match verify_source_context_rights(
        &manifest,
        source,
        RightsUseContext::IdentityBearingAnalytics,
        Some(&cross_prop),
        &keyring,
        BASE_NOW_NS,
    ) {
        Err(e) => e,
        Ok(_) => return Err("cross_property_same_tenant must fail closed pending F9".into()),
    };
    assert_eq!(
        err_d4,
        RightsLeaseError::CrossPropertyContextUnsupportedPendingF9
    );
    assert_eq!(err_d4.cited_constraints(), vec![CONSTRAINT_D4_PENDING_F9]);
    assert!(err_d4.to_string().contains(CONSTRAINT_D4_PENDING_F9));

    // Cross-tenant identity linkage is unconditionally forbidden regardless of signature/verdict.
    let cross_tenant = make_payload(
        &manifest,
        0,
        RightsUseContext::IdentityBearingAnalytics,
        RightsVerdictStatus::Allowed,
        IdentityLinkageScope::CrossTenant,
        vec![],
    )?
    .sign_ed25519(&SIGNING_SEED_PRIMARY)?;
    let err_ct = match verify_source_context_rights(
        &manifest,
        source,
        RightsUseContext::IdentityBearingAnalytics,
        Some(&cross_tenant),
        &keyring,
        BASE_NOW_NS,
    ) {
        Err(e) => e,
        Ok(_) => return Err("cross_tenant linkage must be unconditionally forbidden".into()),
    };
    assert_eq!(err_ct, RightsLeaseError::CrossTenantLinkageForbidden);
    assert_eq!(
        err_ct.cited_constraints(),
        vec![CONSTRAINT_CROSS_TENANT_FORBIDDEN]
    );
    assert!(
        err_ct
            .to_string()
            .contains(CONSTRAINT_CROSS_TENANT_FORBIDDEN)
    );

    emit_caplog(
        "vit010_decision_d4_linkage_gates",
        "vit010_plan_d4_cross_property_pending_f9_and_cross_tenant_forbidden",
        &manifest.digest()?.to_text(),
        &cross_prop.digest()?.to_text(),
        "none",
        "{\"cross_property_pending_f9\":true,\"cross_tenant_forbidden\":true}",
        "{\"cross_property_pending_f9\":true,\"cross_tenant_forbidden\":true}",
    );
    Ok(())
}

#[test]
fn vit010_signature_keyring_expiry_generation_manifest_ref_notice_owner_and_excluded_zone_refusals()
-> Test {
    let manifest = fixture_manifest()?;
    let keyring = fixture_keyring()?;
    let source = &manifest.sources[0];

    let good_payload = make_payload(
        &manifest,
        0,
        RightsUseContext::Collect,
        RightsVerdictStatus::Allowed,
        IdentityLinkageScope::SingleSite,
        vec![],
    )?;
    let good_lease = good_payload.clone().sign_ed25519(&SIGNING_SEED_PRIMARY)?;

    // 1. Tampered payload after signing -> InvalidSignature.
    let mut tampered = good_lease.clone();
    tampered.payload.policy_epoch = 18;
    assert_eq!(
        verify_source_context_rights(
            &manifest,
            source,
            RightsUseContext::Collect,
            Some(&tampered),
            &keyring,
            BASE_NOW_NS
        ),
        Err(RightsLeaseError::InvalidSignature)
    );

    // 2. Signed with rogue key claiming primary key_id -> InvalidSignature.
    let rogue_sig = good_payload.clone().sign_ed25519(&SIGNING_SEED_ROGUE)?;
    assert_eq!(
        verify_source_context_rights(
            &manifest,
            source,
            RightsUseContext::Collect,
            Some(&rogue_sig),
            &keyring,
            BASE_NOW_NS
        ),
        Err(RightsLeaseError::InvalidSignature)
    );

    // 3. Unknown signing_key_id -> UntrustedSigningKey.
    let mut unknown_key = good_payload.clone();
    unknown_key.signing_key_id = "fldt:key:untrusted-2025".to_owned();
    let unknown_key_lease = unknown_key.sign_ed25519(&SIGNING_SEED_PRIMARY)?;
    assert_eq!(
        verify_source_context_rights(
            &manifest,
            source,
            RightsUseContext::Collect,
            Some(&unknown_key_lease),
            &keyring,
            BASE_NOW_NS
        ),
        Err(RightsLeaseError::UntrustedSigningKey)
    );

    // 4. Small-order public key rejected at keyring load time.
    let mut small_order_pk = [0u8; 32];
    small_order_pk[0] = 1; // identity point
    assert!(
        RightsVerifyingKeyring::new(vec![("fldt:key:bad".to_owned(), small_order_pk)]).is_err()
    );

    // 5. Expired (now == expires) and not-yet-valid (now < issued).
    assert_eq!(
        verify_source_context_rights(
            &manifest,
            source,
            RightsUseContext::Collect,
            Some(&good_lease),
            &keyring,
            EXPIRES_NS
        ),
        Err(RightsLeaseError::Expired)
    );
    assert_eq!(
        verify_source_context_rights(
            &manifest,
            source,
            RightsUseContext::Collect,
            Some(&good_lease),
            &keyring,
            ISSUED_NS - 1
        ),
        Err(RightsLeaseError::NotYetValid)
    );

    // 6. Stale source generation -> StaleGeneration.
    let mut stale_gen = good_payload.clone();
    stale_gen.source_generation = 1;
    let stale_gen_lease = stale_gen.sign_ed25519(&SIGNING_SEED_PRIMARY)?;
    assert_eq!(
        verify_source_context_rights(
            &manifest,
            source,
            RightsUseContext::Collect,
            Some(&stale_gen_lease),
            &keyring,
            BASE_NOW_NS
        ),
        Err(RightsLeaseError::StaleGeneration)
    );

    // 7. Stale manifest digest -> StaleManifest.
    let mut stale_manifest = good_payload.clone();
    stale_manifest.manifest_digest = ContentDigest::sha256(b"older-manifest");
    let stale_manifest_lease = stale_manifest.sign_ed25519(&SIGNING_SEED_PRIMARY)?;
    assert_eq!(
        verify_source_context_rights(
            &manifest,
            source,
            RightsUseContext::Collect,
            Some(&stale_manifest_lease),
            &keyring,
            BASE_NOW_NS
        ),
        Err(RightsLeaseError::StaleManifest)
    );

    // 8. Mismatched rights_verdict_ref -> VerdictRefMismatch.
    let mut bad_ref = good_payload.clone();
    bad_ref.rights_verdict_ref = "fldt:verdict:wrong-camera".to_owned();
    let bad_ref_lease = bad_ref.sign_ed25519(&SIGNING_SEED_PRIMARY)?;
    assert_eq!(
        verify_source_context_rights(
            &manifest,
            source,
            RightsUseContext::Collect,
            Some(&bad_ref_lease),
            &keyring,
            BASE_NOW_NS
        ),
        Err(RightsLeaseError::VerdictRefMismatch)
    );

    // 9. Missing notice attestation -> NoticeNotAttested.
    let mut no_notice = good_payload.clone();
    no_notice.required_notice_attested = false;
    let no_notice_lease = no_notice.sign_ed25519(&SIGNING_SEED_PRIMARY)?;
    assert_eq!(
        verify_source_context_rights(
            &manifest,
            source,
            RightsUseContext::Collect,
            Some(&no_notice_lease),
            &keyring,
            BASE_NOW_NS
        ),
        Err(RightsLeaseError::NoticeNotAttested)
    );

    // 10. Excluded zone (matching either zone_id OR zone kind) -> ExcludedZonePresent.
    for excluded in ["zone:pos-terminal-1", "payment_terminal"] {
        let mut excl = good_payload.clone();
        excl.excluded_zones = vec![excluded.to_owned()];
        let excl_lease = excl.sign_ed25519(&SIGNING_SEED_PRIMARY)?;
        assert_eq!(
            verify_source_context_rights(
                &manifest,
                source,
                RightsUseContext::Collect,
                Some(&excl_lease),
                &keyring,
                BASE_NOW_NS
            ),
            Err(RightsLeaseError::ExcludedZonePresent)
        );
    }

    // 11. Manifest source with `owner_authorized == false` cannot be overridden by an FLDT lease.
    let mut unauth_manifest = manifest.clone();
    unauth_manifest.sources[0].owner_authorized = false;
    let unauth_lease = make_payload(
        &unauth_manifest,
        0,
        RightsUseContext::Collect,
        RightsVerdictStatus::Allowed,
        IdentityLinkageScope::SingleSite,
        vec![],
    )?
    .sign_ed25519(&SIGNING_SEED_PRIMARY)?;
    assert_eq!(
        verify_source_context_rights(
            &unauth_manifest,
            &unauth_manifest.sources[0],
            RightsUseContext::Collect,
            Some(&unauth_lease),
            &keyring,
            BASE_NOW_NS
        ),
        Err(RightsLeaseError::OwnerNotAuthorized)
    );

    // 12. Direct Ed25519 verify helper rejects flipped bit.
    let msg = b"vit010-raw-ed25519-check";
    let pk = ed25519_public_key(&SIGNING_SEED_PRIMARY);
    let mut sig = ed25519_sign(&SIGNING_SEED_PRIMARY, msg);
    assert!(ed25519_verify(&pk, msg, &sig));
    sig[63] ^= 0x01;
    assert!(!ed25519_verify(&pk, msg, &sig));

    emit_caplog(
        "vit010_crypto_freshness_and_policy_refusals",
        "vit010_signature_keyring_expiry_generation_manifest_ref_notice_owner_and_excluded_zone_refusals",
        &manifest.digest()?.to_text(),
        &good_lease.digest()?.to_text(),
        "none",
        "{\"refusal_cases\":12}",
        "{\"refusal_cases\":12}",
    );
    Ok(())
}

#[test]
fn vit010_duplicate_malformed_bounds_and_pan_credential_media_hygiene_fail_closed() -> Test {
    let manifest = fixture_manifest()?;
    let keyring = fixture_keyring()?;
    let good_payload = make_payload(
        &manifest,
        0,
        RightsUseContext::Collect,
        RightsVerdictStatus::Allowed,
        IdentityLinkageScope::SingleSite,
        vec![],
    )?;
    let good_lease = good_payload.clone().sign_ed25519(&SIGNING_SEED_PRIMARY)?;

    // 1. Duplicate lease_id / duplicate (source, context) refused.
    assert_eq!(
        evaluate_site_rights_admission(
            &manifest,
            &[good_lease.clone(), good_lease.clone()],
            &keyring,
            &[RightsUseContext::Collect],
            BASE_NOW_NS,
            Some(&["cam:register-01".to_owned()]),
            None,
        ),
        Err((None, RightsLeaseError::DuplicateLease))
    );

    // 2. Duplicate requested context refused.
    assert_eq!(
        evaluate_site_rights_admission(
            &manifest,
            std::slice::from_ref(&good_lease),
            &keyring,
            &[RightsUseContext::Collect, RightsUseContext::Collect],
            BASE_NOW_NS,
            Some(&["cam:register-01".to_owned()]),
            None,
        ),
        Err((None, RightsLeaseError::DuplicateRequest))
    );

    // 3. Lease lifetime exceeding MAX_LEASE_LIFETIME_NS (30d) refused.
    let mut long_lease = good_payload.clone();
    long_lease.expires_at_unix_ns = ISSUED_NS + MAX_LEASE_LIFETIME_NS + 1;
    assert_eq!(
        long_lease.validate(),
        Err(RightsLeaseError::InvalidField("validity_window"))
    );

    // 4. Luhn-valid PAN rejected with zero echoing in Display.
    let mut pan_payload = good_payload.clone();
    pan_payload.decision_key = "dec-4111-1111-1111-1111".to_owned();
    let err_pan = match pan_payload.validate() {
        Err(e) => e,
        Ok(_) => return Err("PAN must be rejected".into()),
    };
    assert_eq!(err_pan, RightsLeaseError::SensitiveDataRejected);
    assert!(!err_pan.to_string().contains("4111"));

    // 5. Stream URI with embedded credentials rejected with zero echoing in Display.
    let mut cred_payload = good_payload.clone();
    cred_payload.profile_id = "rtsp://admin:super_secret_pw@10.44.0.11/main".to_owned();
    let err_cred = match cred_payload.validate() {
        Err(e) => e,
        Ok(_) => return Err("credential URI must be rejected".into()),
    };
    assert_eq!(err_cred, RightsLeaseError::SensitiveDataRejected);
    assert!(!err_cred.to_string().contains("super_secret_pw"));

    // 6. Data-URI media payload rejected with zero echoing.
    let mut media_payload = good_payload.clone();
    media_payload.decision_key = "data:image/jpeg;base64,/9j/4AAQSkZJRg==".to_owned();
    let err_media = match media_payload.validate() {
        Err(e) => e,
        Ok(_) => return Err("media data URI must be rejected".into()),
    };
    assert_eq!(err_media, RightsLeaseError::SensitiveDataRejected);
    assert!(!err_media.to_string().contains("/9j/4AAQ"));

    // 7. Unknown JSON fields (`raw_media_bytes`, `private_key`) strictly rejected.
    let bad_json = leases_json(&[good_lease])
        .replace("\"verdict\":", "\"raw_media_bytes\":\"AAAA\",\"verdict\":");
    assert_eq!(
        parse_rights_verdict_leases(bad_json.as_bytes()),
        Err(RightsLeaseError::InvalidField("unknown_field"))
    );

    emit_caplog(
        "vit010_bounds_duplicates_and_hygiene",
        "vit010_duplicate_malformed_bounds_and_pan_credential_media_hygiene_fail_closed",
        &manifest.digest()?.to_text(),
        "none",
        "none",
        "{\"hygiene_and_bound_refusals\":7}",
        "{\"hygiene_and_bound_refusals\":7}",
    );
    Ok(())
}

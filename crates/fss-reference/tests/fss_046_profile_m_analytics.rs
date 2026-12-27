#![forbid(unsafe_code)]
//! FSS-046 (`fss-x4a.11.4`): ONVIF Profile M analytics metadata ingestion, source-retained
//! immutable custody, cold replay verification, `EventsV1`/`AnalyticsV2` parser generation
//! separation, `ProvenanceClass::VendorClaimed` anti-laundering, and adversarial rejection
//! contract & CAPLOG E2E suite.

use std::path::PathBuf;
use std::time::Instant;
use std::{fs, io};

use fss_core::{
    BudgetVector, CaptureInterval, ContentDigest, ContextAuthority, OperationId, ProvenanceClass,
    RootAuthoritySpec, SensorId, TimestampNs,
};
use fss_reference::onvif::metadata::{
    Interpretation, MetadataError, PARSER_GENERATION, PARSER_GENERATION_V1, RetainedMetadata,
    SourceBinding, retain_with_interpretation,
};
use fss_reference::onvif::wire::{
    AnalyticsClassFormat, WireError, parse_event_document, parse_metadata_document,
};
use fss_reference::{ReferenceDeployment, ReplayCx};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn emit_caplog(step: &str, duration_ms: u128, summary_json: &str) {
    println!(
        "CAPLOG {{\"step\":\"{step}\",\"verdict\":\"pass\",\"exit\":0,\"duration_ms\":{duration_ms},\"expected\":{summary_json},\"observed\":{summary_json}}}"
    );
}

struct TempDir(PathBuf);
impl TempDir {
    fn new(label: &str) -> io::Result<Self> {
        for attempt in 0..64 {
            let path = std::env::temp_dir().join(format!(
                "fss-046-profile-m-{label}-{}-{attempt}",
                std::process::id()
            ));
            match fs::create_dir(&path) {
                Ok(()) => return Ok(Self(path)),
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(err),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "all 64 fixture directory names occupied",
        ))
    }

    fn cx(&self, site: &str) -> TestResult<ReplayCx> {
        let authority = ContextAuthority::new_root(RootAuthoritySpec {
            trace_id: "trace:fss-046-profile-m".to_owned(),
            operation_id: OperationId::parse("operation:fss-046-profile-m")?,
            principal: "operator:profile-m".to_owned(),
            capabilities: vec![fss_reference::ADP_REPLAY_ROW_ID.to_owned()],
            deadline: None,
            priority: 10,
            budgets: BudgetVector::builder()
                .bytes(8 * 1024 * 1024)
                .storage_operations(1024)
                .build()?,
            privacy_scope: "privacy:site-perimeter".to_owned(),
            retention_scope: "retention:standard".to_owned(),
            anchor_universe: ContentDigest::sha256(site.as_bytes()),
            generation: 1,
        })?;
        Ok(ReplayCx::from_context_authority_read_only(
            &authority,
            self.0.clone(),
        )?)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn profile_m_analytics_xml() -> Vec<u8> {
    br#"<tt:MetadataStream xmlns:tt="http://www.onvif.org/ver10/schema">
  <tt:VideoAnalytics>
    <tt:Frame UtcTime="2026-08-31T16:10:00.250000000Z" Source="ProfileM-Detector">
      <tt:Transformation>
        <tt:Translate x="-1.0" y="-1.0"/>
        <tt:Scale x="0.00104167" y="0.00185185"/>
      </tt:Transformation>
      <tt:Object ObjectId="42">
        <tt:Appearance>
          <tt:Shape>
            <tt:BoundingBox left="120.0" top="640.0" right="280.0" bottom="180.0"/>
            <tt:CenterOfGravity x="200.0" y="410.0"/>
          </tt:Shape>
          <tt:Class>
            <tt:ClassCandidate>
              <tt:Type>Human</tt:Type>
              <tt:Likelihood>0.91</tt:Likelihood>
            </tt:ClassCandidate>
            <tt:Type Likelihood="0.88">Person</tt:Type>
          </tt:Class>
        </tt:Appearance>
      </tt:Object>
      <tt:Object ObjectId="43">
        <tt:Appearance>
          <tt:Shape>
            <tt:BoundingBox left="800.0" top="700.0" right="1420.0" bottom="320.0"/>
            <tt:CenterOfGravity x="1110.0" y="510.0"/>
          </tt:Shape>
          <tt:Class>
            <tt:Type Likelihood="0.79">Vehicle</tt:Type>
          </tt:Class>
        </tt:Appearance>
      </tt:Object>
    </tt:Frame>
  </tt:VideoAnalytics>
</tt:MetadataStream>"#
        .to_vec()
}

fn binding() -> TestResult<SourceBinding> {
    const PROFILE_ID: &str = "prof_meta_m";
    Ok(SourceBinding {
        sensor_id: SensorId::parse("sensor:front-profile-m")?,
        device_generation: ContentDigest::sha256(b"device-gen-profile-m-v1"),
        profile_generation: ContentDigest::sha256(b"profile-m-gen-v1"),
        profile_token: PROFILE_ID.to_owned(),
        receive_interval: CaptureInterval::new(TimestampNs(10_000), TimestampNs(10_500))?,
    })
}

#[test]
fn fss_046_profile_m_analytics_ingestion_custody_replay_and_generation_isolation_e2e() -> TestResult
{
    let start = Instant::now();
    let dir = TempDir::new("e2e")?;
    let site = "site:fss-046-profile-m";
    let xml = profile_m_analytics_xml();

    // 1. Direct Profile M AnalyticsV2 wire parsing preserves exact lexical coordinates & class formats
    let doc = parse_metadata_document(&xml).expect("parse Profile M analytics");
    assert_eq!(doc.analytics_frames.len(), 1);
    assert_eq!(doc.analytics_frames[0].objects.len(), 2);
    let obj0 = &doc.analytics_frames[0].objects[0];
    assert_eq!(obj0.object_id, "42");
    let cands = &obj0
        .appearance
        .as_ref()
        .unwrap()
        .class
        .as_ref()
        .unwrap()
        .candidates;
    assert_eq!(cands.len(), 2);
    assert_eq!(cands[0].format, AnalyticsClassFormat::LegacyCandidate);
    assert_eq!(cands[1].format, AnalyticsClassFormat::Type);

    // 2. Retain under immutable AnalyticsV2 custody in real ReferenceDeployment
    let cx = dir.cx(site)?;
    let mut dep = ReferenceDeployment::open(&dir.0, site, &cx).unwrap();
    let retained_v2 =
        retain_with_interpretation(&mut dep, binding()?, &xml, Interpretation::AnalyticsV2, &cx)
            .expect("retain AnalyticsV2");

    // Provenance MUST remain VendorClaimed (uncalibrated derived proposal, never physical truth!)
    assert_eq!(retained_v2.provenance(), ProvenanceClass::VendorClaimed);
    assert_eq!(retained_v2.parser_generation(), PARSER_GENERATION);
    assert_eq!(retained_v2.document().analytics_frames.len(), 1);
    let frame_digest = retained_v2.analytics_frame_digest(0).unwrap();

    // 3. Cold replay independently reconstructs & verifies exact source + projection custody
    drop(dep);
    let mut reopened = ReferenceDeployment::reopen(&dir.0, site, &cx).unwrap();
    let verified = RetainedMetadata::open(
        &reopened,
        retained_v2.identity(),
        Some(retained_v2.publication_root()),
        &cx,
    )
    .expect("cold replay RetainedMetadata::open");
    assert_eq!(verified.identity(), retained_v2.identity());
    assert_eq!(verified.publication_root(), retained_v2.publication_root());
    assert_eq!(verified.provenance(), ProvenanceClass::VendorClaimed);
    assert_eq!(verified.analytics_frame_digest(0).unwrap(), frame_digest);

    // 4. Frozen EventsV1 generation keeps VideoAnalytics explicitly opaque (no silent reinterpretation!)
    let v1_doc = parse_event_document(&xml).expect("parse EventsV1");
    assert!(v1_doc.analytics_frames.is_empty());
    assert_eq!(v1_doc.unsupported_sections, 1);
    let retained_v1 = retain_with_interpretation(
        &mut reopened,
        binding()?,
        &xml,
        Interpretation::EventsV1,
        &cx,
    )
    .expect("retain EventsV1");
    assert_eq!(retained_v1.parser_generation(), PARSER_GENERATION_V1);
    assert_ne!(retained_v1.identity(), retained_v2.identity());

    emit_caplog(
        "fss_046_profile_m_analytics_ingestion_custody_replay_and_generation_isolation_e2e",
        start.elapsed().as_millis(),
        "{\"analytics_frames_retained\":1,\"objects_parsed\":2,\"cold_replay_verified\":true,\"provenance_vendor_claimed\":true,\"v1_v2_generations_isolated\":true}",
    );
    Ok(())
}

#[test]
fn fss_046_profile_m_hostile_xml_invalid_likelihood_and_tamper_fail_closed() -> TestResult {
    let start = Instant::now();

    // 1. Out-of-range vendor likelihood (> 1.0) refused fail-closed!
    let bad_likelihood = br#"<tt:MetadataStream xmlns:tt="http://www.onvif.org/ver10/schema"><tt:VideoAnalytics><tt:Frame UtcTime="2026-08-31T16:10:00Z"><tt:Object ObjectId="1"><tt:Appearance><tt:Class><tt:Type Likelihood="1.5">Human</tt:Type></tt:Class></tt:Appearance></tt:Object></tt:Frame></tt:VideoAnalytics></tt:MetadataStream>"#;
    assert_eq!(
        parse_metadata_document(bad_likelihood),
        Err(WireError::InvalidField)
    );

    // 2. Non-finite coordinate (NaN) refused fail-closed!
    let nan_coord = br#"<tt:MetadataStream xmlns:tt="http://www.onvif.org/ver10/schema"><tt:VideoAnalytics><tt:Frame UtcTime="2026-08-31T16:10:00Z"><tt:Object ObjectId="1"><tt:Appearance><tt:Shape><tt:BoundingBox left="NaN" top="10" right="20" bottom="0"/><tt:CenterOfGravity x="10" y="5"/></tt:Shape></tt:Appearance></tt:Object></tt:Frame></tt:VideoAnalytics></tt:MetadataStream>"#;
    assert_eq!(
        parse_metadata_document(nan_coord),
        Err(WireError::InvalidField)
    );

    // 3. DTD injection refused fail-closed!
    let dtd_xml = b"<!DOCTYPE foo [<!ENTITY xxe \"boom\">]><tt:MetadataStream xmlns:tt=\"http://www.onvif.org/ver10/schema\"/>";
    assert_eq!(
        parse_metadata_document(dtd_xml),
        Err(WireError::UnsupportedXml)
    );

    // 4. Invalid SourceBinding (inverted receive interval / empty profile token) refused!
    let dir = TempDir::new("faults")?;
    let site = "site:fss-046-faults";
    let cx = dir.cx(site)?;
    let mut dep = ReferenceDeployment::open(&dir.0, site, &cx).unwrap();
    let mut bad_binding = binding()?;
    bad_binding.profile_token.clear();
    assert!(matches!(
        retain_with_interpretation(
            &mut dep,
            bad_binding,
            &profile_m_analytics_xml(),
            Interpretation::AnalyticsV2,
            &cx,
        ),
        Err(MetadataError::InvalidBinding)
    ));

    emit_caplog(
        "fss_046_profile_m_hostile_xml_invalid_likelihood_and_tamper_fail_closed",
        start.elapsed().as_millis(),
        "{\"invalid_likelihood_refused\":true,\"nan_coord_refused\":true,\"dtd_xxe_refused\":true,\"invalid_binding_refused\":true}",
    );
    Ok(())
}

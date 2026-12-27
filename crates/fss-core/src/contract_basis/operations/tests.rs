#![forbid(unsafe_code)]
//! Check the byte identities independently of the live renderer.
use super::*;
use crate::contract_basis::{
    decode_canonical_binary, encode_canonical_binary, hydration_contract_basis,
    probe_contract_basis, registered_operation,
};
use crate::{CanonicalEncoder, ContentDigest};
type Test = Result<(), Box<dyn std::error::Error>>;

#[test]
fn decimal_spellings_use_only_their_registered_branch() -> Test {
    for (value, allowed) in [
        ("2", true),
        (r#""2""#, true),
        (r#""02""#, false),
        (r#""17""#, false),
        ("17", false),
        ("null", false),
        ("true", false),
    ] {
        let raw = format!(
            r#"{{"transition":"probe-detect","case_id":"c","hypothesis_id":"h","event_id":"door","max_frames":{value}}}"#
        );
        assert_eq!(
            valid_request(AgentOperation::Investigate, &json_input::parse(&raw)?),
            allowed,
            "{value}"
        );
    }
    for (value, generation, allowed) in [
        ("1", r#""cal:v1""#, true),
        (r#""1""#, r#""cal:v1""#, false),
        (r#""9000000""#, r#""cal:v1""#, false),
        ("1", "1", false),
    ] {
        let raw = format!(
            r#"{{"target":"fusion","evidence":[{{"sensor":"cam-a","id":"entry","llr_lo":{value},"llr_hi":2,"calibration_generation":{generation}}}]}}"#
        );
        assert_eq!(
            valid_request(AgentOperation::Query, &json_input::parse(&raw)?),
            allowed,
            "{value}"
        );
    }
    Ok(())
}

#[test]
fn operational_request_definitions_cover_each_selector_with_no_authority_overrides() -> Test {
    let digest = ContentDigest::sha256(b"sample source").to_text();
    let observed = r#"{"sensor_id":"one","zone_id":"porch","track_id":1,"class_label":"person","score_ppm":800000,"earliest_ns":"100","latest_ns":"105"}"#;
    let corroborate = format!(
        r#"{{"transition":"probe-corroborate","cameras":[{{"sensor_id":"one"}},{{"sensor_id":"two"}}],"observations":[{observed},{observed}]}}"#
    );
    let hold = format!(
        r#"{{"intent":"evidence-hold","hold_id":"hold:one","reason":"inspection","import_id":"{digest}"}}"#
    );
    let mask = r#"{"intent":"privacy-mask","sensor":"cam:a","resolution":[32,24],"rectangles":[[0,"0",8,"8"]]}"#;
    let control = r#"{"intent":"camera-supervision","op":"snapshot_camera","camera_id":"cam:a"}"#;
    let policy = r#"{"intent":"retention-policy","sensor":"cam:a","retain_for_ns":"3000","attested_earliest_ns":1,"attested_latest_ns":"2","reason":"site policy"}"#;
    for (op, examples) in [
        (
            AgentOperation::Query,
            &[
                r#"{"target":"cameras","camera_id":"one"}"#,
                r#"{"target":"graph","algorithm":"ALG-SCC-001"}"#,
                r#"{"target":"fusion","evidence":[{"id":"e","sensor":"one","llr_lo":-2,"llr_hi":10}]}"#,
                r#"{"target":"holds","attested_earliest_ns":"1","attested_latest_ns":2}"#,
                r#"{"target":"privacy-masks"}"#,
            ][..],
        ),
        (
            AgentOperation::Investigate,
            &[
                r#"{"transition":"probe-detect","case_id":"test","hypothesis_id":"a","event_id":"event:door"}"#,
                &corroborate,
            ][..],
        ),
        (
            AgentOperation::Plan,
            &[mask, hold.as_str(), policy, control][..],
        ),
        (
            AgentOperation::Commit,
            &[mask, hold.as_str(), policy, control][..],
        ),
    ] {
        let registry = json_input::parse(REGISTRY)?;
        let row = operation_row(&registry, op).ok_or("missing operation")?;
        let targets = row
            .get("targets")
            .and_then(Value::object)
            .ok_or("missing selectors")?;
        let selector = text(row, "selector").ok_or("missing selector key")?;
        let mut exercised = std::collections::BTreeSet::new();
        for raw in examples {
            let value = json_input::parse(raw)?;
            assert!(valid_request(op, &value), "{op} {raw}");
            let mut fields = value.object().ok_or("arguments")?.clone();
            let name = text(&fields, selector).ok_or("selector")?.to_owned();
            assert!(exercised.insert(name));
            let grants = requested_grants(op, &fields).ok_or("required grants")?;
            assert!((1..=2).contains(&grants.len()));
            if matches!(op, AgentOperation::Plan | AgentOperation::Commit) {
                let mut approved = fields.clone();
                approved.insert("approve".to_owned(), Value::Text(digest.clone()));
                assert!(valid_request(
                    AgentOperation::Commit,
                    &Value::Object(approved.clone())
                ));
                assert!(!valid_request(
                    AgentOperation::Plan,
                    &Value::Object(approved.clone())
                ));
                approved.insert("approval_digest".to_owned(), Value::Text(digest.clone()));
                assert!(!valid_request(
                    AgentOperation::Commit,
                    &Value::Object(approved)
                ));
            }
            fields.insert("principal".to_owned(), Value::Text("invented".to_owned()));
            assert!(!valid_request(op, &Value::Object(fields)));
        }
        assert!(exercised.iter().eq(targets.keys()));
    }
    for (op, raw) in [
        (
            AgentOperation::Query,
            r#"{"target":"fusion","evidence":[{"sensor":"one","id":"e","llr_hi":4}]}"#,
        ),
        (
            AgentOperation::Query,
            r#"{"target":"holds","attested_latest_ns":2}"#,
        ),
        (
            AgentOperation::Plan,
            r#"{"intent":"privacy-mask","sensor":"a","resolution":[10,10],"rectangles":[[0,0,0,2]]}"#,
        ),
        (
            AgentOperation::Investigate,
            r#"{"transition":"probe-detect","case_id":"x","hypothesis_id":"y","event_id":"a","max_frames":17}"#,
        ),
        (
            AgentOperation::Investigate,
            r#"{"transition":"probe-corroborate","observations":[],"cameras":[]}"#,
        ),
        (
            AgentOperation::Commit,
            r#"{"intent":"camera-supervision","op":"probe_detect","idempotency_key":"missing"}"#,
        ),
        (AgentOperation::Wait, r#"{"target":"cameras"}"#),
    ] {
        assert!(!valid_request(op, &json_input::parse(raw)?), "{op} {raw}");
    }
    Ok(())
}

#[test]
fn operational_profile_binds_exact_selector_and_all_transitive_schema_bytes() -> Test {
    let basis = operational_contract_basis();
    let reference = reference_contract_basis();
    let mut enc = CanonicalEncoder::new();
    enc.text("fss.agent_operational_profile.v1");
    enc.digest(reference.operation_registry_digest);
    enc.digest(ContentDigest::sha256(REGISTRY.as_bytes()));
    assert_eq!(
        basis.operation_registry_digest,
        ContentDigest::sha256(&enc.finish_checked()?)
    );
    let mut files = CanonicalEncoder::new();
    files.text("fss.agent_operational_schema_catalog.v1");
    files.digest(reference.schema_catalog_digest);
    for (path, body) in [
        ("schemas/agent_operational_payload.v1.json", shape::PAYLOAD),
        ("schemas/agent_operational_request.v1.json", shape::REQUEST),
        ("schemas/daemon_control_outcome.v1.json", shape::CONTROL),
        ("schemas/evidence_anchor.v1.json", shape::ANCHOR),
        ("schemas/graph_algorithm_witness.v1.json", shape::WITNESS),
    ] {
        files.text(path);
        files.digest(ContentDigest::sha256(body.as_bytes()));
    }
    assert_eq!(
        basis.schema_catalog_digest,
        ContentDigest::sha256(&files.finish_checked()?)
    );
    assert_eq!(
        basis.basis_digest().to_text(),
        "sha256:09aabc98aa41ba37788a50af9f9c1f09b54c4c8a2bd7a69699d7481044a695e9"
    );
    let binary = encode_canonical_binary(&basis)?;
    assert_eq!(
        ContentDigest::sha256(&binary).to_text(),
        "sha256:1d24ffb723174c19781d0c3754c3ee64284c797938bd37c84b283c245879bba3"
    );
    assert_eq!(decode_canonical_binary(&binary)?, basis);
    assert!(registered_operation(&basis, "wait").is_err());
    for old in [
        reference,
        probe_contract_basis(),
        hydration_contract_basis(),
    ] {
        assert!(!is_operational_contract_basis(&old));
        for mut mixed in [old.clone(), basis.clone()] {
            mixed.operation_registry_digest = if mixed == basis {
                old.operation_registry_digest
            } else {
                basis.operation_registry_digest
            };
            assert!(registered_operation(&mixed, "query").is_err());
        }
        for &(op, shapes) in PAYLOADS {
            let original = op
                .response_payload_schemas_for_basis(&old)
                .ok_or("missing earlier generation")?;
            assert!(shapes.iter().all(|entry| !original.contains(entry)));
        }
    }
    Ok(())
}

#[test]
fn operational_profile_rows_resolve_all_selectors_without_changing_legacy_rows() -> Test {
    let registry = json_input::parse(REGISTRY)?;
    let basis = operational_contract_basis();
    let mut targets = 0;
    for &(op, shapes) in PAYLOADS {
        assert_eq!(registered_operation(&basis, op.name())?, op);
        assert_eq!(op.generation_for_basis(&basis), Some(GENERATION));
        let entry = operation_row(&registry, op).ok_or("missing row")?;
        let canonical = op
            .canonical_row_encoding_for_basis(&basis)
            .ok_or("missing canonical row")?;
        let columns: Vec<_> = canonical.split('|').collect();
        assert_eq!(columns.len(), 14);
        let original: Vec<_> = op.canonical_row_encoding().split('|').collect();
        for n in [0, 1, 3, 4, 7, 8, 9, 11] {
            assert_eq!(columns[n], original[n]);
        }
        assert_eq!(columns[5], REQUEST_SCHEMA);
        assert_eq!(
            op.request_payload_schema_for_basis(&basis),
            Some(columns[5])
        );
        assert_eq!(
            op.request_payload_schema_for_basis(&reference_contract_basis()),
            Some(original[5])
        );
        assert_eq!(Some(columns[2]), text(entry, "mode"));
        assert_eq!(
            Some(columns[2]),
            op.mode_for_basis(&basis).map(|v| v.as_str())
        );
        assert_eq!(Some(columns[10] == "1"), op.durable_for_basis(&basis));
        assert_eq!(
            entry.get("durable").and_then(Value::boolean),
            op.durable_for_basis(&basis)
        );
        let caps = op
            .required_capabilities_for_basis(&basis)
            .ok_or("capabilities")?;
        assert_eq!(columns[12], caps.join(";"));
        assert!(same_list(entry.get("requiredCapabilities"), caps));
        assert_eq!(columns[6], shapes.join(";"));
        assert_eq!(op.response_payload_schemas_for_basis(&basis), Some(shapes));
        let classes: Vec<_> = op
            .response_recovery_classes_for_basis(&basis)
            .ok_or("classes")?
            .map(|c| c.as_str())
            .collect();
        assert_eq!(columns[13], classes.join(";"));
        assert!(same_list(entry.get("retryClasses"), &classes));
        assert!(selected_schema(op, &Object::new()).is_none());
        let selector = text(entry, "selector").ok_or("selector")?;
        let routes = entry
            .get("targets")
            .and_then(Value::object)
            .ok_or("targets")?;
        let mut witnessed = std::collections::BTreeSet::new();
        for (name, route) in routes {
            let args = Object::from([(selector.to_owned(), Value::Text(name.clone()))]);
            let expected = text(route.object().ok_or("route")?, "payload").ok_or("payload")?;
            assert_eq!(selected_schema(op, &args), Some(expected));
            witnessed.insert(expected);
            targets += 1;
        }
        assert_eq!(witnessed, shapes.iter().copied().collect());
    }
    assert_eq!(targets, 15);
    Ok(())
}

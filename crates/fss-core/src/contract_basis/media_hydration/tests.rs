#![forbid(unsafe_code)]
//! Explicit route and byte pin controls independent of any transport.
use super::*;
use crate::contract_basis::{
    decode_canonical_binary, encode_canonical_binary, hydration_contract_basis,
    operations::operational_contract_basis, probe_contract_basis, registered_operation,
};
use crate::{AgentOperation, CanonicalEncoder, ContentDigest, json_input};

type Test = Result<(), Box<dyn std::error::Error>>;
const REGISTRY: &str =
    include_str!("../../../../../architecture/agent_media_hydration_profile.v1.json");

#[test]
fn identities_cover_all_bytes_and_no_implicit_upgrades() -> Test {
    let reference = reference_contract_basis();
    let mut files = CanonicalEncoder::new();
    files.text("fss.agent_media_hydration_catalog.v1");
    files.digest(reference.schema_catalog_digest);
    for (path, document) in [
        ("schemas/agent_media_hydration_request.v1.json", REQUEST),
        ("schemas/agent_media_hydration_payload.v1.json", PAYLOAD),
    ] {
        files.text(path);
        files.digest(ContentDigest::sha256(document.as_bytes()));
    }
    let catalog = ContentDigest::sha256(&files.finish_checked()?);
    let registry = json_input::parse(REGISTRY)?;
    let rows = registry
        .object()
        .and_then(|r| r.get("routes"))
        .and_then(Value::array)
        .ok_or("routes")?;
    assert_eq!(rows.len(), 3);
    let expected = [
        (
            "sha256:7323c763dcbe321c1a76d2a1496d7e518300390c4cfb83a3427b7fe8deb43df7",
            "sha256:3120aa892d935516e170f99bdeab7a6d6f0916f76d1a38b0d35b877760df5d16",
        ),
        (
            "sha256:6eb8afa0b242c0fabf2457fe60b9070665c5a14f88f3dbb5a26b0cba4e4a7a6c",
            "sha256:6b86ce3e705d503faca0c3ea430f84e9567e70155463a81373a120b109d06107",
        ),
        (
            "sha256:af2001f486bf403ee8b15c9287120a83ff8fe62d76b080eecdbe2cf264a497da",
            "sha256:284d7d13e0c903230be064744e7d30c775635f51578b4de055246853fcbbb269",
        ),
    ];
    for ((route, row), (semantic, raw)) in MediaRoute::ALL.into_iter().zip(rows).zip(expected) {
        let entry = row.object().ok_or("row")?;
        let field = |key: &str| entry.get(key).and_then(Value::text);
        let basis = route.basis();
        let mut operation = CanonicalEncoder::new();
        operation.text("fss.agent_media_hydration_profile.v1");
        operation.digest(reference.operation_registry_digest);
        operation.digest(ContentDigest::sha256(REGISTRY.as_bytes()));
        operation.text(route.name());
        assert_eq!(
            basis.operation_registry_digest,
            ContentDigest::sha256(&operation.finish_checked()?)
        );
        assert_eq!(basis.schema_catalog_digest, catalog);
        assert_eq!(basis.basis_digest().to_text(), semantic);
        let bytes = encode_canonical_binary(&basis)?;
        assert_eq!(ContentDigest::sha256(&bytes).to_text(), raw);
        assert_eq!(decode_canonical_binary(&bytes)?, basis);
        assert_eq!(MediaRoute::for_basis(&basis), Some(route));
        let op = registered_operation(&basis, "query")?;
        assert_eq!(op, AgentOperation::Query);
        assert!(registered_operation(&basis, "investigate").is_err());
        assert!(registered_operation(&basis, "commit").is_err());
        assert_eq!(Some(route.name()), field("name"));
        assert_eq!(op.generation_for_basis(&basis), field("generation"));
        assert_eq!(
            op.request_payload_schema_for_basis(&basis),
            Some(REQUEST_SCHEMA)
        );
        assert_eq!(
            op.response_payload_schemas_for_basis(&basis),
            Some(route.schemas())
        );
        assert_eq!(
            op.required_capabilities_for_basis(&basis),
            Some(route.capabilities())
        );
        assert_eq!(route.schemas(), &[field("payload").ok_or("payload")?]);
        assert_eq!(
            route.capabilities(),
            &[field("capability").ok_or("capability")?]
        );
        assert_eq!(Some(route.receipt_domain()), field("receiptDomain"));
        assert_eq!(Some(route.level().as_str()), field("level"));
        assert_eq!(op.durable_for_basis(&basis), Some(false));
        assert_eq!(
            op.mode_for_basis(&basis).map(|v| v.as_str()),
            Some("read_compute")
        );
        assert_eq!(
            op.canonical_row_encoding_for_basis(&basis),
            field("canonicalRow")
        );
        assert_eq!(
            entry.get("maxResponseBytes").and_then(Value::integer),
            Some(route.max_bytes() as i128)
        );
        for (name, list) in [("allowed", route.allowed()), ("redacted", route.redacted())] {
            assert!(
                entry
                    .get(name)
                    .and_then(Value::array)
                    .is_some_and(|v| v.iter().map(Value::text).eq(list.iter().copied().map(Some)))
            );
        }
        let actions = op
            .response_recovery_classes_for_basis(&basis)
            .ok_or("recovery")?
            .map(|c| c.as_str())
            .collect::<Vec<_>>();
        assert_eq!(actions, ["safe_read_retry", "operator_action_required"]);
        for old in [
            &reference,
            &operational_contract_basis(),
            &hydration_contract_basis(),
            &probe_contract_basis(),
        ] {
            assert!(MediaRoute::for_basis(old).is_none());
            let mut mixed = basis.clone();
            mixed.schema_catalog_digest = old.schema_catalog_digest;
            assert!(registered_operation(&mixed, "query").is_err());
            mixed = basis.clone();
            mixed.capability_registry_digest = old.capability_registry_digest;
            assert!(registered_operation(&mixed, "query").is_err());
            mixed = basis.clone();
            mixed.operation_registry_digest = old.operation_registry_digest;
            assert!(registered_operation(&mixed, "query").is_err());
        }
    }
    Ok(())
}

#[test]
fn route_admits_only_one_closed_selector() -> Test {
    let subject = ContentDigest::sha256(b"synthetic").to_text();
    let recorded =
        format!(r#"{{"target":"evidence-hydration","level":"H2","import_id":"{subject}"}}"#);
    let native = format!(
        r#"{{"target":"evidence-hydration","level":"H2","native_event":true,"event_id":"event:one","revision_digest":"{subject}","anchor":"anchor:one"}}"#
    );
    let visual = recorded.replace("H2", "H3");
    for (route, selector) in MediaRoute::ALL
        .into_iter()
        .zip([&recorded, &native, &visual])
    {
        let value = json_input::parse(selector)?;
        assert_eq!(MediaRoute::selector(&value), Some(route));
        for other in MediaRoute::ALL {
            assert_eq!(other.valid_request(&value), route == other);
        }
        for extra in [
            r#""capabilities":[]"#,
            r#""allow_visual_hydration":true"#,
            r#""budget_tokens":"9""#,
        ] {
            let added = format!(
                "{},{}{}",
                selector.strip_suffix('}').ok_or("selector")?,
                extra,
                "}"
            );
            assert!(!route.valid_request(&json_input::parse(&added)?));
        }
    }
    for invalid in [
        native.replace("H2", "H3"),
        native.replace("true", "false"),
        recorded.replace("H2", "H1"),
        visual.replace(&subject, &format!("sha256:{}", "0".repeat(64))),
    ] {
        let value = json_input::parse(&invalid)?;
        assert!(
            MediaRoute::ALL
                .into_iter()
                .all(|r| !r.valid_request(&value))
        );
    }
    Ok(())
}

#![forbid(unsafe_code)]
//! Closed transport adapter for metadata-only retained report discovery through AOP-005.

use std::collections::BTreeMap;
use std::ffi::OsString;

use super::json::Value;

pub(super) fn arguments(
    fields: &BTreeMap<String, Value>,
    mut argv: Vec<OsString>,
) -> Result<Vec<OsString>, (i32, &'static str)> {
    if fields.keys().any(|field| {
        ![
            "target",
            "family",
            "observer_history",
            "from_ns",
            "through_ns",
            "max_entries",
            "anchor",
            "continuation",
            "max_query_read_bytes",
            "max_query_read_objects",
            "max_query_results",
        ]
        .contains(&field.as_str())
    }) {
        return Err((
            -32602,
            "Unexpected report-catalog argument or scope override",
        ));
    }
    if fields.get("target").and_then(Value::text) != Some("reports") {
        return Err((-32602, "Expected exact reports query target"));
    }
    argv.push("--target=reports".into());
    if let Some(value) = fields.get("family") {
        let family = value
            .text()
            .filter(|value| {
                matches!(
                    *value,
                    "package_detection_record" | "package_zone_report" | "model_invocation_receipt" | "observer_event"
                )
            })
            .ok_or((
                -32602,
                "Expected package detection, package-zone, model-invocation or observer-event report family",
            ))?;
        argv.push(format!("--family={family}").into());
    }
    if let Some(value) = fields.get("observer_history") {
        if value.text() != Some("windowed")
            || fields.get("family").and_then(Value::text) != Some("observer_event")
        {
            return Err((
                -32602,
                "Windowed observer history requires explicit observer_event family",
            ));
        }
        argv.push("--observer-history=windowed".into());
    }
    for (field, flag) in [("from_ns", "from-ns"), ("through_ns", "through-ns")] {
        if let Some(value) = fields.get(field) {
            let time = value
                .text()
                .filter(|value| {
                    value
                        .parse::<i128>()
                        .is_ok_and(|number| number.to_string() == *value)
                })
                .ok_or((
                    -32602,
                    "Report intervals require exact canonical decimal strings",
                ))?;
            argv.push(format!("--{flag}={time}").into());
        }
    }
    if let Some(value) = fields.get("max_entries") {
        let Value::Number(text) = value else {
            return Err((
                -32602,
                "Report page size must be an integer from one to thirty-two",
            ));
        };
        if !text
            .parse::<u32>()
            .is_ok_and(|number| (1..=32).contains(&number) && number.to_string() == *text)
        {
            return Err((
                -32602,
                "Report page size must be an integer from one to thirty-two",
            ));
        }
        argv.push(format!("--max-entries={text}").into());
    }
    for (field, flag) in [("anchor", "anchor"), ("continuation", "continuation")] {
        if let Some(value) = fields.get(field) {
            let text = value
                .text()
                .filter(|value| !value.is_empty() && value.len() <= 256)
                .ok_or((
                    -32602,
                    "Expected a bounded exact report-catalog anchor or continuation",
                ))?;
            argv.push(format!("--{flag}={text}").into());
        }
    }
    for (field, flag, maximum) in [
        (
            "max_query_read_bytes",
            "max-query-read-bytes",
            268_435_456_u64,
        ),
        (
            "max_query_read_objects",
            "max-query-read-objects",
            65_536_u64,
        ),
        ("max_query_results", "max-query-results", 4096_u64),
    ] {
        if let Some(value) = fields.get(field) {
            let text = value
                .text()
                .filter(|value| {
                    value.parse::<u64>().is_ok_and(|number| {
                        (1..=maximum).contains(&number) && number.to_string() == *value
                    })
                })
                .ok_or((
                    -32602,
                    "Report read and row limits require bounded canonical decimal strings",
                ))?;
            argv.push(format!("--{flag}={text}").into());
        }
    }
    Ok(argv)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> Vec<OsString> {
        [
            "query",
            "--json",
            "--root=/operator/fixed",
            "--principal=principal:catalog-reader",
        ]
        .into_iter()
        .map(OsString::from)
        .collect()
    }

    #[test]
    fn each_catalog_family_dispatches_through_the_native_parser()
    -> Result<(), Box<dyn std::error::Error>> {
        for family in [
            "package_detection_record",
            "package_zone_report",
            "model_invocation_receipt",
            "observer_event",
        ] {
            let fields = BTreeMap::from([
                ("target".into(), Value::Text("reports".into())),
                ("family".into(), Value::Text(family.into())),
            ]);
            let command =
                fss_cli::parse_fss_args(arguments(&fields, base()).map_err(|(_, reason)| reason)?)?;
            let fss_cli::FssCommand::ReportCatalogQuery(args) = command else {
                return Err("report catalog command".into());
            };
            assert_eq!(
                args.request.filter.family.map(|value| value.as_str()),
                Some(family)
            );
            assert_eq!(args.root, std::path::PathBuf::from("/operator/fixed"));
            assert_eq!(args.request.principal.as_str(), "principal:catalog-reader");
            assert!(!args.observer_history_windowed);
        }
        Ok(())
    }

    #[test]
    fn windowed_history_is_explicit_observer_only_and_keeps_launcher_scope()
    -> Result<(), Box<dyn std::error::Error>> {
        let fields = || {
            BTreeMap::from([
                ("target".into(), Value::Text("reports".into())),
                ("family".into(), Value::Text("observer_event".into())),
                ("observer_history".into(), Value::Text("windowed".into())),
                ("max_entries".into(), Value::Number("1".into())),
                ("max_query_results".into(), Value::Text("1".into())),
            ])
        };
        let parsed =
            fss_cli::parse_fss_args(arguments(&fields(), base()).map_err(|(_, reason)| reason)?)?;
        let fss_cli::FssCommand::ReportCatalogQuery(args) = parsed else {
            return Err("report catalog command".into());
        };
        assert!(args.observer_history_windowed);
        assert_eq!(args.root, std::path::PathBuf::from("/operator/fixed"));
        assert_eq!(args.request.principal.as_str(), "principal:catalog-reader");
        assert_eq!(args.limits.max_reports, 1);
        for family in [
            None,
            Some("package_detection_record"),
            Some("model_invocation_receipt"),
        ] {
            let mut invalid = fields();
            if let Some(family) = family {
                invalid.insert("family".into(), Value::Text(family.into()));
            } else {
                invalid.remove("family");
            }
            assert!(arguments(&invalid, base()).is_err());
        }
        for mode in [
            Value::Text("complete".into()),
            Value::Text("Windowed".into()),
            Value::Boolean(true),
        ] {
            let mut invalid = fields();
            invalid.insert("observer_history".into(), mode);
            assert!(arguments(&invalid, base()).is_err());
        }
        Ok(())
    }

    #[test]
    fn model_discovery_accepts_no_aliases_payload_selectors_or_execution_grants() {
        for family in [
            "model_invocation_receipt ",
            "ModelInvocationReceipt",
            "model-run",
        ] {
            let fields = BTreeMap::from([
                ("target".into(), Value::Text("reports".into())),
                ("family".into(), Value::Text(family.into())),
            ]);
            assert!(arguments(&fields, base()).is_err(), "{family}");
        }
        for key in [
            "root",
            "principal",
            "run_identity",
            "report_digest",
            "model",
            "execute",
            "verify_source",
            "hydrate",
        ] {
            let fields = BTreeMap::from([
                ("target".into(), Value::Text("reports".into())),
                (
                    "family".into(),
                    Value::Text("model_invocation_receipt".into()),
                ),
                (key.into(), Value::Text("ungranted".into())),
            ]);
            assert!(arguments(&fields, base()).is_err(), "{key}");
        }
    }
}

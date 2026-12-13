#![forbid(unsafe_code)]
//! Exercise the actual MCP argument translator and CLI parser against retained video.
//! These are the unchanged transport implementations, with no substitute grant authority.

#[path = "../../../../../bin/fss_mcp/json.rs"]
mod json;
#[path = "../../../../../bin/fss_mcp/event_hydration.rs"]
mod mcp_hydration;

use std::ffi::OsString;

use crate::error::ExitIdentity;
use crate::event_hydration_query_cmd::{
    execute_event_hydration_query, parse_event_hydration_query_args,
};
use crate::query_cmd::hydration::{
    DEFAULT_H3_JPEG_QUALITY, ERR_CAPABILITY_DENIED, ERR_HYDRATION_BOUNDS, ExtendedHydrationRequest,
    execute_extended,
};
use crate::token::tokenize_os_args;

use super::*;

fn fields(fixture: &Fixture) -> Test<BTreeMap<String, json::Value>> {
    let value = json::parse(&format!(
        r#"{{"target":"evidence-hydration","level":"H3","import_id":"{}","segment_indices":[0],"max_h3_frames":1,"max_dimension":64}}"#,
        fixture.import.import_id.to_text(),
    )).map_err(|()| "invalid test wire request")?;
    let json::Value::Object(fields) = value else {
        return Err("wrong wire shape".into());
    };
    Ok(fields)
}

fn base(root: &Path) -> Vec<OsString> {
    vec![
        "query".into(),
        "--json".into(),
        format!("--root={}", root.display()).into(),
        "--principal=principal:native-h3".into(),
    ]
}

#[test]
fn native_h3_cross_chunk_mcp_translation_cli_and_library_return_identical_envelopes() -> Test {
    let (fixture, _) = split_stream(MediaCodec::H265, HEVC)?;
    let granted = vec![CAP_AGENT_HYDRATE_H3.to_owned()];
    let argv = mcp_hydration::arguments(&fields(&fixture)?, true, &granted, base(&fixture.root))
        .map_err(|(_, message)| message)?;
    let args = parse_event_hydration_query_args(&tokenize_os_args(argv.clone())?)?;
    let mut request = fixture.request(vec![0])?;
    request.jpeg_quality = DEFAULT_H3_JPEG_QUALITY;
    request.limits.max_h3_frames = 1;
    request.limits.max_dimension = 64;
    assert_eq!(
        args.extended,
        Some(ExtendedHydrationRequest::H3(request.clone()))
    );
    let before = files(&fixture.root)?;
    let answer = hydrate_h3(&request, &|| false)?;
    let translated = execute_event_hydration_query(&args);
    let direct = execute_extended(
        &ExtendedHydrationRequest::H3(request),
        &crate::RequestControl::uncancelled(),
    );
    assert_eq!(translated.1, ExitIdentity::SUCCESS);
    assert_eq!(translated, direct);
    assert!(translated.0.contains(&answer.frames[0].jpeg_base64));
    assert!(
        translated
            .0
            .contains(&answer.frames[0].receipt.receipt_digest.to_text())
    );
    assert!(translated.0.contains("\"predictionChain\":"));
    assert!(
        translated
            .0
            .contains(crate::query_cmd::hydration::NATIVE_CROSS_CHUNK_H3_RECEIPT_DOMAIN,)
    );
    assert_eq!(files(&fixture.root)?, before);

    // H3 remains a complete bounded projection. A progressive H1 cursor cannot
    // authorize or narrow its independently verified source dependency closure.
    let mut cursor_argv = argv;
    cursor_argv.push("--continuation=opaque-h1-cursor".into());
    assert!(parse_event_hydration_query_args(&tokenize_os_args(cursor_argv)?).is_err());
    let mut cursor_fields = fields(&fixture)?;
    cursor_fields.insert(
        "continuation".into(),
        json::Value::Text("opaque-h1-cursor".into()),
    );
    assert!(
        mcp_hydration::arguments(&cursor_fields, true, &granted, base(&fixture.root),).is_err()
    );
    Ok(())
}

#[test]
fn native_h3_cross_chunk_transport_preserves_launcher_capability_and_budget_refusals() -> Test {
    let (fixture, _) = split_stream(MediaCodec::H264, AVC)?;
    for (allow_visual, granted) in [
        (false, vec![CAP_AGENT_HYDRATE_H3.to_owned()]),
        (true, Vec::new()),
    ] {
        let argv = mcp_hydration::arguments(
            &fields(&fixture)?,
            allow_visual,
            &granted,
            base(&fixture.root.join("must-not-be-opened")),
        )
        .map_err(|(_, message)| message)?;
        let args = parse_event_hydration_query_args(&tokenize_os_args(argv)?)?;
        let (response, exit) = execute_event_hydration_query(&args);
        assert_eq!(exit, ExitIdentity::AGENT_REFUSED);
        assert!(response.contains(ERR_CAPABILITY_DENIED));
        assert!(response.contains("\"payload\":null"));
        assert!(!response.contains("\"jpegBase64\":"));
    }
    // The wire cannot grant either half of the visual authority gate.
    for unauthorized in ["allow_visual_hydration", "capabilities"] {
        let mut malicious = fields(&fixture)?;
        malicious.insert(unauthorized.into(), json::Value::Boolean(true));
        assert!(mcp_hydration::arguments(&malicious, false, &[], base(&fixture.root),).is_err());
    }
    let mut bounded = fields(&fixture)?;
    bounded.insert("budget_tokens".into(), json::Value::Number("1".into()));
    let argv = mcp_hydration::arguments(
        &bounded,
        true,
        &[CAP_AGENT_HYDRATE_H3.to_owned()],
        base(&fixture.root),
    )
    .map_err(|(_, message)| message)?;
    let args = parse_event_hydration_query_args(&tokenize_os_args(argv)?)?;
    let before = files(&fixture.root)?;
    let (response, exit) = execute_event_hydration_query(&args);
    assert_eq!(exit, ExitIdentity::AGENT_REFUSED);
    assert!(response.contains(ERR_HYDRATION_BOUNDS));
    assert!(response.contains("\"payload\":null"));
    assert!(!response.contains("\"jpegBase64\":"));
    assert_eq!(files(&fixture.root)?, before);
    Ok(())
}

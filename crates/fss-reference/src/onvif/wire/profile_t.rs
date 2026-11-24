#![forbid(unsafe_code)]
//! Bounded, namespace-aware ONVIF Profile T Media2 video-encoder configuration SOAP 1.2
//! wire subset (`FSS-045`).
//!
//! Contracts: `https://www.onvif.org/ver20/media/wsdl/media.wsdl` and
//! `https://www.onvif.org/ver10/schema/onvif.xsd`.

use super::{
    MAX_MEDIA_PROFILES, MAX_REFERENCE_CHARS, MEDIA2_NS, OnvifOperation, SCHEMA_NS, SOAP_NS,
    SoapRequest, VideoEncoding, WireError, dimension, escaped_reference, parse_boolean, reference,
    required, response, scalar, unique,
};

/// Exact Profile T Media2 video encoder configuration parsed from or serialized to SOAP 1.2.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProfileTVideoEncoderConfig {
    /// ONVIF encoder configuration token (`token="..."`).
    pub token: String,
    /// Human configuration label (`<tt:Name>`).
    pub name: String,
    /// Video codec (`H265` / `H264` / `Jpeg` / `Mpeg4` / `Unsupported`).
    pub encoding: VideoEncoding,
    /// Encoded frame width in pixels.
    pub width: u32,
    /// Encoded frame height in pixels.
    pub height: u32,
    /// Encoder quality scaled by 1000 (e.g. `4000` == `4.000`, zero float ambiguity).
    pub quality_milli: u32,
    /// Optional GOP / GOV length in frames (`<tt:GovLength>`).
    pub gov_length: Option<u32>,
    /// Optional profile name (`<tt:Profile>`, e.g. `"Main"`, `"High"`).
    pub profile_name: Option<String>,
    /// Rate-control frame rate limit in millifps (e.g. `30_000` == `30.000 fps`).
    pub frame_rate_limit_millifps: u32,
    /// Rate-control bitrate ceiling in kbps (`<tt:BitrateLimit>`).
    pub bitrate_limit_kbps: u32,
    /// Optional `ConstantBitRate` attribute on `<tt:RateControl>`.
    pub constant_bitrate: Option<bool>,
    /// Whether an audio encoder configuration is explicitly attached (`INV-008`).
    pub audio_encoder_present: bool,
}

fn media2_config_request(operation: OnvifOperation, content: &str) -> SoapRequest {
    SoapRequest {
        action: operation.action(),
        username_token: false,
        body: format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><s:Envelope xmlns:s=\"{SOAP_NS}\" xmlns:tr2=\"{MEDIA2_NS}\" xmlns:tt=\"{SCHEMA_NS}\"><s:Body>{content}</s:Body></s:Envelope>"
        )
        .into_bytes(),
    }
}

/// Builds a bounded Media2 `GetVideoEncoderConfigurations` SOAP 1.2 request.
pub fn get_media2_video_encoder_configurations_request(
    profile_token: Option<&str>,
) -> Result<SoapRequest, WireError> {
    let body = match profile_token {
        Some(tok) => {
            let escaped = escaped_reference(tok)?;
            format!(
                "<tr2:GetVideoEncoderConfigurations><tr2:ProfileToken>{escaped}</tr2:ProfileToken></tr2:GetVideoEncoderConfigurations>"
            )
        }
        None => "<tr2:GetVideoEncoderConfigurations/>".to_owned(),
    };
    Ok(media2_config_request(
        OnvifOperation::GetMedia2VideoEncoderConfigurations,
        &body,
    ))
}

/// Builds a bounded Media2 `SetVideoEncoderConfiguration` SOAP 1.2 request.
///
/// Refuses unsupported codecs, zero bitrate/fps, or invalid reference tokens fail-closed.
pub fn set_media2_video_encoder_configuration_request(
    cfg: &ProfileTVideoEncoderConfig,
) -> Result<SoapRequest, WireError> {
    let token = escaped_reference(&cfg.token)?;
    let name = escaped_reference(&cfg.name)?;
    let encoding_str = match cfg.encoding {
        VideoEncoding::H265 => "H265",
        VideoEncoding::H264 => "H264",
        VideoEncoding::Jpeg => "JPEG",
        VideoEncoding::Mpeg4 => "MPV4-ES",
        VideoEncoding::Unsupported => return Err(WireError::InvalidField),
    };
    if cfg.width == 0
        || cfg.height == 0
        || cfg.width > super::MAX_VIDEO_DIMENSION
        || cfg.height > super::MAX_VIDEO_DIMENSION
        || cfg.frame_rate_limit_millifps == 0
        || cfg.bitrate_limit_kbps == 0
    {
        return Err(WireError::InvalidField);
    }

    let gov_xml = match cfg.gov_length {
        Some(g) if g > 0 => format!("<tt:GovLength>{g}</tt:GovLength>"),
        Some(_) => return Err(WireError::InvalidField),
        None => String::new(),
    };
    let profile_xml = match cfg.profile_name.as_deref() {
        Some(p) => format!("<tt:Profile>{}</tt:Profile>", escaped_reference(p)?),
        None => String::new(),
    };
    let cbr_attr = match cfg.constant_bitrate {
        Some(true) => " ConstantBitRate=\"true\"",
        Some(false) => " ConstantBitRate=\"false\"",
        None => "",
    };
    let quality_str = format_milli(cfg.quality_milli);
    let fps_str = format_milli(cfg.frame_rate_limit_millifps);

    let body = format!(
        "<tr2:SetVideoEncoderConfiguration><tr2:Configuration token=\"{token}\" GovLength=\"{gov_attr}\"><tt:Name>{name}</tt:Name><tt:UseCount>1</tt:UseCount><tt:Encoding>{encoding_str}</tt:Encoding><tt:Resolution><tt:Width>{}</tt:Width><tt:Height>{}</tt:Height></tt:Resolution><tt:RateControl{cbr_attr}><tt:FrameRateLimit>{fps_str}</tt:FrameRateLimit><tt:BitrateLimit>{}</tt:BitrateLimit></tt:RateControl><tt:Quality>{quality_str}</tt:Quality>{gov_xml}{profile_xml}</tr2:Configuration></tr2:SetVideoEncoderConfiguration>",
        cfg.width,
        cfg.height,
        cfg.bitrate_limit_kbps,
        gov_attr = cfg.gov_length.unwrap_or(30)
    );
    Ok(media2_config_request(
        OnvifOperation::SetMedia2VideoEncoderConfiguration,
        &body,
    ))
}

/// Validates a Media2 `SetVideoEncoderConfigurationResponse` SOAP 1.2 envelope.
pub fn parse_set_media2_video_encoder_configuration_response(
    bytes: &[u8],
) -> Result<(), WireError> {
    let (doc, root) = response(bytes, MEDIA2_NS, "SetVideoEncoderConfigurationResponse")?;
    if doc.child_ids(root).next().is_some() {
        return Err(WireError::UnexpectedResponse);
    }
    Ok(())
}

/// Parses a Media2 `GetVideoEncoderConfigurationsResponse` SOAP 1.2 envelope into bounded,
/// validated [`ProfileTVideoEncoderConfig`] entries.
pub fn parse_media2_video_encoder_configurations(
    bytes: &[u8],
) -> Result<Vec<ProfileTVideoEncoderConfig>, WireError> {
    let (doc, root) = response(bytes, MEDIA2_NS, "GetVideoEncoderConfigurationsResponse")?;
    let mut configs = Vec::new();
    for id in doc.child_ids(root) {
        if !doc.named(id, MEDIA2_NS, "Configurations") {
            return Err(WireError::UnexpectedResponse);
        }
        if configs.len() == MAX_MEDIA_PROFILES {
            return Err(WireError::ProfileLimitExceeded);
        }
        let token = doc
            .attribute(id, "", "token")
            .ok_or(WireError::MissingField)?;
        reference(token)?;
        if configs
            .iter()
            .any(|c: &ProfileTVideoEncoderConfig| c.token == token)
        {
            return Err(WireError::DuplicateField);
        }
        let name = doc.leaf_text(required(&doc, id, SCHEMA_NS, "Name")?)?;
        if name.chars().count() > MAX_REFERENCE_CHARS || name.chars().any(char::is_control) {
            return Err(WireError::InvalidField);
        }
        let encoding = match scalar(&doc, required(&doc, id, SCHEMA_NS, "Encoding")?)? {
            "H265" => VideoEncoding::H265,
            "H264" => VideoEncoding::H264,
            "JPEG" => VideoEncoding::Jpeg,
            "MPV4-ES" => VideoEncoding::Mpeg4,
            v if v.is_empty() || v.len() > 64 => return Err(WireError::InvalidField),
            _ => VideoEncoding::Unsupported,
        };
        let res = required(&doc, id, SCHEMA_NS, "Resolution")?;
        let width = dimension(&doc, required(&doc, res, SCHEMA_NS, "Width")?)?;
        let height = dimension(&doc, required(&doc, res, SCHEMA_NS, "Height")?)?;
        let quality_milli =
            parse_nonneg_milli(scalar(&doc, required(&doc, id, SCHEMA_NS, "Quality")?)?)?;

        let rc = required(&doc, id, SCHEMA_NS, "RateControl")?;
        let constant_bitrate = doc
            .attribute(rc, "", "ConstantBitRate")
            .map(parse_boolean)
            .transpose()?;
        let frame_rate_limit_millifps = parse_nonneg_milli(scalar(
            &doc,
            required(&doc, rc, SCHEMA_NS, "FrameRateLimit")?,
        )?)?;
        let bitrate_limit_kbps = parse_u32_strict(scalar(
            &doc,
            required(&doc, rc, SCHEMA_NS, "BitrateLimit")?,
        )?)?;
        if frame_rate_limit_millifps == 0 || bitrate_limit_kbps == 0 {
            return Err(WireError::InvalidField);
        }

        let gov_length = if let Some(gov_attr) = doc.attribute(id, "", "GovLength") {
            Some(parse_u32_strict(gov_attr)?)
        } else if let Some(gov_node) = unique(&doc, id, SCHEMA_NS, "GovLength")? {
            Some(parse_u32_strict(scalar(&doc, gov_node)?)?)
        } else {
            None
        };
        if gov_length == Some(0) {
            return Err(WireError::InvalidField);
        }

        let profile_name = if let Some(prof_attr) = doc.attribute(id, "", "Profile") {
            reference(prof_attr)?;
            Some(prof_attr.to_owned())
        } else if let Some(prof_node) = unique(&doc, id, SCHEMA_NS, "Profile")? {
            let p = scalar(&doc, prof_node)?;
            reference(p)?;
            Some(p.to_owned())
        } else {
            None
        };

        // Detect any unexpected AudioEncoder child/binding inside configuration container.
        let audio_encoder_present = doc.child_ids(id).any(|cid| {
            let (_, local) = doc.expanded_name(cid);
            local.contains("AudioEncoder")
        });

        configs.push(ProfileTVideoEncoderConfig {
            token: token.to_owned(),
            name: name.to_owned(),
            encoding,
            width,
            height,
            quality_milli,
            gov_length,
            profile_name,
            frame_rate_limit_millifps,
            bitrate_limit_kbps,
            constant_bitrate,
            audio_encoder_present,
        });
    }
    Ok(configs)
}

fn format_milli(val: u32) -> String {
    let whole = val / 1000;
    let frac = val % 1000;
    if frac == 0 {
        format!("{whole}")
    } else {
        format!("{whole}.{frac:03}")
    }
}

fn parse_u32_strict(text: &str) -> Result<u32, WireError> {
    if text.is_empty() || text.len() > 10 || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(WireError::InvalidField);
    }
    text.parse().map_err(|_| WireError::InvalidField)
}

fn parse_nonneg_milli(text: &str) -> Result<u32, WireError> {
    if text.is_empty() || text.len() > 16 {
        return Err(WireError::InvalidField);
    }
    let (whole_str, frac_str) = match text.split_once('.') {
        Some((w, f)) => (w, f),
        None => (text, ""),
    };
    if whole_str.is_empty()
        || whole_str.len() > 6
        || !whole_str.bytes().all(|b| b.is_ascii_digit())
        || !frac_str.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(WireError::InvalidField);
    }
    let whole: u64 = whole_str.parse().map_err(|_| WireError::InvalidField)?;
    let mut frac: u64 = 0;
    let mut scale: u64 = 100;
    for b in frac_str.bytes().take(3) {
        frac += u64::from(b - b'0') * scale;
        scale /= 10;
    }
    let total = whole
        .checked_mul(1000)
        .and_then(|v| v.checked_add(frac))
        .ok_or(WireError::InvalidField)?;
    u32::try_from(total).map_err(|_| WireError::InvalidField)
}

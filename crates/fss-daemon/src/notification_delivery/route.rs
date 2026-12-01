#![forbid(unsafe_code)]
//! Immutable, explicitly pinned references-only native webhook routes.

use std::net::IpAddr;
use std::time::Duration;

use fss_core::{CanonicalEncoder, ContentDigest, DigestAlgorithm};
use fss_reference::notify::DisclosureProfile;
use fss_reference::notify::webhook::{HttpsWebhookTarget, ValidatedHttpsUrl};
use fss_reference::notify::x509::TlsTrustPolicy;
use fss_vault::SecretId;

use super::NativeNotificationError;

/// Immutable HTTPS destination. Native delivery never accepts mutable transport fields or
/// a caller-supplied route digest as authority.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeWebhookRoute {
    target: HttpsWebhookTarget,
    timeout: Duration,
    destination_digest: ContentDigest,
    route_digest: ContentDigest,
    scope_resource: String,
}

impl NativeWebhookRoute {
    /// Builds a references-only signed webhook, pinned to exactly one peer SPKI.
    ///
    /// Query parameters are refused so endpoint tokens cannot enter an approval or diagnostic.
    /// Delivery uses the host resolver; there is no address override or redirect authority.
    pub fn new(
        target_id: &str,
        url: &str,
        secret_id: SecretId,
        pin_spki: ContentDigest,
        timeout: Duration,
    ) -> Result<Self, NativeNotificationError> {
        if target_id.is_empty() || target_id.len() > 128 || url.contains('?') {
            return Err(NativeNotificationError::Invalid(
                "native webhook target is empty, oversized, or contains a query",
            ));
        }
        if pin_spki.algorithm() != DigestAlgorithm::Sha256
            || pin_spki.bytes() == [0; 32]
            || pin_spki.is_laboratory()
        {
            return Err(NativeNotificationError::Invalid(
                "native webhook requires a nonzero SHA-256 SPKI pin",
            ));
        }
        if timeout < Duration::from_millis(1)
            || timeout > Duration::from_secs(30)
            || timeout.subsec_nanos() % 1_000_000 != 0
        {
            return Err(NativeNotificationError::Invalid(
                "native webhook timeout must be within 1..=30000 milliseconds",
            ));
        }
        let canonical_url = canonical_endpoint(url)?;
        let target = HttpsWebhookTarget::new(
            target_id,
            &canonical_url,
            secret_id,
            TlsTrustPolicy::from_pinned_leaf_spki(pin_spki),
            DisclosureProfile::ReferencesV1,
            None,
            None,
        )
        .map_err(|_| NativeNotificationError::Invalid("invalid native HTTPS webhook route"))?;
        let mut destination = CanonicalEncoder::new();
        destination.text("fss.daemon.native_notification_destination.v1");
        // A label is not a destination. Relabelling a route must not reset at-most-once
        // protection after acceptance or a lost acknowledgement at the same endpoint.
        destination.text(&target.url.host);
        destination.u32(u32::from(target.url.port));
        destination.text(&target.url.path);
        destination.text(DisclosureProfile::ReferencesV1.as_str());
        let destination_digest = ContentDigest::sha256(&destination.finish());

        // The reference route digest does not include TLS trust. Bind it here, together
        // with the attempt bound, so changing either invalidates the exact approval.
        let mut route = CanonicalEncoder::new();
        route.text("fss.daemon.native_notification_route.v1");
        route.digest(target.route_digest);
        route.digest(pin_spki);
        route.u64(timeout.as_secs());
        route.u32(timeout.subsec_nanos());
        route.text("host-resolver-v1");
        route.u64(super::MAX_NATIVE_NOTIFICATION_REQUEST_BYTES as u64);
        route.u64(super::MAX_NATIVE_NOTIFICATION_RESPONSE_BYTES as u64);
        let route_digest = ContentDigest::sha256(&route.finish());
        let scope_resource = format!(
            "native-webhook:{}",
            target.secret_scope.scope_digest().to_text()
        );
        Ok(Self {
            target,
            timeout,
            destination_digest,
            route_digest,
            scope_resource,
        })
    }

    /// Validated transport target. No mutable view is exposed.
    #[must_use]
    pub const fn target(&self) -> &HttpsWebhookTarget {
        &self.target
    }

    /// Approved maximum elapsed time for the transport attempt.
    #[must_use]
    pub const fn timeout(&self) -> Duration {
        self.timeout
    }

    /// Exact route including trust, disclosure, secret handle, and attempt bounds.
    #[must_use]
    pub const fn route_digest(&self) -> ContentDigest {
        self.route_digest
    }

    /// The exact pinned peer public-key identity the operator approves.
    #[must_use]
    pub fn pin_spki(&self) -> ContentDigest {
        self.target.tls_trust.pinned_leaf_spki_sha256[0]
    }

    /// Scoped vault handle. This exposes no secret material.
    #[must_use]
    pub const fn secret_id(&self) -> &SecretId {
        &self.target.hmac_secret_id
    }

    /// Resource checked by both `AdapterNet` and `AdapterAuth` runtime grants.
    #[must_use]
    pub fn scope_resource(&self) -> &str {
        &self.scope_resource
    }

    /// Exact normalized endpoint presented for operator review; query strings are forbidden.
    #[must_use]
    pub fn endpoint_url(&self) -> String {
        let host = &self.target.url.host;
        if host.contains(':') {
            format!(
                "https://[{host}]:{}{}",
                self.target.url.port, self.target.url.path
            )
        } else {
            format!(
                "https://{host}:{}{}",
                self.target.url.port, self.target.url.path
            )
        }
    }

    pub(super) const fn destination_digest(&self) -> ContentDigest {
        self.destination_digest
    }
}

fn canonical_endpoint(url: &str) -> Result<String, NativeNotificationError> {
    let parsed = ValidatedHttpsUrl::parse_production(url)
        .map_err(|_| NativeNotificationError::Invalid("invalid native HTTPS webhook URL"))?;
    let host = if let Ok(address) = parsed.host.parse::<IpAddr>() {
        address.to_string()
    } else {
        let hostname = parsed.host.trim_end_matches('.');
        if hostname.is_empty()
            || hostname.contains(':')
            || hostname
                .bytes()
                .all(|byte| byte.is_ascii_digit() || byte == b'.')
            || hostname.split('.').any(|label| {
                label.is_empty()
                    || label.len() > 63
                    || label.starts_with('-')
                    || label.ends_with('-')
            })
        {
            return Err(NativeNotificationError::Invalid(
                "native webhook hostname is invalid or has an ambiguous numeric spelling",
            ));
        }
        hostname.to_owned()
    };
    let input = parsed.path.as_bytes();
    let mut path = String::with_capacity(input.len());
    let mut offset = 0;
    while offset < input.len() {
        let byte = input[offset];
        if byte == b'\\' {
            return Err(NativeNotificationError::Invalid(
                "ambiguous native webhook path",
            ));
        }
        if byte != b'%' {
            path.push(char::from(byte));
            offset += 1;
            continue;
        }
        let Some(pair) = input.get(offset + 1..offset + 3) else {
            return Err(NativeNotificationError::Invalid(
                "incomplete native URL escape",
            ));
        };
        let high = char::from(pair[0]).to_digit(16);
        let low = char::from(pair[1]).to_digit(16);
        let Some(decoded) = high.zip(low).map(|(high, low)| (high * 16 + low) as u8) else {
            return Err(NativeNotificationError::Invalid(
                "invalid native URL escape",
            ));
        };
        if decoded <= 0x20 || decoded == 0x7f || decoded == b'/' || decoded == b'\\' {
            return Err(NativeNotificationError::Invalid(
                "ambiguous native URL path escape",
            ));
        }
        if decoded.is_ascii_alphanumeric() || b"-._~".contains(&decoded) {
            path.push(char::from(decoded));
        } else {
            path.push('%');
            path.push(char::from(pair[0].to_ascii_uppercase()));
            path.push(char::from(pair[1].to_ascii_uppercase()));
        }
        offset += 3;
    }
    if host.contains(':') {
        Ok(format!("https://[{host}]:{}{path}", parsed.port))
    } else {
        Ok(format!("https://{host}:{}{path}", parsed.port))
    }
}

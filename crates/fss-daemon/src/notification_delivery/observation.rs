#![forbid(unsafe_code)]
//! Bounded immutable acceptance evidence, retained before the effect references it.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use fss_core::{
    CanonicalDecode, CanonicalDecoder, CanonicalEncode, CanonicalEncoder, ContentDigest,
    ContractError, IdempotencyKey, OperationId, OperationReceipt, TimestampNs,
};
use fss_reference::notify::{
    DeliveryObservation, DeliveryReceipt, DisclosureProfile, DnsResolutionReceipt,
};

use super::{NativeNotificationError, NativeNotificationPlan};
use crate::telemetry::escape_json;

const OBSERVATION_DOMAIN: &str = "fss.daemon.native_notification_observation.v1";
const OBSERVATION_DIRECTORY: &str = "effects/native-notification-observations";
const MAX_OBSERVATION_BYTES: usize = 16 * 1024;
const MAX_DNS_ADDRESSES: usize = 64;

/// Complete secret-free transport acceptance witness tied to the native prepared intent.
/// This proves the authenticated relay's response, not eventual delivery to a person.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeNotificationObservation {
    /// Exact native plan the operator approved.
    pub approval_digest: ContentDigest,
    /// Exact native request digest in the durable prepared intent.
    pub intent_request_digest: ContentDigest,
    /// Exact current-native precondition digest in that intent.
    pub authority_digest: ContentDigest,
    /// Complete route digest, including trust and bounded transport policy.
    pub route_digest: ContentDigest,
    /// Complete DNS, verified TLS peer, protocol, and request witness.
    pub transport: DeliveryObservation,
}

impl NativeNotificationObservation {
    pub(super) fn from_receipt(
        plan: &NativeNotificationPlan,
        receipt: &DeliveryReceipt,
    ) -> Result<Self, NativeNotificationError> {
        let transport = &receipt.observation;
        if transport.operation_id != *plan.operation_id()
            || transport.idempotency_key != *plan.idempotency_key()
            || transport.route_digest != plan.route.target().route_digest
            || transport.tls_peer_spki_sha256
                != plan.route.target().tls_trust.pinned_leaf_spki_sha256[0]
            || transport.dns_receipt.hostname != plan.route.target().url.host
            || transport.dns_receipt.port != plan.route.target().url.port
        {
            return Err(NativeNotificationError::Custody(
                "native acceptance receipt does not match the exact approved route",
            ));
        }
        let observation = Self {
            approval_digest: plan.approval_digest(),
            intent_request_digest: plan.intent.request_digest,
            authority_digest: plan.intent.precondition_digest,
            route_digest: plan.route.route_digest(),
            transport: transport.clone(),
        };
        observation.validate()?;
        Ok(observation)
    }

    fn validate(&self) -> Result<(), NativeNotificationError> {
        let observed = &self.transport;
        let dns = &observed.dns_receipt;
        if observed.relay_kind != "https_webhook"
            || observed.disclosure_profile != DisclosureProfile::ReferencesV1
            || observed.visual_receipt_digest.is_some()
            || !(200..300).contains(&observed.protocol_status)
            || dns.hostname.is_empty()
            || dns.hostname.len() > 253
            || dns.port == 0
            || dns.resolved_addrs.is_empty()
            || dns.resolved_addrs.len() > MAX_DNS_ADDRESSES
            || dns
                .resolved_addrs
                .iter()
                .any(|address| address.port() != dns.port)
        {
            return Err(NativeNotificationError::Custody(
                "native acceptance observation has invalid or unbounded fields",
            ));
        }
        let verified_dns = DnsResolutionReceipt::new(
            &dns.hostname,
            dns.port,
            dns.resolved_addrs.clone(),
            dns.resolved_at_ns,
        )
        .map_err(|_| NativeNotificationError::Custody("invalid native DNS observation"))?;
        let verified = DeliveryObservation::seal(
            observed.operation_id.clone(),
            observed.idempotency_key.clone(),
            &observed.relay_kind,
            observed.route_digest,
            verified_dns,
            observed.tls_peer_spki_sha256,
            observed.tls_peer_cert_sha256,
            observed.disclosure_profile,
            observed.visual_receipt_digest,
            observed.protocol_status,
            observed.request_digest,
            observed.observed_at_ns,
        );
        if &verified != observed {
            return Err(NativeNotificationError::Custody(
                "native acceptance observation has a mismatched canonical digest",
            ));
        }
        Ok(())
    }

    fn canonical_bytes(&self) -> Result<Vec<u8>, NativeNotificationError> {
        self.validate()?;
        let mut enc = CanonicalEncoder::new();
        enc.text(OBSERVATION_DOMAIN);
        enc.digest(self.approval_digest);
        enc.digest(self.intent_request_digest);
        enc.digest(self.authority_digest);
        enc.digest(self.route_digest);
        let observed = &self.transport;
        observed.operation_id.encode_canonical(&mut enc);
        observed.idempotency_key.encode_canonical(&mut enc);
        enc.text(&observed.relay_kind);
        enc.digest(observed.route_digest);
        let dns = &observed.dns_receipt;
        enc.text(&dns.hostname);
        enc.u32(u32::from(dns.port));
        enc.u64(dns.resolved_addrs.len() as u64);
        for address in &dns.resolved_addrs {
            enc.text(&address.to_string());
        }
        dns.resolved_at_ns.encode_canonical(&mut enc);
        enc.digest(dns.resolution_digest);
        enc.digest(observed.tls_peer_spki_sha256);
        enc.digest(observed.tls_peer_cert_sha256);
        enc.text(observed.disclosure_profile.as_str());
        enc.bool(false);
        enc.u32(u32::from(observed.protocol_status));
        enc.digest(observed.request_digest);
        observed.observed_at_ns.encode_canonical(&mut enc);
        enc.digest(observed.observation_digest);
        let bytes = enc.finish_checked().map_err(malformed)?;
        if bytes.len() > MAX_OBSERVATION_BYTES {
            return Err(NativeNotificationError::Custody(
                "native acceptance observation exceeds its retained byte budget",
            ));
        }
        Ok(bytes)
    }

    fn decode(bytes: &[u8]) -> Result<Self, NativeNotificationError> {
        let mut dec = CanonicalDecoder::new(bytes);
        if dec.text().map_err(malformed)? != OBSERVATION_DOMAIN {
            return Err(NativeNotificationError::Custody(
                "unknown native observation schema",
            ));
        }
        let approval_digest = dec.digest().map_err(malformed)?;
        let intent_request_digest = dec.digest().map_err(malformed)?;
        let authority_digest = dec.digest().map_err(malformed)?;
        let route_digest = dec.digest().map_err(malformed)?;
        let operation_id = OperationId::decode_canonical(&mut dec).map_err(malformed)?;
        let idempotency_key = IdempotencyKey::decode_canonical(&mut dec).map_err(malformed)?;
        let relay_kind = dec.text().map_err(malformed)?.to_owned();
        let transport_route = dec.digest().map_err(malformed)?;
        let hostname = dec.text().map_err(malformed)?.to_owned();
        let port = u16::try_from(dec.u32().map_err(malformed)?)
            .map_err(|_| NativeNotificationError::Custody("invalid native observation port"))?;
        let count = dec.u64().map_err(malformed)?;
        if count == 0 || count > MAX_DNS_ADDRESSES as u64 {
            return Err(NativeNotificationError::Custody(
                "unbounded native DNS observation",
            ));
        }
        let mut resolved_addrs = Vec::with_capacity(count as usize);
        for _ in 0..count {
            let text = dec.text().map_err(malformed)?;
            let address: SocketAddr = text.parse().map_err(|_| {
                NativeNotificationError::Custody("malformed native DNS address witness")
            })?;
            if address.to_string() != text {
                return Err(NativeNotificationError::Custody(
                    "noncanonical native DNS address",
                ));
            }
            resolved_addrs.push(address);
        }
        let resolved_at_ns = TimestampNs::decode_canonical(&mut dec).map_err(malformed)?;
        let resolution_digest = dec.digest().map_err(malformed)?;
        let tls_peer_spki_sha256 = dec.digest().map_err(malformed)?;
        let tls_peer_cert_sha256 = dec.digest().map_err(malformed)?;
        if dec.text().map_err(malformed)? != "references-v1" || dec.bool().map_err(malformed)? {
            return Err(NativeNotificationError::Custody(
                "native observation violates disclosure",
            ));
        }
        let protocol_status = u16::try_from(dec.u32().map_err(malformed)?)
            .map_err(|_| NativeNotificationError::Custody("invalid native protocol status"))?;
        let request_digest = dec.digest().map_err(malformed)?;
        let observed_at_ns = TimestampNs::decode_canonical(&mut dec).map_err(malformed)?;
        let observation_digest = dec.digest().map_err(malformed)?;
        dec.ensure_finished().map_err(malformed)?;
        let observation = Self {
            approval_digest,
            intent_request_digest,
            authority_digest,
            route_digest,
            transport: DeliveryObservation {
                operation_id,
                idempotency_key,
                relay_kind,
                route_digest: transport_route,
                dns_receipt: DnsResolutionReceipt {
                    hostname,
                    port,
                    resolved_addrs,
                    resolved_at_ns,
                    resolution_digest,
                },
                tls_peer_spki_sha256,
                tls_peer_cert_sha256,
                disclosure_profile: DisclosureProfile::ReferencesV1,
                visual_receipt_digest: None,
                protocol_status,
                request_digest,
                observed_at_ns,
                observation_digest,
            },
        };
        observation.validate()?;
        if observation.canonical_bytes()? != bytes {
            return Err(NativeNotificationError::Custody(
                "noncanonical native observation bytes",
            ));
        }
        Ok(observation)
    }

    /// Secret-free observation summary, keeping relay acceptance distinct from delivery.
    #[must_use]
    pub fn to_json(&self) -> String {
        format!(
            concat!(
                "{{\"approval_digest\":\"{}\",\"authority_digest\":\"{}\",",
                "\"route_digest\":\"{}\",\"relay_kind\":\"{}\",",
                "\"dns_resolution_digest\":\"{}\",\"tls_peer_spki_sha256\":\"{}\",",
                "\"tls_peer_cert_sha256\":\"{}\",\"protocol_status\":{},",
                "\"transport_observation_digest\":\"{}\",\"disclosure_profile\":\"references-v1\"}}"
            ),
            self.approval_digest.to_text(),
            self.authority_digest.to_text(),
            self.route_digest.to_text(),
            escape_json(&self.transport.relay_kind),
            self.transport.dns_receipt.resolution_digest.to_text(),
            self.transport.tls_peer_spki_sha256.to_text(),
            self.transport.tls_peer_cert_sha256.to_text(),
            self.transport.protocol_status,
            self.transport.observation_digest.to_text(),
        )
    }
}

fn malformed(_: ContractError) -> NativeNotificationError {
    NativeNotificationError::Custody("malformed native notification observation")
}

fn directory(root: &Path) -> PathBuf {
    root.join(OBSERVATION_DIRECTORY)
}

fn verify_directory(path: &Path) -> Result<(), NativeNotificationError> {
    let metadata = fs::symlink_metadata(path).map_err(|_| {
        NativeNotificationError::Custody("native notification observation directory is missing")
    })?;
    if !metadata.file_type().is_dir() || metadata.file_type().is_symlink() {
        return Err(NativeNotificationError::Custody(
            "native notification observation directory has invalid custody",
        ));
    }
    Ok(())
}

fn name(digest: ContentDigest) -> String {
    format!("{}.fssn", digest.to_text().replace(':', "-"))
}

pub(super) fn retain(
    root: &Path,
    observation: &NativeNotificationObservation,
    check: impl Fn() -> Result<(), NativeNotificationError>,
) -> Result<ContentDigest, NativeNotificationError> {
    check()?;
    let bytes = observation.canonical_bytes()?;
    let digest = ContentDigest::sha256(&bytes);
    let directory = directory(root);
    match fs::create_dir(&directory) {
        Ok(()) => {
            File::open(root.join("effects"))
                .and_then(|directory| directory.sync_all())
                .map_err(|_| {
                    NativeNotificationError::Custody("cannot retain observation directory")
                })?;
        }
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(_) => {
            return Err(NativeNotificationError::Custody(
                "cannot create observation custody",
            ));
        }
    }
    verify_directory(&directory)?;
    let final_path = directory.join(name(digest));
    if final_path.try_exists().map_err(|_| {
        NativeNotificationError::Custody("cannot inspect existing native observation")
    })? {
        if read_bytes(&final_path)? != bytes {
            return Err(NativeNotificationError::Custody(
                "existing native observation differs",
            ));
        }
        check()?;
        return Ok(digest);
    }
    check()?;
    let staging_path = directory.join(format!("{}.staged", name(digest)));
    let mut staging = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&staging_path)
        .map_err(|_| {
            NativeNotificationError::Custody("cannot stage native acceptance observation")
        })?;
    staging
        .write_all(&bytes)
        .and_then(|()| staging.sync_all())
        .map_err(|_| {
            NativeNotificationError::Custody("cannot durably stage native acceptance observation")
        })?;
    check()?;
    fs::rename(&staging_path, &final_path).map_err(|_| {
        NativeNotificationError::Custody("cannot publish native acceptance observation")
    })?;
    File::open(&directory)
        .and_then(|directory| directory.sync_all())
        .map_err(|_| {
            NativeNotificationError::Custody("cannot durably publish native acceptance observation")
        })?;
    check()?;
    if read_bytes(&final_path)? != bytes {
        return Err(NativeNotificationError::Custody(
            "published native observation differs",
        ));
    }
    Ok(digest)
}

fn read_bytes(path: &Path) -> Result<Vec<u8>, NativeNotificationError> {
    let metadata = fs::symlink_metadata(path).map_err(|_| {
        NativeNotificationError::Custody("retained native acceptance observation is missing")
    })?;
    if !metadata.file_type().is_file()
        || metadata.file_type().is_symlink()
        || metadata.len() > MAX_OBSERVATION_BYTES as u64
    {
        return Err(NativeNotificationError::Custody(
            "native observation is not a bounded regular file",
        ));
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    File::open(path)
        .and_then(|file| {
            file.take(MAX_OBSERVATION_BYTES as u64 + 1)
                .read_to_end(&mut bytes)
        })
        .map_err(|_| NativeNotificationError::Custody("cannot read retained native observation"))?;
    if bytes.len() > MAX_OBSERVATION_BYTES {
        return Err(NativeNotificationError::Custody(
            "native observation exceeds its read budget",
        ));
    }
    Ok(bytes)
}

pub(super) fn read(
    root: &Path,
    digest: ContentDigest,
    operation: &OperationReceipt,
    check: impl Fn() -> Result<(), NativeNotificationError>,
) -> Result<NativeNotificationObservation, NativeNotificationError> {
    check()?;
    let directory = directory(root);
    verify_directory(&directory)?;
    let bytes = read_bytes(&directory.join(name(digest)))?;
    if ContentDigest::sha256(&bytes) != digest {
        return Err(NativeNotificationError::Custody(
            "native observation content digest differs",
        ));
    }
    let observation = NativeNotificationObservation::decode(&bytes)?;
    if observation.transport.operation_id != operation.intent.operation_id
        || observation.transport.idempotency_key != operation.intent.idempotency_key
        || observation.intent_request_digest != operation.intent.request_digest
        || observation.authority_digest != operation.intent.precondition_digest
    {
        return Err(NativeNotificationError::Custody(
            "native observation belongs to another intent",
        ));
    }
    check()?;
    Ok(observation)
}

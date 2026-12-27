#![forbid(unsafe_code)]
//! Strict bounded X.509 v3 DER certificate parser, PEM & OS root CA bundle loader, Ed25519
//! certificate generator, and fail-closed WebPKI chain/pin/hostname/validity verifier
//! (`ERR-NOTIFY-TLS-CERT-001`).
//!
//! Supports Ed25519 (`1.3.101.112`), ECDSA NIST P-256 (`secp256r1`) and P-384 (`secp384r1`),
//! RSA (`2048..=4096` bits) with RSASSA-PSS (`1.2.840.113549.1.1.10`) and RSASSA-PKCS1-v1_5
//! SHA-256/384/512 (for X.509 certificate chains only; PKCS#1 v1.5 is strictly forbidden for
//! TLS 1.3 `CertificateVerify` per RFC 8446 §4.4.3).

use core::fmt;
use std::fs::File;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

use fss_core::{CanonicalEncoder, ContentDigest, TimestampNs, sha256};

use super::ecdsa_p256::{P256VerifyingKey, P384VerifyingKey};
use super::ed25519::{Ed25519SigningKey, Ed25519VerifyingKey};
use super::rsa_verify::{RsaHashAlgorithm, RsaPssParams, RsaPublicKey};
use super::sha384::{sha384, sha512};

/// Stable error code for all X.509 / TLS certificate verification refusals.
pub const ERR_NOTIFY_TLS_CERT_001: &str = "ERR-NOTIFY-TLS-CERT-001";
/// Canonical SHA-256 domain separator for [`TlsTrustPolicy::digest`].
pub const NOTIFY_TLS_TRUST_POLICY_DOMAIN: &str = "fss.notify.tls_trust_policy.v1";
/// Maximum DER byte size accepted for a single certificate (32 KiB).
pub const MAX_CERT_DER_BYTES: usize = 32 * 1024;
/// Maximum certificates allowed in a presented peer chain.
pub const MAX_CERT_CHAIN_LEN: usize = 6;
/// Maximum PEM root bundle input size for explicit `--ca-pem` bundles (256 KiB).
pub const MAX_PEM_BUNDLE_BYTES: usize = 256 * 1024;
/// Maximum byte size read when loading an OS system root CA PEM bundle (4 MiB).
pub const MAX_SYSTEM_ROOT_BUNDLE_BYTES: usize = 4 * 1024 * 1024;
/// Maximum certificates parsed from a single PEM bundle.
pub const MAX_PEM_BUNDLE_CERTS: usize = 512;
/// Maximum SAN entries parsed per certificate.
pub const MAX_SAN_ENTRIES: usize = 128;

/// Well-known Linux/BSD/macOS system root CA PEM bundle locations probed in order.
pub const SYSTEM_ROOT_CA_PATHS: &[&str] = &[
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/cert.pem",
];

/// TLS 1.3 `SignatureScheme` code points (RFC 8446 §4.2.3).
pub const TLS_SIG_ECDSA_SECP256R1_SHA256: [u8; 2] = [0x04, 0x03];
/// TLS 1.3 `SignatureScheme` code point for ECDSA P-384 + SHA-384.
pub const TLS_SIG_ECDSA_SECP384R1_SHA384: [u8; 2] = [0x05, 0x03];
/// TLS 1.3 `SignatureScheme` code point for RSA-PSS (rsaEncryption SPKI) + SHA-256.
pub const TLS_SIG_RSA_PSS_RSAE_SHA256: [u8; 2] = [0x08, 0x04];
/// TLS 1.3 `SignatureScheme` code point for RSA-PSS (rsaEncryption SPKI) + SHA-384.
pub const TLS_SIG_RSA_PSS_RSAE_SHA384: [u8; 2] = [0x08, 0x05];
/// TLS 1.3 `SignatureScheme` code point for RSA-PSS (rsaEncryption SPKI) + SHA-512.
pub const TLS_SIG_RSA_PSS_RSAE_SHA512: [u8; 2] = [0x08, 0x06];
/// TLS 1.3 `SignatureScheme` code point for Ed25519.
pub const TLS_SIG_ED25519: [u8; 2] = [0x08, 0x07];
/// TLS `SignatureScheme` code point for RSA PKCS#1 v1.5 + SHA-256 (X.509 certs only).
pub const TLS_SIG_RSA_PKCS1_SHA256: [u8; 2] = [0x04, 0x01];
/// TLS `SignatureScheme` code point for RSA PKCS#1 v1.5 + SHA-384 (X.509 certs only).
pub const TLS_SIG_RSA_PKCS1_SHA384: [u8; 2] = [0x05, 0x01];
/// TLS `SignatureScheme` code point for RSA PKCS#1 v1.5 + SHA-512 (X.509 certs only).
pub const TLS_SIG_RSA_PKCS1_SHA512: [u8; 2] = [0x06, 0x01];

const OID_ED25519: &[u8] = &[0x2b, 0x65, 0x70]; // 1.3.101.112
const OID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]; // 1.2.840.10045.2.1
const OID_PRIME256V1: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]; // 1.2.840.10045.3.1.7
const OID_SECP384R1: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22]; // 1.3.132.0.34
const OID_ECDSA_WITH_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]; // 1.2.840.10045.4.3.2
const OID_ECDSA_WITH_SHA384: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03]; // 1.2.840.10045.4.3.3
const OID_ECDSA_WITH_SHA512: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x04]; // 1.2.840.10045.4.3.4
const OID_RSA_ENCRYPTION: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01]; // 1.2.840.113549.1.1.1
const OID_RSA_MGF1: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x08]; // 1.2.840.113549.1.1.8
const OID_RSASSA_PSS: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a]; // 1.2.840.113549.1.1.10
const OID_SHA256_WITH_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b]; // 1.2.840.113549.1.1.11
const OID_SHA384_WITH_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c]; // 1.2.840.113549.1.1.12
const OID_SHA512_WITH_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d]; // 1.2.840.113549.1.1.13
const OID_SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01]; // 2.16.840.1.101.3.4.2.1
const OID_SHA384: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02]; // 2.16.840.1.101.3.4.2.2
const OID_SHA512: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03]; // 2.16.840.1.101.3.4.2.3

const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
const OID_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x0f]; // 2.5.29.15
const OID_SAN: &[u8] = &[0x55, 0x1d, 0x11]; // 2.5.29.17
const OID_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13]; // 2.5.29.19
const OID_EXT_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x25]; // 2.5.29.37
const OID_EKU_SERVER_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01]; // 1.3.6.1.5.5.7.3.1
const OID_EKU_ANY: &[u8] = &[0x55, 0x1d, 0x25, 0x00]; // 2.5.29.37.0

/// RFC 5280 §4.2.1.3 `KeyUsage` bit 0 (`digitalSignature`, `byte0 & 0x80`).
const KEY_USAGE_DIGITAL_SIGNATURE: u16 = 0x8000;
/// RFC 5280 §4.2.1.3 `KeyUsage` bit 5 (`keyCertSign`, `byte0 & 0x04`).
const KEY_USAGE_KEY_CERT_SIGN: u16 = 0x0400;

/// Typed certificate parsing or verification error (always maps to [`ERR_NOTIFY_TLS_CERT_001`]).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct X509Error {
    /// Stable refusal detail (never includes secret keys or raw tokens).
    pub detail: String,
}

impl X509Error {
    fn new(detail: impl Into<String>) -> Self {
        Self {
            detail: detail.into(),
        }
    }

    /// Stable FSS error code for all X.509 verification refusals.
    #[must_use]
    pub const fn error_code(&self) -> &'static str {
        ERR_NOTIFY_TLS_CERT_001
    }
}

impl fmt::Display for X509Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{ERR_NOTIFY_TLS_CERT_001}: {}", self.detail)
    }
}

impl std::error::Error for X509Error {}

/// Validated subject public key extracted from an X.509 `SubjectPublicKeyInfo`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PublicKey {
    /// RFC 8032 Ed25519 verifying key (`1.3.101.112`).
    Ed25519(Ed25519VerifyingKey),
    /// NIST P-256 (`secp256r1`) uncompressed ECDSA verifying key.
    EcdsaP256(Box<P256VerifyingKey>),
    /// NIST P-384 (`secp384r1`) uncompressed ECDSA verifying key.
    EcdsaP384(Box<P384VerifyingKey>),
    /// RSA (`1.2.840.113549.1.1.1`, `2048..=4096` bits) verifying key.
    Rsa(Box<RsaPublicKey>),
}

impl PublicKey {
    /// Returns the inner Ed25519 key if this SPKI is Ed25519.
    #[must_use]
    pub const fn as_ed25519(&self) -> Option<&Ed25519VerifyingKey> {
        match self {
            Self::Ed25519(vk) => Some(vk),
            _ => None,
        }
    }

    /// Verifies an X.509 certificate `tbsCertificate` signature under `alg`.
    pub fn verify_x509(
        &self,
        alg: SignatureAlgorithm,
        tbs_der: &[u8],
        signature: &[u8],
    ) -> Result<(), X509Error> {
        match (self, alg) {
            (Self::Ed25519(vk), SignatureAlgorithm::Ed25519) => vk
                .verify(tbs_der, signature)
                .map_err(|_| X509Error::new("Ed25519 certificate signature invalid")),
            (Self::EcdsaP256(vk), SignatureAlgorithm::EcdsaSha256) => vk
                .verify_sha256(tbs_der, signature)
                .map_err(|_| X509Error::new("ECDSA P-256 SHA-256 certificate signature invalid")),
            (Self::EcdsaP256(vk), SignatureAlgorithm::EcdsaSha384) => vk
                .verify_prehashed(&sha384(tbs_der), signature)
                .map_err(|_| X509Error::new("ECDSA P-256 SHA-384 certificate signature invalid")),
            (Self::EcdsaP256(vk), SignatureAlgorithm::EcdsaSha512) => vk
                .verify_prehashed(&sha512(tbs_der), signature)
                .map_err(|_| X509Error::new("ECDSA P-256 SHA-512 certificate signature invalid")),
            (Self::EcdsaP384(vk), SignatureAlgorithm::EcdsaSha384) => vk
                .verify_sha384(tbs_der, signature)
                .map_err(|_| X509Error::new("ECDSA P-384 SHA-384 certificate signature invalid")),
            (Self::EcdsaP384(vk), SignatureAlgorithm::EcdsaSha256) => vk
                .verify_prehashed(&sha256(tbs_der), signature)
                .map_err(|_| X509Error::new("ECDSA P-384 SHA-256 certificate signature invalid")),
            (Self::EcdsaP384(vk), SignatureAlgorithm::EcdsaSha512) => vk
                .verify_prehashed(&sha512(tbs_der), signature)
                .map_err(|_| X509Error::new("ECDSA P-384 SHA-512 certificate signature invalid")),
            (Self::Rsa(vk), SignatureAlgorithm::RsaPkcs1(hash)) => vk
                .verify_pkcs1_v15(hash, tbs_der, signature)
                .map_err(|_| X509Error::new("RSA PKCS#1 v1.5 certificate signature invalid")),
            (Self::Rsa(vk), SignatureAlgorithm::RsaPss(params)) => vk
                .verify_pss_with_params(params, tbs_der, signature)
                .map_err(|_| X509Error::new("RSA-PSS certificate signature invalid")),
            _ => Err(X509Error::new(
                "issuer public key type incompatible with certificate signature algorithm",
            )),
        }
    }

    /// Verifies a TLS 1.3 `CertificateVerify` signature under strict RFC 8446 §4.2.3 / §4.4.3 rules.
    ///
    /// Rejects RSA PKCS#1 v1.5 schemes (`0x0401`, `0x0501`, `0x0601`) and mismatched curve/hash pairs.
    pub fn verify_tls13_certificate_verify(
        &self,
        scheme: [u8; 2],
        content: &[u8],
        signature: &[u8],
    ) -> Result<(), X509Error> {
        if matches!(
            scheme,
            TLS_SIG_RSA_PKCS1_SHA256 | TLS_SIG_RSA_PKCS1_SHA384 | TLS_SIG_RSA_PKCS1_SHA512
        ) {
            return Err(X509Error::new(
                "RSA PKCS#1 v1.5 forbidden in TLS 1.3 CertificateVerify (RFC 8446 §4.4.3)",
            ));
        }
        match (self, scheme) {
            (Self::Ed25519(vk), TLS_SIG_ED25519) => vk
                .verify(content, signature)
                .map_err(|_| X509Error::new("TLS CertificateVerify Ed25519 signature invalid")),
            (Self::EcdsaP256(vk), TLS_SIG_ECDSA_SECP256R1_SHA256) => vk
                .verify_sha256(content, signature)
                .map_err(|_| X509Error::new("TLS CertificateVerify ECDSA P-256 signature invalid")),
            (Self::EcdsaP384(vk), TLS_SIG_ECDSA_SECP384R1_SHA384) => vk
                .verify_sha384(content, signature)
                .map_err(|_| X509Error::new("TLS CertificateVerify ECDSA P-384 signature invalid")),
            (Self::Rsa(vk), TLS_SIG_RSA_PSS_RSAE_SHA256) => vk
                .verify_pss(RsaHashAlgorithm::Sha256, content, signature)
                .map_err(|_| {
                    X509Error::new("TLS CertificateVerify RSA-PSS SHA-256 signature invalid")
                }),
            (Self::Rsa(vk), TLS_SIG_RSA_PSS_RSAE_SHA384) => vk
                .verify_pss(RsaHashAlgorithm::Sha384, content, signature)
                .map_err(|_| {
                    X509Error::new("TLS CertificateVerify RSA-PSS SHA-384 signature invalid")
                }),
            (Self::Rsa(vk), TLS_SIG_RSA_PSS_RSAE_SHA512) => vk
                .verify_pss(RsaHashAlgorithm::Sha512, content, signature)
                .map_err(|_| {
                    X509Error::new("TLS CertificateVerify RSA-PSS SHA-512 signature invalid")
                }),
            _ => Err(X509Error::new(format!(
                "unsupported or key-mismatched TLS 1.3 CertificateVerify scheme 0x{:02x}{:02x}",
                scheme[0], scheme[1]
            ))),
        }
    }
}

/// Supported X.509 certificate signature algorithms.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SignatureAlgorithm {
    /// RFC 8410 Ed25519 (`1.3.101.112`).
    Ed25519,
    /// RFC 5758 `ecdsa-with-SHA256` (`1.2.840.10045.4.3.2`).
    EcdsaSha256,
    /// RFC 5758 `ecdsa-with-SHA384` (`1.2.840.10045.4.3.3`).
    EcdsaSha384,
    /// RFC 5758 `ecdsa-with-SHA512` (`1.2.840.10045.4.3.4`).
    EcdsaSha512,
    /// RFC 8017 / RFC 4055 `sha{256,384,512}WithRSAEncryption` (X.509 chains only).
    RsaPkcs1(RsaHashAlgorithm),
    /// RFC 4055 `id-RSASSA-PSS` (`1.2.840.113549.1.1.10`) with parsed parameters.
    RsaPss(RsaPssParams),
}

/// Parsed Subject Alternative Name entry from extension `2.5.29.17`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SanEntry {
    /// DNS hostname entry (`dNSName [2]`), stored lower-cased.
    DnsName(String),
    /// IP address entry (`iPAddress [7]`).
    IpAddress(IpAddr),
}

/// Parsed, verified-structure X.509 v3 certificate supporting Ed25519, ECDSA P-256/P-384, and RSA.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ParsedX509Cert {
    /// Raw DER encoding of `tbsCertificate` covered by the issuer signature.
    pub tbs_der: Vec<u8>,
    /// Raw DER encoding of `issuer` Name for exact chain matching.
    pub issuer_der: Vec<u8>,
    /// Raw DER encoding of `subject` Name for exact chain matching.
    pub subject_der: Vec<u8>,
    /// Subject Common Name (`2.5.4.3`), if present.
    pub subject_cn: Option<String>,
    /// Parsed Subject Alternative Name entries (`2.5.29.17`).
    pub san_entries: Vec<SanEntry>,
    /// Whether the Subject Alternative Name extension (`2.5.29.17`) was present in the cert.
    pub has_san_extension: bool,
    /// Optional RFC 5280 §4.2.1.3 `KeyUsage` (`2.5.29.15`) bitmask (`byte0 << 8 | byte1`).
    pub key_usage: Option<u16>,
    /// Whether an `ExtendedKeyUsage` (`2.5.29.37`) extension was present in the cert.
    pub has_ext_key_usage: bool,
    /// Whether `ExtendedKeyUsage` includes `id-kp-serverAuth` (`1.3.6.1.5.5.7.3.1`).
    pub eku_server_auth: bool,
    /// Whether `ExtendedKeyUsage` includes `anyExtendedKeyUsage` (`2.5.29.37.0`).
    pub eku_any: bool,
    /// Whether `BasicConstraints` (`2.5.29.19`) sets `cA = TRUE`.
    pub is_ca: bool,
    /// Optional RFC 5280 §4.2.1.9 `BasicConstraints.pathLenConstraint`.
    pub path_len_constraint: Option<usize>,
    /// Certificate validity start (`notBefore`) as Unix epoch seconds.
    pub not_before_unix_s: i64,
    /// Certificate validity end (`notAfter`) as Unix epoch seconds.
    pub not_after_unix_s: i64,
    /// Raw DER encoding of `SubjectPublicKeyInfo`.
    pub spki_der: Vec<u8>,
    /// SHA-256 digest of `spki_der` for SPKI pinning and delivery receipts.
    pub spki_sha256: ContentDigest,
    /// Validated subject public verifying key.
    pub public_key: PublicKey,
    /// Parsed issuer signature algorithm (verified byte-equal between outer cert and `tbsCertificate`).
    pub signature_algorithm: SignatureAlgorithm,
    /// Raw DER TLV bytes of the verified `signatureAlgorithm` `AlgorithmIdentifier`.
    signature_algorithm_raw: Vec<u8>,
    /// Raw issuer signature bytes from the certificate `BIT STRING`.
    pub signature: Vec<u8>,
}

/// Explicit trust anchor policy for TLS 1.3 peer certificate verification (no bypass option).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TlsTrustPolicy {
    /// Pinned trusted CA certificates in DER form (also accepts self-signed pinned leaves).
    pub trusted_ca_certs_der: Vec<Vec<u8>>,
    /// Pinned exact leaf `SubjectPublicKeyInfo` SHA-256 digests.
    pub pinned_leaf_spki_sha256: Vec<ContentDigest>,
}

impl TlsTrustPolicy {
    /// Creates a trust policy pinned to one or more DER root/CA certificates.
    #[must_use]
    pub fn from_ca_certs_der(certs_der: Vec<Vec<u8>>) -> Self {
        Self {
            trusted_ca_certs_der: certs_der,
            pinned_leaf_spki_sha256: Vec::new(),
        }
    }

    /// Creates a trust policy parsed from a bounded PEM root bundle (`<= 256 KiB`).
    pub fn from_pem_bundle(pem: &str) -> Result<Self, X509Error> {
        let certs = parse_pem_certificates(pem)?;
        if certs.is_empty() {
            return Err(X509Error::new(
                "PEM root bundle contained zero certificates",
            ));
        }
        Ok(Self::from_ca_certs_der(certs))
    }

    /// Creates a trust policy populated from the host OS system root CA bundle
    /// via [`load_system_root_cas_pem`].
    pub fn from_system_roots() -> Result<Self, X509Error> {
        let certs = load_system_root_cas_pem()?;
        Ok(Self::from_ca_certs_der(certs))
    }

    /// Creates a trust policy pinned directly to a leaf SPKI SHA-256 digest.
    #[must_use]
    pub fn from_pinned_leaf_spki(spki_sha256: ContentDigest) -> Self {
        Self {
            trusted_ca_certs_der: Vec::new(),
            pinned_leaf_spki_sha256: vec![spki_sha256],
        }
    }

    /// Adds an additional pinned leaf SPKI SHA-256 digest.
    #[must_use]
    pub fn with_pinned_leaf_spki(mut self, spki_sha256: ContentDigest) -> Self {
        self.pinned_leaf_spki_sha256.push(spki_sha256);
        self
    }

    /// Canonical SHA-256 digest of this trust policy (sorted, deduplicated CA cert
    /// SHA-256 hashes and pinned leaf SPKI SHA-256 hashes) under domain
    /// `fss.notify.tls_trust_policy.v1`.
    #[must_use]
    pub fn digest(&self) -> ContentDigest {
        let mut ca_digests: Vec<ContentDigest> = self
            .trusted_ca_certs_der
            .iter()
            .map(|der| ContentDigest::sha256(der))
            .collect();
        ca_digests.sort();
        ca_digests.dedup();

        let mut pin_digests = self.pinned_leaf_spki_sha256.clone();
        pin_digests.sort();
        pin_digests.dedup();

        let mut enc = CanonicalEncoder::new();
        enc.text(NOTIFY_TLS_TRUST_POLICY_DOMAIN);
        enc.u64(ca_digests.len() as u64);
        for d in &ca_digests {
            enc.digest(*d);
        }
        enc.u64(pin_digests.len() as u64);
        for d in &pin_digests {
            enc.digest(*d);
            enc.bool(d.is_laboratory());
        }
        ContentDigest::sha256(&enc.finish())
    }
}

/// Verified peer certificate identity returned by [`verify_certificate_chain`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedPeerCert {
    /// Leaf certificate's verifying key used to verify TLS 1.3 `CertificateVerify`.
    pub leaf_public_key: PublicKey,
    /// SHA-256 digest of the leaf certificate's `SubjectPublicKeyInfo`.
    pub leaf_spki_sha256: ContentDigest,
    /// SHA-256 digest of the leaf certificate DER bytes.
    pub leaf_cert_sha256: ContentDigest,
    /// Matched SNI hostname or IP string.
    pub verified_server_name: String,
}

/// Scans standard OS root CA PEM bundle paths (bounded at [`MAX_SYSTEM_ROOT_BUNDLE_BYTES`])
/// and returns DER bytes for every valid, supported certificate found.
///
/// Legacy root entries using unsupported signature algorithms or curves (for example SHA-1 or
/// P-521) are skipped safely during index load; peer certificate chains are still strictly
/// validated with zero skipping during [`verify_certificate_chain`].
pub fn load_system_root_cas_pem() -> Result<Vec<Vec<u8>>, X509Error> {
    let mut last_err: Option<X509Error> = None;
    for candidate in SYSTEM_ROOT_CA_PATHS {
        let path = Path::new(candidate);
        if matches!(
            std::fs::metadata(path),
            Err(ref e) if e.kind() == std::io::ErrorKind::NotFound
        ) {
            continue;
        }
        match load_root_cas_pem_from_path(path) {
            Ok(certs) => return Ok(certs),
            Err(err) => last_err = Some(err),
        }
    }
    Err(last_err.unwrap_or_else(|| {
        X509Error::new("no OS system root CA bundle found in standard locations")
    }))
}

/// Reads and parses a root CA PEM bundle from `path` under the 4 MiB ceiling,
/// skipping certificates with unsupported legacy algorithms during index load.
pub fn load_root_cas_pem_from_path(path: &Path) -> Result<Vec<Vec<u8>>, X509Error> {
    let meta = std::fs::metadata(path)
        .map_err(|_| X509Error::new("unable to stat root CA bundle file"))?;
    if !meta.is_file() {
        return Err(X509Error::new("root CA bundle path is not a regular file"));
    }
    let file =
        File::open(path).map_err(|_| X509Error::new("unable to open root CA bundle file"))?;
    let fd_meta = file
        .metadata()
        .map_err(|_| X509Error::new("unable to fstat root CA bundle file"))?;
    if !fd_meta.is_file() {
        return Err(X509Error::new("root CA bundle fd is not a regular file"));
    }
    let mut raw = Vec::new();
    let limit = (MAX_SYSTEM_ROOT_BUNDLE_BYTES as u64).saturating_add(1);
    file.take(limit)
        .read_to_end(&mut raw)
        .map_err(|_| X509Error::new("failed reading root CA bundle file"))?;
    if raw.len() > MAX_SYSTEM_ROOT_BUNDLE_BYTES {
        return Err(X509Error::new("system root CA bundle exceeds 4 MiB bound"));
    }
    let all_der = parse_pem_certificates_bytes(&raw, MAX_SYSTEM_ROOT_BUNDLE_BYTES)?;
    let supported: Vec<Vec<u8>> = all_der
        .into_iter()
        .filter(|der| parse_x509_der(der).is_ok())
        .collect();
    if supported.is_empty() {
        return Err(X509Error::new(
            "root CA bundle contained zero supported X.509 certificates",
        ));
    }
    Ok(supported)
}

/// Parses one DER-encoded X.509 v3 certificate under strict size and syntax bounds.
pub fn parse_x509_der(der: &[u8]) -> Result<ParsedX509Cert, X509Error> {
    if der.is_empty() || der.len() > MAX_CERT_DER_BYTES {
        return Err(X509Error::new(
            "certificate DER length empty or exceeds 32 KiB",
        ));
    }
    let mut root = DerReader::new(der);
    let cert_body = root.read_tlv(0x30)?;
    root.ensure_empty()?;

    let mut cert = DerReader::new(cert_body);
    let tbs_raw = cert.read_tlv_with_header(0x30)?;
    let outer_sig_alg_raw = cert.read_tlv_with_header(0x30)?;
    let mut outer_sig_wrap = DerReader::new(outer_sig_alg_raw);
    let outer_sig_alg = parse_signature_algorithm(outer_sig_wrap.read_tlv(0x30)?)?;
    outer_sig_wrap.ensure_empty()?;
    let sig_bits = cert.read_bit_string()?;
    cert.ensure_empty()?;
    if sig_bits.is_empty() || sig_bits.len() > 1024 {
        return Err(X509Error::new("certificate signature length out of bounds"));
    }
    if matches!(outer_sig_alg, SignatureAlgorithm::Ed25519) && sig_bits.len() != 64 {
        return Err(X509Error::new(
            "Ed25519 certificate signature must be 64 bytes",
        ));
    }

    let mut tbs_wrap = DerReader::new(tbs_raw);
    let mut tbs = DerReader::new(tbs_wrap.read_tlv(0x30)?);
    let mut ver_reader = DerReader::new(tbs.read_tlv(0xa0)?);
    if ver_reader.read_tlv(0x02)? != [0x02] {
        return Err(X509Error::new("only X.509 v3 certificates are supported"));
    }
    ver_reader.ensure_empty()?;
    let _serial = tbs.read_tlv(0x02)?;
    let inner_sig_alg_raw = tbs.read_tlv_with_header(0x30)?;
    if inner_sig_alg_raw != outer_sig_alg_raw {
        return Err(X509Error::new(
            "X.509 inner tbsCertificate and outer signatureAlgorithm DER mismatch",
        ));
    }
    let mut inner_sig_wrap = DerReader::new(inner_sig_alg_raw);
    let inner_sig_alg = parse_signature_algorithm(inner_sig_wrap.read_tlv(0x30)?)?;
    inner_sig_wrap.ensure_empty()?;
    if inner_sig_alg != outer_sig_alg {
        return Err(X509Error::new(
            "X.509 inner tbsCertificate and outer signatureAlgorithm mismatch",
        ));
    }
    let issuer_der = tbs.read_tlv_with_header(0x30)?.to_vec();
    let (not_before_unix_s, not_after_unix_s) = parse_validity(tbs.read_tlv(0x30)?)?;
    let subject_raw = tbs.read_tlv_with_header(0x30)?;
    let subject_cn = extract_common_name(subject_raw)?;
    let spki_raw = tbs.read_tlv_with_header(0x30)?;
    let public_key = parse_spki(spki_raw)?;
    let spki_sha256 = ContentDigest::sha256(spki_raw);

    let mut parsed_exts = ParsedExtensions::default();
    let mut last_opt_rank = 0_u8;
    while !tbs.is_empty() {
        let (tag, content) = tbs.read_any_tlv()?;
        let rank = match tag {
            0x81 => 1,
            0x82 => 2,
            0xa3 => 3,
            _ => {
                return Err(X509Error::new(format!(
                    "unexpected optional tbsCertificate tag 0x{tag:02x}"
                )));
            }
        };
        if rank <= last_opt_rank {
            return Err(X509Error::new(
                "duplicate or out-of-order optional tbsCertificate field",
            ));
        }
        last_opt_rank = rank;
        if tag == 0xa3 {
            let mut ext_seq = DerReader::new(content);
            let exts_body = ext_seq.read_tlv(0x30)?;
            ext_seq.ensure_empty()?;
            parse_extensions(exts_body, &mut parsed_exts)?;
        }
    }
    Ok(ParsedX509Cert {
        tbs_der: tbs_raw.to_vec(),
        issuer_der,
        subject_der: subject_raw.to_vec(),
        subject_cn,
        san_entries: parsed_exts.san_entries,
        has_san_extension: parsed_exts.has_san_extension,
        key_usage: parsed_exts.key_usage,
        has_ext_key_usage: parsed_exts.has_ext_key_usage,
        eku_server_auth: parsed_exts.eku_server_auth,
        eku_any: parsed_exts.eku_any,
        is_ca: parsed_exts.is_ca,
        path_len_constraint: parsed_exts.path_len_constraint,
        not_before_unix_s,
        not_after_unix_s,
        spki_der: spki_raw.to_vec(),
        spki_sha256,
        public_key,
        signature_algorithm: outer_sig_alg,
        signature_algorithm_raw: outer_sig_alg_raw.to_vec(),
        signature: sig_bits.to_vec(),
    })
}

/// Strictly verifies a peer's DER certificate chain against `trust`, `expected_hostname`, and `now`.
pub fn verify_certificate_chain(
    chain_der: &[Vec<u8>],
    trust: &TlsTrustPolicy,
    expected_hostname: &str,
    now: TimestampNs,
) -> Result<VerifiedPeerCert, X509Error> {
    if chain_der.is_empty() || chain_der.len() > MAX_CERT_CHAIN_LEN {
        return Err(X509Error::new(
            "peer certificate chain empty or exceeds max length",
        ));
    }
    if trust.trusted_ca_certs_der.is_empty() && trust.pinned_leaf_spki_sha256.is_empty() {
        return Err(X509Error::new(
            "TLS trust policy has no trusted CA roots or SPKI pins",
        ));
    }
    if expected_hostname.is_empty() || expected_hostname.len() > 253 {
        return Err(X509Error::new("invalid expected TLS server hostname"));
    }
    let now_s = i64::try_from(now.0.div_euclid(1_000_000_000))
        .map_err(|_| X509Error::new("timestamp outside valid Unix seconds range"))?;

    let leaf = parse_x509_der(&chain_der[0])?;
    if leaf.is_ca {
        return Err(X509Error::new(
            "leaf certificate must not assert BasicConstraints cA=TRUE",
        ));
    }
    if now_s < leaf.not_before_unix_s || now_s > leaf.not_after_unix_s {
        return Err(X509Error::new(format!(
            "certificate expired or not yet valid at unix_s={now_s}"
        )));
    }
    if !matches_hostname(&leaf, expected_hostname) {
        return Err(X509Error::new(format!(
            "certificate SAN/CN does not match '{expected_hostname}'"
        )));
    }
    if leaf
        .key_usage
        .is_some_and(|ku| (ku & KEY_USAGE_DIGITAL_SIGNATURE) == 0)
    {
        return Err(X509Error::new(
            "leaf certificate KeyUsage lacks digitalSignature",
        ));
    }
    if leaf.has_ext_key_usage && !leaf.eku_server_auth {
        return Err(X509Error::new(
            "leaf certificate ExtendedKeyUsage lacks id-kp-serverAuth",
        ));
    }
    if !trust.pinned_leaf_spki_sha256.is_empty()
        && !trust.pinned_leaf_spki_sha256.contains(&leaf.spki_sha256)
    {
        return Err(X509Error::new(
            "leaf SPKI SHA-256 does not match pinned digest",
        ));
    }
    if !trust.trusted_ca_certs_der.is_empty() {
        let mut roots = Vec::with_capacity(trust.trusted_ca_certs_der.len());
        for root_der in &trust.trusted_ca_certs_der {
            if let Ok(root) = parse_x509_der(root_der)
                && now_s >= root.not_before_unix_s
                && now_s <= root.not_after_unix_s
            {
                roots.push(root);
            }
        }
        if roots.is_empty() {
            return Err(X509Error::new(
                "no currently valid supported CA roots in trust policy",
            ));
        }
        verify_chain_to_roots(&leaf, &chain_der[1..], &roots, now_s)?;
    }
    Ok(VerifiedPeerCert {
        leaf_public_key: leaf.public_key,
        leaf_spki_sha256: leaf.spki_sha256,
        leaf_cert_sha256: ContentDigest::sha256(&chain_der[0]),
        verified_server_name: expected_hostname.to_ascii_lowercase(),
    })
}

fn ca_allows_server_auth_signing(ca: &ParsedX509Cert) -> bool {
    ca.is_ca
        && ca
            .key_usage
            .is_none_or(|ku| (ku & KEY_USAGE_KEY_CERT_SIGN) != 0)
        && (!ca.has_ext_key_usage || ca.eku_server_auth || ca.eku_any)
}

fn verify_chain_to_roots(
    leaf: &ParsedX509Cert,
    rest_der: &[Vec<u8>],
    roots: &[ParsedX509Cert],
    now_s: i64,
) -> Result<(), X509Error> {
    if leaf.is_ca {
        return Err(X509Error::new(
            "leaf certificate must not assert BasicConstraints cA=TRUE",
        ));
    }
    // Allow directly pinned exact self-signed leaf certificate in trust roots.
    if roots.iter().any(|r| {
        r.tbs_der == leaf.tbs_der
            && r.signature_algorithm_raw == leaf.signature_algorithm_raw
            && r.signature == leaf.signature
            && r.public_key
                .verify_x509(leaf.signature_algorithm, &leaf.tbs_der, &leaf.signature)
                .is_ok()
    }) {
        return Ok(());
    }

    // Walk up from leaf (`idx = 0`), lazily parsing intermediates so a valid shorter chain is
    // not rejected by an expired or unparseable trailing cross-signed certificate.
    let mut current_owned: Option<ParsedX509Cert> = None;
    for idx in 0..=rest_der.len() {
        let current = current_owned.as_ref().unwrap_or(leaf);
        if roots.iter().any(|r| {
            ca_allows_server_auth_signing(r)
                && r.path_len_constraint.is_none_or(|max| idx <= max)
                && current.issuer_der == r.subject_der
                && r.public_key
                    .verify_x509(
                        current.signature_algorithm,
                        &current.tbs_der,
                        &current.signature,
                    )
                    .is_ok()
        }) {
            return Ok(());
        }
        if let Some(issuer_der) = rest_der.get(idx) {
            let issuer = parse_x509_der(issuer_der)?;
            if now_s < issuer.not_before_unix_s || now_s > issuer.not_after_unix_s {
                return Err(X509Error::new(format!(
                    "certificate expired or not yet valid at unix_s={now_s}"
                )));
            }
            // `idx` intermediate CA certificates sit strictly between `leaf` and `issuer`.
            if !ca_allows_server_auth_signing(&issuer)
                || issuer.path_len_constraint.is_some_and(|max| idx > max)
                || current.issuer_der != issuer.subject_der
            {
                return Err(X509Error::new(
                    "certificate chain issuer/CA constraint failed",
                ));
            }
            issuer
                .public_key
                .verify_x509(
                    current.signature_algorithm,
                    &current.tbs_der,
                    &current.signature,
                )
                .map_err(|_| X509Error::new("intermediate certificate signature invalid"))?;
            current_owned = Some(issuer);
        }
    }
    Err(X509Error::new(
        "certificate chain not signed by any trusted CA root",
    ))
}

fn matches_hostname(cert: &ParsedX509Cert, expected: &str) -> bool {
    if let Ok(ip) = expected.parse::<IpAddr>() {
        return cert
            .san_entries
            .iter()
            .any(|e| matches!(e, SanEntry::IpAddress(a) if *a == ip));
    }
    let target = expected.to_ascii_lowercase();
    if cert.has_san_extension {
        return cert.san_entries.iter().any(|e| match e {
            SanEntry::DnsName(pat) => dns_pattern_matches(pat, &target),
            SanEntry::IpAddress(_) => false,
        });
    }
    cert.subject_cn
        .as_deref()
        .is_some_and(|cn| dns_pattern_matches(&cn.to_ascii_lowercase(), &target))
}

/// Strict RFC 6125 single-leftmost-label wildcard DNS hostname matcher.
///
/// Rejects bare `*`, multi-level matches (`a.b.example.com` vs `*.example.com`),
/// apex matches (`example.com` vs `*.example.com`), TLD wildcards (`*.com`),
/// partial-label wildcards (`f*.example.com`), and IP address literals.
#[must_use]
pub fn dns_pattern_matches(pattern: &str, hostname: &str) -> bool {
    if pattern.is_empty()
        || hostname.is_empty()
        || pattern.len() > 253
        || hostname.len() > 253
        || pattern.contains('\0')
        || hostname.contains('\0')
        || hostname.parse::<IpAddr>().is_ok()
    {
        return false;
    }
    let pattern = pattern.to_ascii_lowercase();
    let hostname = hostname.to_ascii_lowercase();
    if !pattern.contains('*') {
        return pattern == hostname;
    }
    let Some(suffix) = pattern.strip_prefix("*.") else {
        return false;
    };
    if suffix.is_empty()
        || suffix.contains('*')
        || !suffix.contains('.')
        || suffix.starts_with('.')
        || suffix.ends_with('.')
        || suffix.contains("..")
    {
        return false;
    }
    hostname
        .strip_suffix(suffix)
        .and_then(|prefix| prefix.strip_suffix('.'))
        .is_some_and(is_valid_dns_label)
}

fn is_valid_dns_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 63
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Decodes one or more `-----BEGIN CERTIFICATE-----` blocks from a PEM bundle (`<= 256 KiB`).
pub fn parse_pem_certificates(pem: &str) -> Result<Vec<Vec<u8>>, X509Error> {
    parse_pem_certificates_bytes(pem.as_bytes(), MAX_PEM_BUNDLE_BYTES)
}

fn parse_pem_certificates_bytes(pem: &[u8], max_bytes: usize) -> Result<Vec<Vec<u8>>, X509Error> {
    if pem.len() > max_bytes {
        return Err(X509Error::new(format!(
            "PEM bundle exceeds {max_bytes}-byte bound"
        )));
    }
    const BEGIN: &[u8] = b"-----BEGIN CERTIFICATE-----";
    const END: &[u8] = b"-----END CERTIFICATE-----";
    const MAX_B64_LEN: usize = MAX_CERT_DER_BYTES.div_ceil(3) * 4;

    let mut certs = Vec::new();
    let mut b64_buf = Vec::new();
    let mut in_block = false;
    for line in pem.split(|&b| b == b'\n') {
        let trimmed = line.trim_ascii();
        if !in_block {
            if trimmed == BEGIN {
                in_block = true;
                b64_buf.clear();
            }
            continue;
        }
        if trimmed == END {
            in_block = false;
            let der = decode_base64_strict(&b64_buf)?;
            if der.is_empty() || der.len() > MAX_CERT_DER_BYTES {
                return Err(X509Error::new("PEM certificate DER length out of bounds"));
            }
            if certs.len() >= MAX_PEM_BUNDLE_CERTS {
                return Err(X509Error::new(format!(
                    "PEM bundle exceeds {MAX_PEM_BUNDLE_CERTS}-certificate limit"
                )));
            }
            certs.push(der);
        } else if trimmed == BEGIN {
            return Err(X509Error::new("nested or unterminated PEM block"));
        } else {
            for &b in trimmed {
                if !b.is_ascii_whitespace() {
                    if b64_buf.len() >= MAX_B64_LEN {
                        return Err(X509Error::new("PEM certificate DER length out of bounds"));
                    }
                    b64_buf.push(b);
                }
            }
        }
    }
    if in_block {
        return Err(X509Error::new("unterminated PEM block"));
    }
    Ok(certs)
}

/// Parameters for generating a standards-compliant DER X.509 v3 Ed25519 certificate.
#[derive(Clone, Debug)]
pub struct CertBuilderParams<'a> {
    /// Positive serial number.
    pub serial: u64,
    /// Issuer Common Name.
    pub issuer_cn: &'a str,
    /// Subject Common Name.
    pub subject_cn: &'a str,
    /// DNS Subject Alternative Names.
    pub san_dns: &'a [&'a str],
    /// IP Subject Alternative Names.
    pub san_ips: &'a [IpAddr],
    /// Validity start in Unix seconds.
    pub not_before_unix_s: i64,
    /// Validity end in Unix seconds.
    pub not_after_unix_s: i64,
    /// Whether this certificate is a CA (`BasicConstraints cA=TRUE`).
    pub is_ca: bool,
}

/// Builds and signs a DER-encoded X.509 v3 Ed25519 certificate.
#[must_use]
pub fn build_ed25519_x509_der(
    params: &CertBuilderParams<'_>,
    subject_key: &Ed25519VerifyingKey,
    issuer_signing_key: &Ed25519SigningKey,
) -> Vec<u8> {
    let version = der_tlv(0xa0, &der_tlv(0x02, &[0x02]));
    let serial = der_tlv(0x02, &encode_positive_u64_der(params.serial.max(1)));
    let alg_id = der_tlv(0x30, &der_tlv(0x06, OID_ED25519));
    let issuer = der_cn_name(params.issuer_cn);
    let validity = der_tlv(
        0x30,
        &[
            encode_x509_time(params.not_before_unix_s),
            encode_x509_time(params.not_after_unix_s),
        ]
        .concat(),
    );
    let subject = der_cn_name(params.subject_cn);
    let spki = der_tlv(
        0x30,
        &[
            alg_id.clone(),
            der_tlv(0x03, &[&[0x00][..], subject_key.as_bytes()].concat()),
        ]
        .concat(),
    );

    let ca_flag: &[u8] = if params.is_ca {
        &[0x01, 0x01, 0xff]
    } else {
        &[]
    };
    let mut exts = der_extension(OID_BASIC_CONSTRAINTS, true, &der_tlv(0x30, ca_flag));
    if !params.san_dns.is_empty() || !params.san_ips.is_empty() {
        let mut san_inner = Vec::new();
        for dns in params.san_dns {
            san_inner.extend_from_slice(&der_tlv(0x82, dns.as_bytes()));
        }
        for ip in params.san_ips {
            match ip {
                IpAddr::V4(v4) => san_inner.extend_from_slice(&der_tlv(0x87, &v4.octets())),
                IpAddr::V6(v6) => san_inner.extend_from_slice(&der_tlv(0x87, &v6.octets())),
            }
        }
        exts.extend_from_slice(&der_extension(OID_SAN, false, &der_tlv(0x30, &san_inner)));
    }
    let extensions = der_tlv(0xa3, &der_tlv(0x30, &exts));
    let tbs = der_tlv(
        0x30,
        &[
            version,
            serial,
            alg_id.clone(),
            issuer,
            validity,
            subject,
            spki,
            extensions,
        ]
        .concat(),
    );
    let sig = issuer_signing_key.sign(&tbs);
    der_tlv(
        0x30,
        &[tbs, alg_id, der_tlv(0x03, &[&[0x00][..], &sig].concat())].concat(),
    )
}

/// Encodes a DER certificate into PEM (`-----BEGIN CERTIFICATE-----`).
#[must_use]
pub fn encode_cert_pem(der: &[u8]) -> String {
    let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
    for chunk in super::encode_base64_std(der).as_bytes().chunks(64) {
        if let Ok(line) = std::str::from_utf8(chunk) {
            out.push_str(line);
            out.push('\n');
        }
    }
    out.push_str("-----END CERTIFICATE-----\n");
    out
}

fn ensure_absent_or_null(reader: &mut DerReader<'_>) -> Result<(), X509Error> {
    if !reader.is_empty() {
        let null_body = reader.read_tlv(0x05)?;
        if !null_body.is_empty() {
            return Err(X509Error::new("malformed DER NULL parameter"));
        }
        reader.ensure_empty()?;
    }
    Ok(())
}

fn parse_hash_algorithm_id(body: &[u8]) -> Result<RsaHashAlgorithm, X509Error> {
    let mut r = DerReader::new(body);
    let oid = r.read_tlv(0x06)?;
    ensure_absent_or_null(&mut r)?;
    match oid {
        OID_SHA256 => Ok(RsaHashAlgorithm::Sha256),
        OID_SHA384 => Ok(RsaHashAlgorithm::Sha384),
        OID_SHA512 => Ok(RsaHashAlgorithm::Sha512),
        _ => Err(X509Error::new("unsupported or weak RSASSA-PSS hash OID")),
    }
}

fn parse_rsa_pss_params(seq_body: &[u8]) -> Result<RsaPssParams, X509Error> {
    let mut r = DerReader::new(seq_body);
    let mut hash: Option<RsaHashAlgorithm> = None;
    let mut mgf1_hash: Option<RsaHashAlgorithm> = None;
    let mut salt_len: usize = 20; // RFC 4055 §3.1 default when [2] is omitted
    let mut last_tag: u8 = 0;

    while !r.is_empty() {
        let (tag, content) = r.read_any_tlv()?;
        if tag <= last_tag {
            return Err(X509Error::new("out-of-order RSASSA-PSS-params fields"));
        }
        last_tag = tag;
        let mut inner = DerReader::new(content);
        match tag {
            0xa0 => {
                let alg_seq = inner.read_tlv(0x30)?;
                inner.ensure_empty()?;
                hash = Some(parse_hash_algorithm_id(alg_seq)?);
            }
            0xa1 => {
                let mut mgf = DerReader::new(inner.read_tlv(0x30)?);
                inner.ensure_empty()?;
                if mgf.read_tlv(0x06)? != OID_RSA_MGF1 {
                    return Err(X509Error::new(
                        "unsupported RSASSA-PSS maskGenAlgorithm (MGF1 required)",
                    ));
                }
                let mgf_hash_seq = mgf.read_tlv(0x30)?;
                mgf.ensure_empty()?;
                mgf1_hash = Some(parse_hash_algorithm_id(mgf_hash_seq)?);
            }
            0xa2 => {
                let int_bytes = inner.read_tlv(0x02)?;
                inner.ensure_empty()?;
                salt_len = parse_small_nonneg_der_int(int_bytes, 512)?;
            }
            0xa3 => {
                let trailer = inner.read_tlv(0x02)?;
                inner.ensure_empty()?;
                if trailer != [0x01] {
                    return Err(X509Error::new(
                        "unsupported RSASSA-PSS trailerField (must be 1)",
                    ));
                }
            }
            _ => {
                return Err(X509Error::new(
                    "unexpected context tag in RSASSA-PSS-params",
                ));
            }
        }
    }

    // RFC 4055 defaults omitted hash/mgf1 to SHA-1, which we strictly refuse.
    let hash = hash.ok_or_else(|| X509Error::new("RSASSA-PSS default SHA-1 hash refused"))?;
    let mgf1_hash =
        mgf1_hash.ok_or_else(|| X509Error::new("RSASSA-PSS default MGF1-SHA-1 refused"))?;
    Ok(RsaPssParams {
        hash,
        mgf1_hash,
        salt_len,
    })
}

fn parse_signature_algorithm(body: &[u8]) -> Result<SignatureAlgorithm, X509Error> {
    let mut r = DerReader::new(body);
    let oid = r.read_tlv(0x06)?;
    match oid {
        OID_ED25519 => {
            r.ensure_empty()?;
            Ok(SignatureAlgorithm::Ed25519)
        }
        OID_ECDSA_WITH_SHA256 => {
            r.ensure_empty()?;
            Ok(SignatureAlgorithm::EcdsaSha256)
        }
        OID_ECDSA_WITH_SHA384 => {
            r.ensure_empty()?;
            Ok(SignatureAlgorithm::EcdsaSha384)
        }
        OID_ECDSA_WITH_SHA512 => {
            r.ensure_empty()?;
            Ok(SignatureAlgorithm::EcdsaSha512)
        }
        OID_SHA256_WITH_RSA => {
            ensure_absent_or_null(&mut r)?;
            Ok(SignatureAlgorithm::RsaPkcs1(RsaHashAlgorithm::Sha256))
        }
        OID_SHA384_WITH_RSA => {
            ensure_absent_or_null(&mut r)?;
            Ok(SignatureAlgorithm::RsaPkcs1(RsaHashAlgorithm::Sha384))
        }
        OID_SHA512_WITH_RSA => {
            ensure_absent_or_null(&mut r)?;
            Ok(SignatureAlgorithm::RsaPkcs1(RsaHashAlgorithm::Sha512))
        }
        OID_RSASSA_PSS => {
            let params_seq = r.read_tlv(0x30)?;
            r.ensure_empty()?;
            Ok(SignatureAlgorithm::RsaPss(parse_rsa_pss_params(
                params_seq,
            )?))
        }
        _ => Err(X509Error::new("unsupported X.509 signature algorithm OID")),
    }
}

fn parse_spki(spki_raw: &[u8]) -> Result<PublicKey, X509Error> {
    let mut wrap = DerReader::new(spki_raw);
    let mut inner = DerReader::new(wrap.read_tlv(0x30)?);
    wrap.ensure_empty()?;
    let mut alg = DerReader::new(inner.read_tlv(0x30)?);
    let alg_oid = alg.read_tlv(0x06)?;
    let key_bits = inner.read_bit_string()?;
    inner.ensure_empty()?;

    match alg_oid {
        OID_ED25519 => {
            alg.ensure_empty()?;
            let key: [u8; 32] = key_bits
                .try_into()
                .map_err(|_| X509Error::new("Ed25519 SPKI key must be 32 bytes"))?;
            let vk = Ed25519VerifyingKey::from_bytes(key)
                .map_err(|_| X509Error::new("invalid Ed25519 SPKI key"))?;
            Ok(PublicKey::Ed25519(vk))
        }
        OID_EC_PUBLIC_KEY => {
            let curve_oid = alg.read_tlv(0x06)?;
            alg.ensure_empty()?;
            match curve_oid {
                OID_PRIME256V1 => {
                    let vk = P256VerifyingKey::from_sec1_uncompressed(key_bits)
                        .map_err(|_| X509Error::new("invalid ECDSA P-256 SPKI key"))?;
                    Ok(PublicKey::EcdsaP256(Box::new(vk)))
                }
                OID_SECP384R1 => {
                    let vk = P384VerifyingKey::from_sec1_uncompressed(key_bits)
                        .map_err(|_| X509Error::new("invalid ECDSA P-384 SPKI key"))?;
                    Ok(PublicKey::EcdsaP384(Box::new(vk)))
                }
                _ => Err(X509Error::new("unsupported ECDSA curve OID in SPKI")),
            }
        }
        OID_RSA_ENCRYPTION => {
            ensure_absent_or_null(&mut alg)?;
            let vk = RsaPublicKey::from_pkcs1_der(key_bits)
                .map_err(|_| X509Error::new("invalid or weak RSA SPKI key"))?;
            Ok(PublicKey::Rsa(Box::new(vk)))
        }
        _ => Err(X509Error::new("unsupported X.509 SPKI algorithm OID")),
    }
}

fn parse_small_nonneg_der_int(bytes: &[u8], max_val: usize) -> Result<usize, X509Error> {
    if bytes.is_empty() || (bytes[0] & 0x80) != 0 {
        return Err(X509Error::new("negative or empty DER INTEGER"));
    }
    if bytes.len() > 1 && bytes[0] == 0x00 && (bytes[1] & 0x80) == 0 {
        return Err(X509Error::new("non-minimal DER INTEGER"));
    }
    let mut acc = 0_usize;
    for &b in bytes {
        acc = acc
            .checked_shl(8)
            .and_then(|v| v.checked_add(usize::from(b)))
            .ok_or_else(|| X509Error::new("DER INTEGER overflow"))?;
        if acc > max_val {
            return Err(X509Error::new("DER INTEGER exceeds permitted bound"));
        }
    }
    Ok(acc)
}

fn extract_common_name(name_der: &[u8]) -> Result<Option<String>, X509Error> {
    let mut wrap = DerReader::new(name_der);
    let mut rdns = DerReader::new(wrap.read_tlv(0x30)?);
    wrap.ensure_empty()?;
    let mut cn = None;
    while !rdns.is_empty() {
        let mut attrs = DerReader::new(rdns.read_tlv(0x31)?);
        while !attrs.is_empty() {
            let mut attr = DerReader::new(attrs.read_tlv(0x30)?);
            let oid = attr.read_tlv(0x06)?;
            let (tag, bytes) = attr.read_any_tlv()?;
            attr.ensure_empty()?;
            if oid == OID_COMMON_NAME && matches!(tag, 0x0c | 0x13 | 0x16) {
                cn = Some(
                    std::str::from_utf8(bytes)
                        .map_err(|_| X509Error::new("invalid UTF-8 CN"))?
                        .to_owned(),
                );
            }
        }
    }
    Ok(cn)
}

#[derive(Default)]
struct ParsedExtensions {
    san_entries: Vec<SanEntry>,
    has_san_extension: bool,
    is_ca: bool,
    path_len_constraint: Option<usize>,
    key_usage: Option<u16>,
    has_ext_key_usage: bool,
    eku_server_auth: bool,
    eku_any: bool,
}

fn parse_extensions(exts_body: &[u8], out: &mut ParsedExtensions) -> Result<(), X509Error> {
    if exts_body.is_empty() {
        return Err(X509Error::new("empty X.509 extensions SEQUENCE"));
    }
    let mut reader = DerReader::new(exts_body);
    let mut seen_oids: Vec<&[u8]> = Vec::new();
    while !reader.is_empty() {
        let mut ext = DerReader::new(reader.read_tlv(0x30)?);
        let oid = ext.read_tlv(0x06)?;
        if oid.is_empty() {
            return Err(X509Error::new("empty X.509 extension OID"));
        }
        if seen_oids.contains(&oid) {
            return Err(X509Error::new("duplicate X.509 extension OID"));
        }
        seen_oids.push(oid);
        let critical = if ext.peek_tag() == Some(0x01) {
            let flag = ext.read_tlv(0x01)?;
            if flag != [0xff] {
                return Err(X509Error::new(
                    "non-canonical DER BOOLEAN in X.509 extension critical flag",
                ));
            }
            true
        } else {
            false
        };
        let octets = ext.read_tlv(0x04)?;
        ext.ensure_empty()?;
        match oid {
            OID_SAN => {
                out.has_san_extension = true;
                let mut sw = DerReader::new(octets);
                let entries_body = sw.read_tlv(0x30)?;
                sw.ensure_empty()?;
                if entries_body.is_empty() {
                    return Err(X509Error::new("empty X.509 SubjectAltName extension"));
                }
                let mut entries = DerReader::new(entries_body);
                let mut total_entries = 0_usize;
                while !entries.is_empty() {
                    total_entries += 1;
                    if total_entries > MAX_SAN_ENTRIES {
                        return Err(X509Error::new("exceeds max SAN count"));
                    }
                    let (tag, val) = entries.read_any_tlv()?;
                    match tag {
                        0x82 => {
                            let name = std::str::from_utf8(val)
                                .map_err(|_| X509Error::new("non-UTF-8 SAN"))?;
                            if !name.is_ascii() || name.bytes().any(|b| b.is_ascii_control()) {
                                return Err(X509Error::new("invalid character in DNS SAN"));
                            }
                            out.san_entries
                                .push(SanEntry::DnsName(name.to_ascii_lowercase()));
                        }
                        0x87 if val.len() == 4 => {
                            out.san_entries
                                .push(SanEntry::IpAddress(IpAddr::V4(Ipv4Addr::new(
                                    val[0], val[1], val[2], val[3],
                                ))));
                        }
                        0x87 if val.len() == 16 => {
                            let mut oct = [0_u8; 16];
                            oct.copy_from_slice(val);
                            out.san_entries
                                .push(SanEntry::IpAddress(IpAddr::V6(Ipv6Addr::from(oct))));
                        }
                        0x87 => return Err(X509Error::new("invalid SAN iPAddress length")),
                        _ => {}
                    }
                }
            }
            OID_BASIC_CONSTRAINTS => {
                let mut bw = DerReader::new(octets);
                let mut bc = DerReader::new(bw.read_tlv(0x30)?);
                bw.ensure_empty()?;
                if bc.peek_tag() == Some(0x01) {
                    let flag = bc.read_tlv(0x01)?;
                    if flag != [0xff] {
                        return Err(X509Error::new(
                            "non-canonical DER BOOLEAN in BasicConstraints cA",
                        ));
                    }
                    out.is_ca = true;
                }
                if bc.peek_tag() == Some(0x02) {
                    if !out.is_ca {
                        return Err(X509Error::new(
                            "BasicConstraints pathLenConstraint forbidden on non-CA certificate",
                        ));
                    }
                    let pl = bc.read_tlv(0x02)?;
                    out.path_len_constraint = Some(parse_small_nonneg_der_int(pl, 64)?);
                }
                bc.ensure_empty()?;
            }
            OID_KEY_USAGE => {
                let mut kw = DerReader::new(octets);
                let bits = kw.read_bit_string_with_unused()?;
                kw.ensure_empty()?;
                let b0 = bits[0];
                let b1 = bits.get(1).copied().unwrap_or(0);
                out.key_usage = Some((u16::from(b0) << 8) | u16::from(b1));
            }
            OID_EXT_KEY_USAGE => {
                let mut ew = DerReader::new(octets);
                let eku_body = ew.read_tlv(0x30)?;
                ew.ensure_empty()?;
                if eku_body.is_empty() {
                    return Err(X509Error::new("empty X.509 ExtendedKeyUsage extension"));
                }
                let mut seq = DerReader::new(eku_body);
                while !seq.is_empty() {
                    let eku_oid = seq.read_tlv(0x06)?;
                    if eku_oid.is_empty() {
                        return Err(X509Error::new("empty OID in ExtendedKeyUsage"));
                    }
                    if eku_oid == OID_EKU_SERVER_AUTH {
                        out.eku_server_auth = true;
                    } else if eku_oid == OID_EKU_ANY {
                        out.eku_any = true;
                    }
                }
                out.has_ext_key_usage = true;
            }
            _ => {
                if critical {
                    return Err(X509Error::new("unsupported critical X.509 extension"));
                }
            }
        }
    }
    if !out.is_ca
        && out
            .key_usage
            .is_some_and(|ku| (ku & KEY_USAGE_KEY_CERT_SIGN) != 0)
    {
        return Err(X509Error::new(
            "non-CA certificate must not assert KeyUsage keyCertSign",
        ));
    }
    Ok(())
}

fn parse_validity(body: &[u8]) -> Result<(i64, i64), X509Error> {
    let mut r = DerReader::new(body);
    let (nb, na) = (parse_x509_time(&mut r)?, parse_x509_time(&mut r)?);
    r.ensure_empty()?;
    if na < nb {
        return Err(X509Error::new("certificate notAfter precedes notBefore"));
    }
    Ok((nb, na))
}

fn parse_x509_time(reader: &mut DerReader<'_>) -> Result<i64, X509Error> {
    let (tag, bytes) = reader.read_any_tlv()?;
    if !bytes.is_ascii() {
        return Err(X509Error::new("non-ASCII X.509 timestamp"));
    }
    let s = std::str::from_utf8(bytes).map_err(|_| X509Error::new("non-ASCII X.509 timestamp"))?;
    let (year, rest) = match tag {
        0x17 if s.len() == 13 && s.ends_with('Z') => {
            let yy = parse_2d(&s[0..2])?;
            (if yy >= 50 { 1900 + yy } else { 2000 + yy }, &s[2..12])
        }
        0x18 if s.len() == 15 && s.ends_with('Z') => {
            let year_str = &s[0..4];
            if !year_str.bytes().all(|b| b.is_ascii_digit()) {
                return Err(X509Error::new("non-digit year in X.509 GeneralizedTime"));
            }
            let y = year_str
                .parse::<i64>()
                .map_err(|_| X509Error::new("invalid year"))?;
            if y < 2050 {
                return Err(X509Error::new(
                    "X.509 GeneralizedTime year must be >= 2050 (RFC 5280 §4.1.2.5)",
                ));
            }
            (y, &s[4..14])
        }
        _ => return Err(X509Error::new("unsupported X.509 time format")),
    };
    let (m, d, h, min, sec) = (
        parse_2d(&rest[0..2])?,
        parse_2d(&rest[2..4])?,
        parse_2d(&rest[4..6])?,
        parse_2d(&rest[6..8])?,
        parse_2d(&rest[8..10])?,
    );
    if !(1..=12).contains(&m)
        || d < 1
        || d > days_in_month(year, m)
        || !(0..=23).contains(&h)
        || !(0..=59).contains(&min)
        || !(0..=59).contains(&sec)
    {
        return Err(X509Error::new("out-of-range X.509 date field"));
    }
    Ok(days_from_civil(year, m, d) * 86_400 + h * 3_600 + min * 60 + sec)
}

#[cfg(test)]
pub(crate) fn parse_x509_time_der(der: &[u8]) -> Result<i64, X509Error> {
    let mut reader = DerReader::new(der);
    let ts = parse_x509_time(&mut reader)?;
    reader.ensure_empty()?;
    Ok(ts)
}

const fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

const fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

fn parse_2d(s: &str) -> Result<i64, X509Error> {
    if !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(X509Error::new("non-digit X.509 time"));
    }
    s.parse().map_err(|_| X509Error::new("invalid X.509 time"))
}

fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = if month > 2 { month - 3 } else { month + 9 };
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + (153 * mp + 2) / 5 + day - 1;
    era * 146_097 + doe - 719_468
}

fn encode_x509_time(unix_s: i64) -> Vec<u8> {
    let (days, sod) = (unix_s.div_euclid(86_400), unix_s.rem_euclid(86_400));
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    let hour = sod / 3600;
    let minute = (sod / 60) % 60;
    let second = sod % 60;
    if (1950..=2049).contains(&year) {
        let yy = year % 100;
        let text = format!("{yy:02}{month:02}{day:02}{hour:02}{minute:02}{second:02}Z");
        der_tlv(0x17, text.as_bytes())
    } else {
        let text = format!("{year:04}{month:02}{day:02}{hour:02}{minute:02}{second:02}Z");
        der_tlv(0x18, text.as_bytes())
    }
}

fn der_cn_name(cn: &str) -> Vec<u8> {
    let atv = der_tlv(
        0x30,
        &[der_tlv(0x06, OID_COMMON_NAME), der_tlv(0x0c, cn.as_bytes())].concat(),
    );
    der_tlv(0x30, &der_tlv(0x31, &atv))
}

fn der_extension(oid: &[u8], critical: bool, value: &[u8]) -> Vec<u8> {
    let mut inner = der_tlv(0x06, oid);
    if critical {
        inner.extend_from_slice(&der_tlv(0x01, &[0xff]));
    }
    inner.extend_from_slice(&der_tlv(0x04, value));
    der_tlv(0x30, &inner)
}

fn encode_positive_u64_der(value: u64) -> Vec<u8> {
    let raw = value.to_be_bytes();
    let slice = &raw[raw.iter().position(|&b| b != 0).unwrap_or(7)..];
    let mut out = Vec::with_capacity(slice.len() + 1);
    if (slice[0] & 0x80) != 0 {
        out.push(0x00);
    }
    out.extend_from_slice(slice);
    out
}

fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 6);
    out.push(tag);
    if body.len() < 128 {
        out.push(body.len() as u8);
    } else if body.len() < 256 {
        out.extend_from_slice(&[0x81, body.len() as u8]);
    } else if body.len() < 65_536 {
        out.push(0x82);
        out.extend_from_slice(&(body.len() as u16).to_be_bytes());
    } else {
        let len = body.len() as u32;
        out.extend_from_slice(&[
            0x83,
            ((len >> 16) & 0xff) as u8,
            ((len >> 8) & 0xff) as u8,
            (len & 0xff) as u8,
        ]);
    }
    out.extend_from_slice(body);
    out
}

struct DerReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> DerReader<'a> {
    const fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }
    const fn is_empty(&self) -> bool {
        self.pos >= self.data.len()
    }
    fn peek_tag(&self) -> Option<u8> {
        self.data.get(self.pos).copied()
    }
    fn ensure_empty(&self) -> Result<(), X509Error> {
        if self.pos == self.data.len() {
            Ok(())
        } else {
            Err(X509Error::new("trailing DER bytes"))
        }
    }
    fn read_any_tlv(&mut self) -> Result<(u8, &'a [u8]), X509Error> {
        let (_, tag, content) = self.read_tlv_inner()?;
        Ok((tag, content))
    }
    fn read_tlv(&mut self, expected: u8) -> Result<&'a [u8], X509Error> {
        let (_, tag, content) = self.read_tlv_inner()?;
        if tag != expected {
            return Err(X509Error::new(format!("unexpected DER tag 0x{tag:02x}")));
        }
        Ok(content)
    }
    fn read_tlv_with_header(&mut self, expected: u8) -> Result<&'a [u8], X509Error> {
        let (full, tag, _) = self.read_tlv_inner()?;
        if tag != expected {
            return Err(X509Error::new(format!("unexpected DER tag 0x{tag:02x}")));
        }
        Ok(full)
    }
    fn read_bit_string(&mut self) -> Result<&'a [u8], X509Error> {
        let content = self.read_tlv(0x03)?;
        if content.is_empty() || content[0] != 0 {
            return Err(X509Error::new("invalid DER BIT STRING"));
        }
        Ok(&content[1..])
    }
    fn read_bit_string_with_unused(&mut self) -> Result<&'a [u8], X509Error> {
        let content = self.read_tlv(0x03)?;
        if content.len() < 2 {
            return Err(X509Error::new("empty or truncated DER BIT STRING"));
        }
        let unused = content[0];
        if unused > 7 {
            return Err(X509Error::new("invalid DER BIT STRING unused-bits count"));
        }
        let payload = &content[1..];
        let last = payload[payload.len() - 1];
        if unused > 0 && (last & ((1_u8 << unused) - 1)) != 0 {
            return Err(X509Error::new(
                "non-zero unused trailing bits in DER BIT STRING",
            ));
        }
        Ok(payload)
    }
    fn read_tlv_inner(&mut self) -> Result<(&'a [u8], u8, &'a [u8]), X509Error> {
        let start = self.pos;
        let tag = *self
            .data
            .get(self.pos)
            .ok_or_else(|| X509Error::new("truncated DER tag"))?;
        if (tag & 0x1f) == 0x1f {
            return Err(X509Error::new("unsupported ASN.1 high-tag-number encoding"));
        }
        let first = *self
            .data
            .get(self.pos + 1)
            .ok_or_else(|| X509Error::new("truncated DER len"))?;
        self.pos += 2;
        let len = if (first & 0x80) == 0 {
            usize::from(first)
        } else {
            let count = usize::from(first & 0x7f);
            if count == 0 || count > 3 {
                return Err(X509Error::new("unsupported DER length encoding"));
            }
            let mut acc = 0_usize;
            for i in 0..count {
                let b = *self
                    .data
                    .get(self.pos)
                    .ok_or_else(|| X509Error::new("truncated DER len"))?;
                if i == 0 && b == 0 {
                    return Err(X509Error::new("non-minimal DER length encoding"));
                }
                self.pos += 1;
                acc = (acc << 8) | usize::from(b);
            }
            if acc < 0x80 {
                return Err(X509Error::new("non-canonical long DER length"));
            }
            acc
        };
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| X509Error::new("DER length overflow"))?;
        let content = self
            .data
            .get(self.pos..end)
            .ok_or_else(|| X509Error::new("truncated DER value"))?;
        self.pos = end;
        Ok((&self.data[start..end], tag, content))
    }
}

fn decode_base64_strict(bytes: &[u8]) -> Result<Vec<u8>, X509Error> {
    if !bytes.len().is_multiple_of(4) {
        return Err(X509Error::new("invalid base64 length in PEM block"));
    }
    let chunks = bytes.as_chunks::<4>().0;
    let num_chunks = chunks.len();
    let mut out = Vec::with_capacity(num_chunks * 3);
    for (idx, chunk) in chunks.iter().enumerate() {
        let (a, b) = (b64_val(chunk[0])?, b64_val(chunk[1])?);
        let (p2, p3) = (chunk[2] == b'=', chunk[3] == b'=');
        if (p2 || p3) && idx + 1 < num_chunks {
            return Err(X509Error::new("mid-stream PEM base64 padding"));
        }
        if p2 && !p3 {
            return Err(X509Error::new("malformed PEM base64 padding"));
        }
        let (c, d) = (
            if p2 { 0 } else { b64_val(chunk[2])? },
            if p3 { 0 } else { b64_val(chunk[3])? },
        );
        if p2 && (b & 0x0f) != 0 {
            return Err(X509Error::new("non-zero trailing pad bits in PEM base64"));
        }
        if !p2 && p3 && (c & 0x03) != 0 {
            return Err(X509Error::new("non-zero trailing pad bits in PEM base64"));
        }
        out.push((a << 2) | (b >> 4));
        if !p2 {
            out.push((b << 4) | (c >> 2));
        }
        if !p3 {
            out.push((c << 6) | d);
        }
    }
    Ok(out)
}

fn b64_val(byte: u8) -> Result<u8, X509Error> {
    match byte {
        b'A'..=b'Z' => Ok(byte - b'A'),
        b'a'..=b'z' => Ok(byte - b'a' + 26),
        b'0'..=b'9' => Ok(byte - b'0' + 52),
        b'+' => Ok(62),
        b'/' => Ok(63),
        _ => Err(X509Error::new("invalid base64 byte in PEM")),
    }
}

#![forbid(unsafe_code)]
//! Pure-Rust RFC 8446 TLS 1.3 client & loopback server transport
//! (`TLS_AES_128_GCM_SHA256`, `TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256`,
//! `x25519`, Ed25519 / ECDSA P-256 / ECDSA P-384 / RSA-PSS WebPKI verification,
//! single-round `HelloRetryRequest`, ALPN, post-handshake `NewSessionTicket` and `KeyUpdate`
//! handling, and `Zeroizing` key erasure).
//!
//! The handshake state machine, X.509 verifier, `AES-128-GCM`, `AES-256-GCM`, `SHA-384`,
//! `X25519`, `Ed25519`, `ECDSA P-256/P-384`, and `RSA` are first-party pure Rust;
//! `TLS_CHACHA20_POLY1305_SHA256` uses the pure-Rust `chacha20poly1305` crate.

use core::fmt;
use std::io::{self, Read, Write};
use std::net::IpAddr;

use chacha20poly1305::{
    ChaCha20Poly1305, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use fss_core::{Sha256Hasher, TimestampNs, sha256};
use fss_vault::{
    EntropySource, constant_time_eq, hkdf_sha256_expand, hkdf_sha256_extract, hmac_sha256,
};
use zeroize::{Zeroize, Zeroizing};

use super::aes_gcm::{Aes128Gcm, Aes256Gcm};
use super::ed25519::Ed25519SigningKey;
use super::sha384::{
    Sha384Hasher, hkdf_sha384_expand, hkdf_sha384_extract, hmac_sha384, sha384,
};
use super::x509::{
    ERR_NOTIFY_TLS_CERT_001, MAX_CERT_CHAIN_LEN, TLS_SIG_ECDSA_SECP256R1_SHA256,
    TLS_SIG_ECDSA_SECP384R1_SHA384, TLS_SIG_ED25519, TLS_SIG_RSA_PKCS1_SHA256,
    TLS_SIG_RSA_PKCS1_SHA384, TLS_SIG_RSA_PKCS1_SHA512, TLS_SIG_RSA_PSS_RSAE_SHA256,
    TLS_SIG_RSA_PSS_RSAE_SHA384, TLS_SIG_RSA_PSS_RSAE_SHA512, TlsTrustPolicy, VerifiedPeerCert,
    X509Error, verify_certificate_chain,
};
use super::x25519::{X25519PublicKey, X25519SecretKey};

const CONTENT_CHANGE_CIPHER_SPEC: u8 = 20;
const CONTENT_ALERT: u8 = 21;
const CONTENT_HANDSHAKE: u8 = 22;
const CONTENT_APPLICATION_DATA: u8 = 23;

const HS_CLIENT_HELLO: u8 = 1;
const HS_SERVER_HELLO: u8 = 2;
const HS_NEW_SESSION_TICKET: u8 = 4;
const HS_ENCRYPTED_EXTENSIONS: u8 = 8;
const HS_CERTIFICATE: u8 = 11;
const HS_CERTIFICATE_VERIFY: u8 = 15;
const HS_FINISHED: u8 = 20;
const HS_KEY_UPDATE: u8 = 24;
const HS_MESSAGE_HASH: u8 = 254;

const EXT_SERVER_NAME: u16 = 0x0000;
const EXT_SUPPORTED_GROUPS: u16 = 0x000a;
const EXT_SIGNATURE_ALGORITHMS: u16 = 0x000d;
const EXT_ALPN: u16 = 0x0010;
const EXT_SUPPORTED_VERSIONS: u16 = 0x002b;
const EXT_COOKIE: u16 = 0x002c;
const EXT_SIGNATURE_ALGORITHMS_CERT: u16 = 0x0032;
const EXT_KEY_SHARE: u16 = 0x0033;

const CIPHER_AES_128_GCM_SHA256: [u8; 2] = [0x13, 0x01];
const CIPHER_AES_256_GCM_SHA384: [u8; 2] = [0x13, 0x02];
const CIPHER_CHACHA20_POLY1305_SHA256: [u8; 2] = [0x13, 0x03];
const GROUP_X25519: [u8; 2] = [0x00, 0x1d];
const TLS_13_VERSION: [u8; 2] = [0x03, 0x04];
const LEGACY_VERSION: [u8; 2] = [0x03, 0x03];

/// RFC 8446 §4.1.3 SHA-256("HelloRetryRequest") special `ServerHello.random`.
const HRR_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

/// Maximum TLS 1.3 plaintext fragment length (RFC 8446 §5.1).
pub const MAX_TLS_PLAINTEXT_LEN: usize = 16_384;
/// Maximum TLS 1.3 ciphertext fragment length (RFC 8446 §5.2).
pub const MAX_TLS_CIPHERTEXT_LEN: usize = MAX_TLS_PLAINTEXT_LEN + 256;
/// Maximum cumulative handshake message buffer size (128 KiB, covers 4096-bit RSA chains).
pub const MAX_TLS_HANDSHAKE_BYTES: usize = 128 * 1024;
/// Maximum buffered post-handshake bytes (`NewSessionTicket` / `KeyUpdate`, 32 KiB).
const MAX_POST_HANDSHAKE_BYTES: usize = 32 * 1024;
/// Maximum consecutive post-handshake records (`NewSessionTicket` / `KeyUpdate`) tolerated
/// without intervening non-empty application data.
const MAX_CONSECUTIVE_POST_HS_RECORDS: usize = 16;
/// Maximum consecutive zero-length decrypted `ApplicationData` records tolerated
/// without intervening non-empty application data.
const MAX_CONSECUTIVE_EMPTY_APP_RECORDS: usize = 4;
/// Maximum total `KeyUpdate` messages received over one TLS 1.3 connection.
const MAX_KEY_UPDATES_PER_CONNECTION: usize = 32;
/// Maximum total middlebox `ChangeCipherSpec` records tolerated across a handshake (including HRR).
const MAX_HANDSHAKE_CCS_RECORDS: usize = 2;
/// Maximum raw incoming TLS 1.3 record buffer size (5-byte header + ciphertext ceiling).
const MAX_RAW_RECV_BUF_LEN: usize = 5 + MAX_TLS_CIPHERTEXT_LEN;
/// Maximum queued outbound encrypted TLS 1.3 ciphertext bytes (`raw_send_buf`).
///
/// Accommodates one maximum-length encrypted application-data record (`16_406` B) plus
/// `MAX_KEY_UPDATES_PER_CONNECTION` queued `KeyUpdate(0)` replies (`32 * 27 = 864` B) and one
/// encrypted `close_notify` alert (`24` B) without permitting unbounded buffering.
const MAX_RAW_SEND_BUF_LEN: usize = (5 + MAX_TLS_CIPHERTEXT_LEN) + 4096;

/// Negotiated RFC 8446 TLS 1.3 AEAD cipher suite.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CipherSuite {
    /// `TLS_AES_128_GCM_SHA256` (`0x1301`).
    Aes128GcmSha256,
    /// `TLS_AES_256_GCM_SHA384` (`0x1302`).
    Aes256GcmSha384,
    /// `TLS_CHACHA20_POLY1305_SHA256` (`0x1303`).
    ChaCha20Poly1305Sha256,
}

impl CipherSuite {
    const fn from_wire(code: [u8; 2]) -> Option<Self> {
        match code {
            CIPHER_AES_128_GCM_SHA256 => Some(Self::Aes128GcmSha256),
            CIPHER_AES_256_GCM_SHA384 => Some(Self::Aes256GcmSha384),
            CIPHER_CHACHA20_POLY1305_SHA256 => Some(Self::ChaCha20Poly1305Sha256),
            _ => None,
        }
    }

    /// Returns the 2-byte IANA TLS 1.3 cipher suite code point.
    #[must_use]
    pub const fn wire_code(self) -> [u8; 2] {
        match self {
            Self::Aes128GcmSha256 => CIPHER_AES_128_GCM_SHA256,
            Self::Aes256GcmSha384 => CIPHER_AES_256_GCM_SHA384,
            Self::ChaCha20Poly1305Sha256 => CIPHER_CHACHA20_POLY1305_SHA256,
        }
    }

    const fn hash_len(self) -> usize {
        match self {
            Self::Aes128GcmSha256 | Self::ChaCha20Poly1305Sha256 => 32,
            Self::Aes256GcmSha384 => 48,
        }
    }

    const fn key_len(self) -> usize {
        match self {
            Self::Aes128GcmSha256 => 16,
            Self::Aes256GcmSha384 | Self::ChaCha20Poly1305Sha256 => 32,
        }
    }

    fn hash_one_shot(self, data: &[u8]) -> SecretBuf {
        let mut buf = SecretBuf::zeroed(self.hash_len());
        match self {
            Self::Aes128GcmSha256 | Self::ChaCha20Poly1305Sha256 => {
                buf.bytes[..32].copy_from_slice(&sha256(data));
            }
            Self::Aes256GcmSha384 => {
                buf.bytes[..48].copy_from_slice(&sha384(data));
            }
        }
        buf
    }

    fn hkdf_extract(self, salt: &[u8], ikm: &[u8]) -> SecretBuf {
        let mut buf = SecretBuf::zeroed(self.hash_len());
        match self {
            Self::Aes128GcmSha256 | Self::ChaCha20Poly1305Sha256 => {
                let prk = hkdf_sha256_extract(salt, ikm);
                buf.bytes[..32].copy_from_slice(&*prk);
            }
            Self::Aes256GcmSha384 => {
                let prk = hkdf_sha384_extract(salt, ikm);
                buf.bytes[..48].copy_from_slice(&*prk);
            }
        }
        buf
    }

    fn hkdf_expand(
        self,
        prk: &SecretBuf,
        info: &[u8],
        len: usize,
    ) -> Result<Zeroizing<Vec<u8>>, Tls13Error> {
        match self {
            Self::Aes128GcmSha256 | Self::ChaCha20Poly1305Sha256 => {
                let key: [u8; 32] = prk.as_slice().try_into().map_err(|_| {
                    Tls13Error::Protocol("invalid SHA-256 HKDF PRK length".to_owned())
                })?;
                let key = Zeroizing::new(key);
                hkdf_sha256_expand(&key, info, len)
                    .map_err(|_| Tls13Error::Protocol("HKDF-SHA256 expand failed".to_owned()))
            }
            Self::Aes256GcmSha384 => {
                let key: [u8; 48] = prk.as_slice().try_into().map_err(|_| {
                    Tls13Error::Protocol("invalid SHA-384 HKDF PRK length".to_owned())
                })?;
                let key = Zeroizing::new(key);
                hkdf_sha384_expand(&key, info, len)
                    .map_err(|_| Tls13Error::Protocol("HKDF-SHA384 expand failed".to_owned()))
            }
        }
    }

    fn hmac(self, key: &[u8], data: &[u8]) -> SecretBuf {
        let mut buf = SecretBuf::zeroed(self.hash_len());
        match self {
            Self::Aes128GcmSha256 | Self::ChaCha20Poly1305Sha256 => {
                let mac = Zeroizing::new(hmac_sha256(key, data));
                buf.bytes[..32].copy_from_slice(mac.as_slice());
            }
            Self::Aes256GcmSha384 => {
                let mac = hmac_sha384(key, data);
                buf.bytes[..48].copy_from_slice(mac.as_slice());
            }
        }
        buf
    }
}

/// Fixed-capacity zeroized buffer holding a 32-byte (SHA-256) or 48-byte (SHA-384) digest/secret.
struct SecretBuf {
    bytes: Zeroizing<[u8; 48]>,
    len: usize,
}

impl SecretBuf {
    fn zeroed(len: usize) -> Self {
        Self {
            bytes: Zeroizing::new([0_u8; 48]),
            len,
        }
    }

    fn as_slice(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

enum TranscriptHash {
    Sha256(Sha256Hasher),
    Sha384(Box<Sha384Hasher>),
}

impl TranscriptHash {
    fn new(suite: CipherSuite) -> Self {
        match suite {
            CipherSuite::Aes128GcmSha256 | CipherSuite::ChaCha20Poly1305Sha256 => {
                Self::Sha256(Sha256Hasher::new())
            }
            CipherSuite::Aes256GcmSha384 => Self::Sha384(Box::default()),
        }
    }

    fn update(&mut self, data: &[u8]) {
        match self {
            Self::Sha256(h) => h.update(data),
            Self::Sha384(h) => h.update(data),
        }
    }

    fn digest(&self) -> Result<SecretBuf, Tls13Error> {
        match self {
            Self::Sha256(h) => {
                let d = h
                    .clone()
                    .finalize()
                    .map_err(|_| Tls13Error::Protocol("transcript SHA-256 overflow".to_owned()))?;
                let mut out = SecretBuf::zeroed(32);
                out.bytes[..32].copy_from_slice(&d);
                Ok(out)
            }
            Self::Sha384(h) => {
                let d = (**h).clone().finalize();
                let mut out = SecretBuf::zeroed(48);
                out.bytes[..48].copy_from_slice(&d);
                Ok(out)
            }
        }
    }
}

/// Errors returned during RFC 8446 TLS 1.3 handshakes or encrypted record I/O.
#[derive(Debug)]
pub enum Tls13Error {
    /// Certificate chain, pin, hostname, expiry, or `CertificateVerify` refusal.
    Certificate(X509Error),
    /// Protocol framing, cipher negotiation, AEAD authentication, or `Finished` verification failure.
    Protocol(String),
    /// Peer sent a TLS alert record (`level`, `description`).
    PeerAlert {
        /// TLS alert level (`1` = warning, `2` = fatal).
        level: u8,
        /// TLS alert description code.
        description: u8,
    },
    /// Underlying socket or stream I/O error.
    Io(io::Error),
    /// Explicit entropy failure.
    EntropyFailed,
    /// Configured byte budget or record sequence counter exhausted.
    BudgetExceeded(&'static str),
}

impl Tls13Error {
    /// Returns `ERR-NOTIFY-TLS-CERT-001` for certificate/signature errors, else `None`.
    #[must_use]
    pub const fn cert_error_code(&self) -> Option<&'static str> {
        match self {
            Self::Certificate(_) => Some(ERR_NOTIFY_TLS_CERT_001),
            _ => None,
        }
    }

    /// Returns a stable diagnostic error code distinguishing certificate verification failures,
    /// SPKI pin mismatches, and TLS 1.2 / protocol downgrade refusals (`RC-19`).
    #[must_use]
    pub fn stable_error_code(&self) -> &'static str {
        match self {
            Self::Certificate(err) => {
                if err.detail.contains("pinned digest") || err.detail.contains("SPKI") {
                    crate::net::tls13::ERR_TLS_PIN_MISMATCH
                } else {
                    crate::net::tls13::ERR_TLS_CERT_VERIFY
                }
            }
            Self::Protocol(msg)
                if msg.contains("downgrade") || msg.contains("non-TLS 1.3") =>
            {
                crate::net::tls13::ERR_TLS_DOWNGRADE_REFUSED
            }
            Self::PeerAlert {
                description: 70, ..
            } => crate::net::tls13::ERR_TLS_DOWNGRADE_REFUSED,
            Self::Io(_) => "ERR-TLS-IO-001",
            Self::Protocol(_)
            | Self::PeerAlert { .. }
            | Self::EntropyFailed
            | Self::BudgetExceeded(_) => "ERR-TLS-PROTOCOL-001",
        }
    }

    /// Returns `true` if the underlying error was a socket timeout.
    #[must_use]
    pub fn is_timeout(&self) -> bool {
        matches!(self, Self::Io(e) if matches!(e.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock))
    }
}

impl fmt::Display for Tls13Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Certificate(err) => write!(f, "{err}"),
            Self::Protocol(msg) => write!(f, "TLS 1.3 protocol error: {msg}"),
            Self::PeerAlert { level, description } => {
                write!(f, "TLS 1.3 peer alert ({level}, {description})")
            }
            Self::Io(err) => write!(f, "TLS 1.3 transport I/O error: {:?}", err.kind()),
            Self::EntropyFailed => f.write_str("TLS 1.3 entropy source failed"),
            Self::BudgetExceeded(detail) => write!(f, "TLS 1.3 budget exceeded: {detail}"),
        }
    }
}

impl std::error::Error for Tls13Error {}
impl From<io::Error> for Tls13Error {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}
impl From<X509Error> for Tls13Error {
    fn from(err: X509Error) -> Self {
        Self::Certificate(err)
    }
}

enum TrafficAead {
    Aes128Gcm(Box<Aes128Gcm>),
    Aes256Gcm(Box<Aes256Gcm>),
    ChaCha20(Box<ChaCha20Poly1305>),
}

struct TrafficCipher {
    aead: TrafficAead,
    iv: Zeroizing<[u8; 12]>,
    seq: u64,
}

impl TrafficCipher {
    fn from_secret(suite: CipherSuite, secret: &SecretBuf) -> Result<Self, Tls13Error> {
        let key_bytes = hkdf_expand_label_suite(suite, secret, b"key", &[], suite.key_len())?;
        let iv_bytes = hkdf_expand_label_suite(suite, secret, b"iv", &[], 12)?;
        let mut iv = Zeroizing::new([0_u8; 12]);
        iv.copy_from_slice(&iv_bytes);
        let aead = match suite {
            CipherSuite::Aes128GcmSha256 => {
                let mut key = Zeroizing::new([0_u8; 16]);
                key.copy_from_slice(&key_bytes);
                TrafficAead::Aes128Gcm(Box::new(Aes128Gcm::new(&key)))
            }
            CipherSuite::Aes256GcmSha384 => {
                let mut key = Zeroizing::new([0_u8; 32]);
                key.copy_from_slice(&key_bytes);
                TrafficAead::Aes256Gcm(Box::new(Aes256Gcm::new(&key)))
            }
            CipherSuite::ChaCha20Poly1305Sha256 => {
                let cipher = ChaCha20Poly1305::new_from_slice(&key_bytes)
                    .map_err(|_| Tls13Error::Protocol("AEAD init failed".to_owned()))?;
                TrafficAead::ChaCha20(Box::new(cipher))
            }
        };
        Ok(Self { aead, iv, seq: 0 })
    }

    fn next_nonce(&mut self) -> Result<[u8; 12], Tls13Error> {
        let seq = self.seq;
        self.seq = self
            .seq
            .checked_add(1)
            .ok_or(Tls13Error::BudgetExceeded("TLS sequence overflow"))?;
        let mut nonce = *self.iv;
        for (slot, b) in nonce[4..12].iter_mut().zip(seq.to_be_bytes()) {
            *slot ^= b;
        }
        Ok(nonce)
    }

    fn encrypt_record(
        &mut self,
        content_type: u8,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, Tls13Error> {
        if plaintext.len() > MAX_TLS_PLAINTEXT_LEN {
            return Err(Tls13Error::BudgetExceeded("TLS plaintext record too large"));
        }
        let ct_len = plaintext.len() + 17;
        let header = [
            CONTENT_APPLICATION_DATA,
            LEGACY_VERSION[0],
            LEGACY_VERSION[1],
            (ct_len >> 8) as u8,
            ct_len as u8,
        ];
        let mut inner = Zeroizing::new(Vec::with_capacity(plaintext.len() + 1));
        inner.extend_from_slice(plaintext);
        inner.push(content_type);
        let nonce = self.next_nonce()?;
        let ct = match &self.aead {
            TrafficAead::Aes128Gcm(c) => c
                .encrypt(&nonce, &header, &inner)
                .map_err(|_| Tls13Error::Protocol("AES-128-GCM encrypt failed".to_owned()))?,
            TrafficAead::Aes256Gcm(c) => c
                .encrypt(&nonce, &header, &inner)
                .map_err(|_| Tls13Error::Protocol("AES-256-GCM encrypt failed".to_owned()))?,
            TrafficAead::ChaCha20(c) => c
                .encrypt(
                    &Nonce::from(nonce),
                    Payload {
                        msg: &inner,
                        aad: &header,
                    },
                )
                .map_err(|_| Tls13Error::Protocol("ChaCha20-Poly1305 encrypt failed".to_owned()))?,
        };
        let mut rec = Vec::with_capacity(5 + ct.len());
        rec.extend_from_slice(&header);
        rec.extend_from_slice(&ct);
        Ok(rec)
    }

    fn decrypt_record(
        &mut self,
        header: &[u8; 5],
        ciphertext: &[u8],
    ) -> Result<(u8, Zeroizing<Vec<u8>>), Tls13Error> {
        if ciphertext.len() < 17 || ciphertext.len() > MAX_TLS_CIPHERTEXT_LEN {
            return Err(Tls13Error::Protocol(
                "invalid TLS ciphertext length".to_owned(),
            ));
        }
        let nonce = self.next_nonce()?;
        let mut plain = match &self.aead {
            TrafficAead::Aes128Gcm(c) => c
                .decrypt(&nonce, header, ciphertext)
                .map_err(|_| Tls13Error::Protocol("TLS AES-128-GCM decrypt failed".to_owned()))?,
            TrafficAead::Aes256Gcm(c) => c
                .decrypt(&nonce, header, ciphertext)
                .map_err(|_| Tls13Error::Protocol("TLS AES-256-GCM decrypt failed".to_owned()))?,
            TrafficAead::ChaCha20(c) => Zeroizing::new(
                c.decrypt(
                    &Nonce::from(nonce),
                    Payload {
                        msg: ciphertext,
                        aad: header,
                    },
                )
                .map_err(|_| {
                    Tls13Error::Protocol("TLS ChaCha20-Poly1305 decrypt failed".to_owned())
                })?,
            ),
        };
        while plain.last() == Some(&0) {
            plain.pop();
        }
        let ct = plain
            .pop()
            .ok_or_else(|| Tls13Error::Protocol("empty inner TLS plaintext".to_owned()))?;
        if plain.len() > MAX_TLS_PLAINTEXT_LEN {
            return Err(Tls13Error::BudgetExceeded(
                "decrypted TLS plaintext exceeds 16 KiB",
            ));
        }
        Ok((ct, plain))
    }
}

/// Authenticated RFC 8446 TLS 1.3 connection over any `Read + Write` stream.
pub struct Tls13Stream<S: Read + Write> {
    inner: S,
    cipher_suite: CipherSuite,
    send_cipher: TrafficCipher,
    recv_cipher: TrafficCipher,
    send_app_secret: SecretBuf,
    recv_app_secret: SecretBuf,
    read_buf: Zeroizing<Vec<u8>>,
    read_pos: usize,
    raw_recv_buf: Zeroizing<Vec<u8>>,
    raw_send_buf: Zeroizing<Vec<u8>>,
    raw_send_pos: usize,
    inner_flush_pending: bool,
    post_hs_buf: Zeroizing<Vec<u8>>,
    peer_cert: Option<VerifiedPeerCert>,
    negotiated_alpn: Option<Vec<u8>>,
    eof_received: bool,
    fatal: bool,
    write_fatal: bool,
    write_closed: bool,
    consecutive_post_hs: usize,
    consecutive_empty_app: usize,
    key_updates_received: usize,
    key_updates_sent: usize,
}

impl<S: Read + Write> Tls13Stream<S> {
    /// Performs a full RFC 8446 TLS 1.3 client handshake with strict X.509 verification.
    pub fn connect_client(
        stream: S,
        server_name: &str,
        trust: &TlsTrustPolicy,
        now: TimestampNs,
        entropy: &mut dyn EntropySource,
    ) -> Result<Self, Tls13Error> {
        Self::connect_client_with_alpn(stream, server_name, trust, now, entropy, &[])
    }

    /// Performs a full RFC 8446 TLS 1.3 client handshake with optional ALPN (`0x0010`) negotiation
    /// (for example `&[b"http/1.1"]`).
    pub fn connect_client_with_alpn(
        mut stream: S,
        server_name: &str,
        trust: &TlsTrustPolicy,
        now: TimestampNs,
        entropy: &mut dyn EntropySource,
        alpn_protocols: &[&[u8]],
    ) -> Result<Self, Tls13Error> {
        if server_name.is_empty()
            || server_name.len() > 253
            || !server_name.is_ascii()
            || server_name.bytes().any(|b| b.is_ascii_control())
        {
            return Err(Tls13Error::Protocol(
                "invalid TLS server_name (must be 1..=253 printable ASCII bytes)".to_owned(),
            ));
        }
        validate_alpn_list(alpn_protocols)?;
        let sent_sni = server_name.parse::<IpAddr>().is_err();

        let mut client_random = [0_u8; 32];
        entropy
            .fill_bytes(&mut client_random)
            .map_err(|_| Tls13Error::EntropyFailed)?;
        let client_sk =
            X25519SecretKey::generate(entropy).map_err(|_| Tls13Error::EntropyFailed)?;
        let client_pk = client_sk.public_key();
        let ch1_msg =
            build_client_hello(&client_random, server_name, &client_pk, alpn_protocols, None);

        write_plaintext_record(&mut stream, CONTENT_HANDSHAKE, &ch1_msg)?;
        stream.flush()?;

        let mut hs_buf = HandshakeReader::new(true);
        let sh1_msg = hs_buf.read_msg(&mut stream, None, HS_SERVER_HELLO)?;
        if !hs_buf.is_empty() {
            return Err(Tls13Error::Protocol(
                "trailing handshake bytes across key change or flight boundary".to_owned(),
            ));
        }
        let (suite, server_pk, mut transcript) = match parse_server_hello_or_hrr(&sh1_msg[4..])? {
            ServerHelloOutcome::ServerHello {
                suite,
                server_pk,
                session_id,
            } => {
                if !session_id.is_empty() {
                    return Err(Tls13Error::Protocol(
                        "ServerHello legacy_session_id_echo mismatch".to_owned(),
                    ));
                }
                let mut tr = TranscriptHash::new(suite);
                tr.update(&ch1_msg);
                tr.update(&sh1_msg);
                (suite, server_pk, tr)
            }
            ServerHelloOutcome::HelloRetryRequest {
                suite: hrr_suite,
                session_id,
                cookie,
            } => {
                if !session_id.is_empty() {
                    return Err(Tls13Error::Protocol(
                        "HelloRetryRequest legacy_session_id_echo mismatch".to_owned(),
                    ));
                }
                // RFC 8446 §4.4.1 synthetic message_hash replaces ClientHello1 in transcript.
                let ch1_hash = hrr_suite.hash_one_shot(&ch1_msg);
                let mut msg_hash = Vec::with_capacity(4 + ch1_hash.len);
                msg_hash.extend_from_slice(&[HS_MESSAGE_HASH, 0x00, 0x00, ch1_hash.len as u8]);
                msg_hash.extend_from_slice(ch1_hash.as_slice());

                let mut tr = TranscriptHash::new(hrr_suite);
                tr.update(&msg_hash);
                tr.update(&sh1_msg);

                let ch2_msg = build_client_hello(
                    &client_random,
                    server_name,
                    &client_pk,
                    alpn_protocols,
                    cookie.as_deref(),
                );
                tr.update(&ch2_msg);
                write_plaintext_record(&mut stream, CONTENT_HANDSHAKE, &ch2_msg)?;
                stream.flush()?;

                let sh2_msg = hs_buf.read_msg(&mut stream, None, HS_SERVER_HELLO)?;
                if !hs_buf.is_empty() {
                    return Err(Tls13Error::Protocol(
                        "trailing handshake bytes across key change or flight boundary".to_owned(),
                    ));
                }
                match parse_server_hello_or_hrr(&sh2_msg[4..])? {
                    ServerHelloOutcome::HelloRetryRequest { .. } => {
                        return Err(Tls13Error::Protocol(
                            "server sent second HelloRetryRequest (RFC 8446 §4.1.4 forbids > 1)"
                                .to_owned(),
                        ));
                    }
                    ServerHelloOutcome::ServerHello {
                        suite,
                        server_pk,
                        session_id: sh2_sid,
                    } => {
                        if suite != hrr_suite {
                            return Err(Tls13Error::Protocol(
                                "ServerHello cipher suite changed after HelloRetryRequest"
                                    .to_owned(),
                            ));
                        }
                        if !sh2_sid.is_empty() {
                            return Err(Tls13Error::Protocol(
                                "ServerHello legacy_session_id_echo mismatch after HRR".to_owned(),
                            ));
                        }
                        tr.update(&sh2_msg);
                        (suite, server_pk, tr)
                    }
                }
            }
        };

        let shared = client_sk
            .diffie_hellman(&server_pk)
            .map_err(|_| Tls13Error::Protocol("X25519 low-order server key share".to_owned()))?;
        drop(client_sk);

        let (hs_secret, c_hs, s_hs) =
            derive_handshake_secrets(suite, &shared, &transcript.digest()?)?;
        let mut send_hs = TrafficCipher::from_secret(suite, &c_hs)?;
        let mut recv_hs = TrafficCipher::from_secret(suite, &s_hs)?;

        let ee_msg = hs_buf.read_msg(&mut stream, Some(&mut recv_hs), HS_ENCRYPTED_EXTENSIONS)?;
        let negotiated_alpn = parse_encrypted_extensions(&ee_msg[4..], alpn_protocols, sent_sni)?;
        transcript.update(&ee_msg);

        let cert_msg = hs_buf.read_msg(&mut stream, Some(&mut recv_hs), HS_CERTIFICATE)?;
        let chain_der = parse_certificate_message(&cert_msg[4..])?;
        let verified_cert = verify_certificate_chain(&chain_der, trust, server_name, now)?;
        transcript.update(&cert_msg);
        let cert_hash = transcript.digest()?;

        let cv_msg = hs_buf.read_msg(&mut stream, Some(&mut recv_hs), HS_CERTIFICATE_VERIFY)?;
        let (cv_scheme, cv_sig) = parse_certificate_verify(&cv_msg[4..])?;
        verified_cert
            .leaf_public_key
            .verify_tls13_certificate_verify(
                cv_scheme,
                &build_cert_verify_content(cert_hash.as_slice()),
                cv_sig,
            )?;
        transcript.update(&cv_msg);
        let cv_hash = transcript.digest()?;

        let sf_msg = hs_buf.read_msg(&mut stream, Some(&mut recv_hs), HS_FINISHED)?;
        let expected_sf = compute_finished_mac(suite, &s_hs, &cv_hash)?;
        if sf_msg.len() != 4 + suite.hash_len()
            || !constant_time_eq(&sf_msg[4..], expected_sf.as_slice())
        {
            return Err(Tls13Error::Protocol(
                "server Finished MAC mismatch".to_owned(),
            ));
        }
        if !hs_buf.is_empty() {
            return Err(Tls13Error::Protocol(
                "unexpected trailing bytes coalesced after server Finished".to_owned(),
            ));
        }
        transcript.update(&sf_msg);
        let sf_hash = transcript.digest()?;
        let (c_ap, s_ap) = derive_app_secrets(suite, &hs_secret, &sf_hash)?;

        let cf_mac = compute_finished_mac(suite, &c_hs, &sf_hash)?;
        let cf_msg = wrap_handshake(HS_FINISHED, cf_mac.as_slice());
        stream.write_all(&send_hs.encrypt_record(CONTENT_HANDSHAKE, &cf_msg)?)?;
        stream.flush()?;

        let send_cipher = TrafficCipher::from_secret(suite, &c_ap)?;
        let recv_cipher = TrafficCipher::from_secret(suite, &s_ap)?;
        Ok(Self {
            inner: stream,
            cipher_suite: suite,
            send_cipher,
            recv_cipher,
            send_app_secret: c_ap,
            recv_app_secret: s_ap,
            read_buf: Zeroizing::new(Vec::new()),
            read_pos: 0,
            raw_recv_buf: Zeroizing::new(Vec::new()),
            raw_send_buf: Zeroizing::new(Vec::new()),
            raw_send_pos: 0,
            inner_flush_pending: false,
            post_hs_buf: Zeroizing::new(Vec::new()),
            peer_cert: Some(verified_cert),
            negotiated_alpn,
            eof_received: false,
            fatal: false,
            write_fatal: false,
            write_closed: false,
            consecutive_post_hs: 0,
            consecutive_empty_app: 0,
            key_updates_received: 0,
            key_updates_sent: 0,
        })
    }

    /// Performs a full RFC 8446 TLS 1.3 server handshake (used for loopback E2E servers).
    pub fn accept_server(
        stream: S,
        cert_chain_der: &[Vec<u8>],
        leaf_signing_key: &Ed25519SigningKey,
        entropy: &mut dyn EntropySource,
    ) -> Result<Self, Tls13Error> {
        Self::accept_server_inner(stream, cert_chain_der, leaf_signing_key, entropy, None)
    }

    /// Performs a loopback TLS 1.3 server handshake advertising an optional ALPN protocol.
    pub fn accept_server_with_alpn(
        stream: S,
        cert_chain_der: &[Vec<u8>],
        leaf_signing_key: &Ed25519SigningKey,
        entropy: &mut dyn EntropySource,
        selected_alpn: Option<&[u8]>,
    ) -> Result<Self, Tls13Error> {
        Self::accept_server_inner(
            stream,
            cert_chain_der,
            leaf_signing_key,
            entropy,
            selected_alpn,
        )
    }

    fn accept_server_inner(
        mut stream: S,
        cert_chain_der: &[Vec<u8>],
        leaf_signing_key: &Ed25519SigningKey,
        entropy: &mut dyn EntropySource,
        selected_alpn: Option<&[u8]>,
    ) -> Result<Self, Tls13Error> {
        let suite = CipherSuite::ChaCha20Poly1305Sha256;
        let mut hs_buf = HandshakeReader::new(false);
        let ch_msg = hs_buf.read_msg(&mut stream, None, HS_CLIENT_HELLO)?;
        if !hs_buf.is_empty() {
            return Err(Tls13Error::Protocol(
                "trailing handshake bytes across key change or flight boundary".to_owned(),
            ));
        }
        hs_buf.allow_ccs = true;
        let (session_id, client_pk) = parse_client_hello(&ch_msg[4..])?;

        let mut transcript = TranscriptHash::new(suite);
        transcript.update(&ch_msg);

        let mut server_random = [0_u8; 32];
        entropy
            .fill_bytes(&mut server_random)
            .map_err(|_| Tls13Error::EntropyFailed)?;
        let server_sk =
            X25519SecretKey::generate(entropy).map_err(|_| Tls13Error::EntropyFailed)?;
        let sh_msg = build_server_hello(&server_random, &session_id, &server_sk.public_key());
        transcript.update(&sh_msg);
        write_plaintext_record(&mut stream, CONTENT_HANDSHAKE, &sh_msg)?;

        let shared = server_sk
            .diffie_hellman(&client_pk)
            .map_err(|_| Tls13Error::Protocol("X25519 low-order client key share".to_owned()))?;
        drop(server_sk);

        let (hs_secret, c_hs, s_hs) =
            derive_handshake_secrets(suite, &shared, &transcript.digest()?)?;
        let mut send_hs = TrafficCipher::from_secret(suite, &s_hs)?;
        let mut recv_hs = TrafficCipher::from_secret(suite, &c_hs)?;

        let ee_msg = match selected_alpn {
            None => wrap_handshake(HS_ENCRYPTED_EXTENSIONS, &[0x00, 0x00]),
            Some(proto) => {
                if proto.is_empty() || proto.len() > 255 {
                    return Err(Tls13Error::Protocol(
                        "ALPN protocol length must be 1..=255".to_owned(),
                    ));
                }
                let list_len = (1 + proto.len()) as u16;
                let mut alpn_ext = Vec::with_capacity(3 + proto.len());
                alpn_ext.extend_from_slice(&list_len.to_be_bytes());
                alpn_ext.push(proto.len() as u8);
                alpn_ext.extend_from_slice(proto);
                let mut exts = Vec::with_capacity(4 + alpn_ext.len());
                push_ext(&mut exts, EXT_ALPN, &alpn_ext);
                let mut ee_body = Vec::with_capacity(2 + exts.len());
                ee_body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
                ee_body.extend_from_slice(&exts);
                wrap_handshake(HS_ENCRYPTED_EXTENSIONS, &ee_body)
            }
        };
        transcript.update(&ee_msg);
        let cert_msg = build_certificate_message(cert_chain_der);
        transcript.update(&cert_msg);
        let cert_hash = transcript.digest()?;
        let cv_sig = leaf_signing_key.sign(&build_cert_verify_content(cert_hash.as_slice()));
        let cv_msg = wrap_handshake(
            HS_CERTIFICATE_VERIFY,
            &[&TLS_SIG_ED25519[..], &[0x00, 0x40], &cv_sig].concat(),
        );
        transcript.update(&cv_msg);
        let sf_mac = compute_finished_mac(suite, &s_hs, &transcript.digest()?)?;
        let sf_msg = wrap_handshake(HS_FINISHED, sf_mac.as_slice());
        transcript.update(&sf_msg);
        let sf_hash = transcript.digest()?;

        for msg in [&ee_msg, &cert_msg, &cv_msg, &sf_msg] {
            for chunk in msg.chunks(MAX_TLS_PLAINTEXT_LEN) {
                stream.write_all(&send_hs.encrypt_record(CONTENT_HANDSHAKE, chunk)?)?;
            }
        }
        stream.flush()?;

        let (c_ap, s_ap) = derive_app_secrets(suite, &hs_secret, &sf_hash)?;
        let cf_msg = hs_buf.read_msg(&mut stream, Some(&mut recv_hs), HS_FINISHED)?;
        if !hs_buf.is_empty() {
            return Err(Tls13Error::Protocol(
                "trailing handshake bytes across key change or flight boundary".to_owned(),
            ));
        }
        let expected_cf = compute_finished_mac(suite, &c_hs, &sf_hash)?;
        if cf_msg.len() != 36 || !constant_time_eq(&cf_msg[4..36], expected_cf.as_slice()) {
            return Err(Tls13Error::Protocol(
                "client Finished MAC mismatch".to_owned(),
            ));
        }
        let send_cipher = TrafficCipher::from_secret(suite, &s_ap)?;
        let recv_cipher = TrafficCipher::from_secret(suite, &c_ap)?;
        Ok(Self {
            inner: stream,
            cipher_suite: suite,
            send_cipher,
            recv_cipher,
            send_app_secret: s_ap,
            recv_app_secret: c_ap,
            read_buf: Zeroizing::new(Vec::new()),
            read_pos: 0,
            raw_recv_buf: Zeroizing::new(Vec::new()),
            raw_send_buf: Zeroizing::new(Vec::new()),
            raw_send_pos: 0,
            inner_flush_pending: false,
            post_hs_buf: Zeroizing::new(Vec::new()),
            peer_cert: None,
            negotiated_alpn: selected_alpn.map(<[u8]>::to_vec),
            eof_received: false,
            fatal: false,
            write_fatal: false,
            write_closed: false,
            consecutive_post_hs: 0,
            consecutive_empty_app: 0,
            key_updates_received: 0,
            key_updates_sent: 0,
        })
    }

    /// Number of RFC 8446 `KeyUpdate` rotations received from the peer.
    #[must_use]
    pub const fn key_updates_received(&self) -> usize {
        self.key_updates_received
    }

    /// Number of RFC 8446 `KeyUpdate` rotations sent by this endpoint.
    #[must_use]
    pub const fn key_updates_sent(&self) -> usize {
        self.key_updates_sent
    }

    /// Initiates an RFC 8446 §4.6.3 post-handshake `KeyUpdate`, staging the encrypted `KeyUpdate`
    /// record under the current send cipher, rotating the local send traffic secret and AEAD keys,
    /// and attempting a non-fatal flush (works on both blocking `std::io` and nonblocking async
    /// transports).
    pub fn initiate_key_update(&mut self, request_peer_update: bool) -> Result<(), Tls13Error> {
        if self.fatal || self.write_fatal {
            return Err(Tls13Error::Protocol(
                "TLS 1.3 connection poisoned by prior fatal error".to_owned(),
            ));
        }
        if self.write_closed {
            return Err(Tls13Error::Protocol(
                "TLS 1.3 write side closed after close_notify".to_owned(),
            ));
        }
        if self.key_updates_sent >= MAX_KEY_UPDATES_PER_CONNECTION {
            return Err(Tls13Error::BudgetExceeded(
                "outbound KeyUpdate count exceeds MAX_KEY_UPDATES_PER_CONNECTION",
            ));
        }
        let req_byte = u8::from(request_peer_update);
        let msg = [HS_KEY_UPDATE, 0x00, 0x00, 0x01, req_byte];
        self.queue_encrypted_record(CONTENT_HANDSHAKE, &msg)?;
        let next_send = next_traffic_secret(self.cipher_suite, &self.send_app_secret)?;
        self.send_cipher = TrafficCipher::from_secret(self.cipher_suite, &next_send)?;
        self.send_app_secret = next_send;
        self.key_updates_sent = self.key_updates_sent.saturating_add(1);
        match self.flush_pending_writes() {
            Ok(_) => Ok(()),
            Err(Tls13Error::Io(ref err)) if is_retryable_io(err) => Ok(()),
            Err(err) => Err(err),
        }
    }

    /// Returns the verified peer certificate details for client connections.
    #[must_use]
    pub const fn verified_peer_cert(&self) -> Option<&VerifiedPeerCert> {
        self.peer_cert.as_ref()
    }

    /// Returns the negotiated TLS 1.3 AEAD cipher suite.
    #[must_use]
    pub const fn negotiated_cipher_suite(&self) -> CipherSuite {
        self.cipher_suite
    }

    /// Returns the negotiated ALPN protocol bytes, if the server selected one.
    #[must_use]
    pub fn negotiated_alpn(&self) -> Option<&[u8]> {
        self.negotiated_alpn.as_deref()
    }

    /// Returns the number of already-decrypted application plaintext bytes buffered locally and
    /// ready to be drained without reading from the underlying transport.
    #[must_use]
    pub fn buffered_plaintext_len(&self) -> usize {
        self.read_buf.len().saturating_sub(self.read_pos)
    }

    /// Returns the number of encrypted TLS 1.3 ciphertext bytes currently staged in the outbound
    /// buffer awaiting non-blocking delivery via [`Self::flush_pending_writes`].
    ///
    /// On buffered underlying writers, callers should also check [`Self::has_pending_flush`] to
    /// ensure `inner.flush()` has completed after all staged bytes were accepted by `inner.write`.
    #[must_use]
    pub fn pending_write_bytes(&self) -> usize {
        self.raw_send_buf.len().saturating_sub(self.raw_send_pos)
    }

    /// Returns `true` if encrypted ciphertext bytes have been written to the underlying stream
    /// since the last successful [`Write::flush`] (for example after `inner.flush()` returned
    /// `WouldBlock` or `TimedOut` on a buffered writer).
    #[must_use]
    pub const fn has_pending_flush(&self) -> bool {
        self.inner_flush_pending
    }

    /// Returns `true` if this connection has been permanently poisoned by a fatal TLS/read error
    /// or a non-retryable outbound write/flush transport error.
    ///
    /// A write-side transport failure observed during [`Self::flush_pending_writes`] poisons only
    /// further outbound operations (latching `write_fatal = true` and `write_closed = true`),
    /// so [`Self::read_application_data`] and [`Self::try_read_application_data`] can still drain
    /// queued inbound records and a peer `close_notify` cleanly unless a read or protocol error
    /// has latched `fatal`.
    #[must_use]
    pub const fn is_fatal(&self) -> bool {
        self.fatal || self.write_fatal
    }

    fn clear_raw_recv_buf(&mut self) {
        self.raw_recv_buf.zeroize();
        self.raw_recv_buf.clear();
    }

    fn clear_raw_send_buf(&mut self) {
        self.raw_send_buf.zeroize();
        self.raw_send_buf.clear();
        self.raw_send_pos = 0;
    }

    fn queue_encrypted_record(
        &mut self,
        content_type: u8,
        plaintext: &[u8],
    ) -> Result<(), Tls13Error> {
        if self.raw_send_pos >= self.raw_send_buf.len() {
            self.clear_raw_send_buf();
        } else if self.raw_send_pos > 0 {
            let pos = self.raw_send_pos;
            self.raw_send_buf[..pos].zeroize();
            self.raw_send_buf.drain(..pos);
            self.raw_send_pos = 0;
        }
        let projected_rec_len = 5_usize.saturating_add(plaintext.len()).saturating_add(17);
        if self.raw_send_buf.len().saturating_add(projected_rec_len) > MAX_RAW_SEND_BUF_LEN {
            return Err(Tls13Error::BudgetExceeded(
                "TLS 1.3 outbound ciphertext staging buffer exceeded",
            ));
        }
        let rec = self.send_cipher.encrypt_record(content_type, plaintext)?;
        self.raw_send_buf.extend_from_slice(&rec);
        Ok(())
    }

    fn flush_inner_blocking(&mut self) -> Result<(), Tls13Error> {
        loop {
            match self.inner.flush() {
                Ok(()) => {
                    self.inner_flush_pending = false;
                    return Ok(());
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => {
                    self.fatal = true;
                    return Err(Tls13Error::Io(err));
                }
            }
        }
    }

    fn flush_pending_writes_blocking(&mut self) -> Result<(), Tls13Error> {
        if self.raw_send_pos < self.raw_send_buf.len() {
            if let Err(err) = self.inner.write_all(&self.raw_send_buf[self.raw_send_pos..]) {
                self.fatal = true;
                return Err(Tls13Error::Io(err));
            }
            self.clear_raw_send_buf();
            self.inner_flush_pending = true;
        }
        if self.inner_flush_pending {
            self.flush_inner_blocking()?;
        }
        Ok(())
    }

    /// Attempts to flush all queued encrypted ciphertext bytes from the outbound staging buffer
    /// into the underlying stream (and completes any pending [`Write::flush`] on buffered
    /// writers) without latching `fatal` on `WouldBlock` or `TimedOut`.
    ///
    /// Retries [`io::ErrorKind::Interrupted`]. On `WouldBlock` or `TimedOut`, preserves the exact
    /// unflushed buffer offset (and [`Self::has_pending_flush`] when `inner.flush()` blocks after
    /// bytes were written) and returns `Err(Tls13Error::Io(err))` with `is_fatal() == false`.
    /// On `Ok(0)` from `write`, returns [`io::ErrorKind::UnexpectedEof`] and latches the write
    /// side fatal (`is_fatal() == true`, `write_closed = true`) while clearing and zeroizing the
    /// outbound staging buffer so inbound reads may still drain queued peer records and
    /// `close_notify`. Clears and zeroizes the outbound staging buffer once all queued bytes have
    /// been written, and clears [`Self::has_pending_flush`] only once `inner.flush()` returns
    /// `Ok(())`.
    pub fn flush_pending_writes(&mut self) -> Result<usize, Tls13Error> {
        if self.fatal || self.write_fatal {
            return Err(Tls13Error::Protocol(
                "TLS 1.3 connection poisoned by prior fatal error".to_owned(),
            ));
        }
        if self.raw_send_pos >= self.raw_send_buf.len() && !self.inner_flush_pending {
            self.clear_raw_send_buf();
            return Ok(0);
        }
        let mut written = 0_usize;
        while self.raw_send_pos < self.raw_send_buf.len() {
            let remaining = self.raw_send_buf.len() - self.raw_send_pos;
            match self.inner.write(&self.raw_send_buf[self.raw_send_pos..]) {
                Ok(0) => {
                    self.write_fatal = true;
                    self.write_closed = true;
                    self.clear_raw_send_buf();
                    return Err(Tls13Error::Io(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "unexpected EOF writing staged TLS 1.3 record",
                    )));
                }
                Ok(n) if n <= remaining => {
                    self.raw_send_pos += n;
                    written += n;
                    self.inner_flush_pending = true;
                }
                Ok(_) => {
                    self.fatal = true;
                    self.write_fatal = true;
                    self.write_closed = true;
                    self.clear_raw_send_buf();
                    return Err(Tls13Error::Protocol(
                        "underlying stream write returned more bytes than requested".to_owned(),
                    ));
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) if is_retryable_io(&err) => return Err(Tls13Error::Io(err)),
                Err(err) => {
                    self.write_fatal = true;
                    self.write_closed = true;
                    self.clear_raw_send_buf();
                    return Err(Tls13Error::Io(err));
                }
            }
        }
        self.clear_raw_send_buf();
        loop {
            match self.inner.flush() {
                Ok(()) => {
                    self.inner_flush_pending = false;
                    break;
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) if is_retryable_io(&err) => return Err(Tls13Error::Io(err)),
                Err(err) => {
                    self.write_fatal = true;
                    self.write_closed = true;
                    self.clear_raw_send_buf();
                    return Err(Tls13Error::Io(err));
                }
            }
        }
        Ok(written)
    }

    /// Non-blockingly encrypts at most one application-data record (up to [`MAX_TLS_PLAINTEXT_LEN`])
    /// into the outbound staging buffer and attempts an immediate flush.
    ///
    /// If previously staged ciphertext (such as a partial record or a queued `KeyUpdate(0)` reply)
    /// or an incomplete underlying [`Write::flush`] is still pending, this method flushes it first;
    /// if `WouldBlock` or `TimedOut` prevents draining it, returns `Err(Tls13Error::Io(err))`
    /// **without** setting `fatal`, encrypting new records, or advancing `send_cipher.seq`.
    ///
    /// Once the new chunk is encrypted and staged, `WouldBlock` or `TimedOut` during the immediate
    /// flush leaves the encrypted record safely queued (or [`Self::has_pending_flush`] set) and
    /// returns `Ok(chunk_len)` with `is_fatal() == false`. Callers **must** drive
    /// [`Self::flush_pending_writes`] until [`Self::pending_write_bytes`] returns `0` and
    /// [`Self::has_pending_flush`] returns `false`.
    pub fn try_write_application_data(&mut self, plaintext: &[u8]) -> Result<usize, Tls13Error> {
        if self.fatal || self.write_fatal {
            return Err(Tls13Error::Protocol(
                "TLS 1.3 connection poisoned by prior fatal error".to_owned(),
            ));
        }
        if self.write_closed {
            return Err(Tls13Error::Protocol(
                "TLS 1.3 write side closed after close_notify".to_owned(),
            ));
        }
        if self.raw_send_pos < self.raw_send_buf.len() || self.inner_flush_pending {
            self.flush_pending_writes()?;
        }
        if plaintext.is_empty() {
            return Ok(0);
        }
        let chunk_len = plaintext.len().min(MAX_TLS_PLAINTEXT_LEN);
        if let Err(err) =
            self.queue_encrypted_record(CONTENT_APPLICATION_DATA, &plaintext[..chunk_len])
        {
            self.fatal = true;
            return Err(err);
        }
        match self.flush_pending_writes() {
            Ok(_) => Ok(chunk_len),
            Err(Tls13Error::Io(ref err)) if is_retryable_io(err) => Ok(chunk_len),
            Err(err) => Err(err),
        }
    }

    /// Encrypts and writes all application bytes in RFC 8446 bounded fragments.
    ///
    /// Any ciphertext or underlying flush previously queued by non-blocking I/O (such as a
    /// `KeyUpdate(0)` reply staged during [`Self::try_read_application_data`]) is flushed first to
    /// preserve exact sequence order.
    pub fn write_application_data(&mut self, data: &[u8]) -> Result<(), Tls13Error> {
        if self.fatal || self.write_fatal {
            return Err(Tls13Error::Protocol(
                "TLS 1.3 connection poisoned by prior fatal error".to_owned(),
            ));
        }
        if self.write_closed {
            return Err(Tls13Error::Protocol(
                "TLS 1.3 write side closed after close_notify".to_owned(),
            ));
        }
        if self.raw_send_pos < self.raw_send_buf.len() || self.inner_flush_pending {
            self.flush_pending_writes_blocking()?;
        }
        for chunk in data.chunks(MAX_TLS_PLAINTEXT_LEN) {
            let record = match self
                .send_cipher
                .encrypt_record(CONTENT_APPLICATION_DATA, chunk)
            {
                Ok(rec) => rec,
                Err(err) => {
                    self.fatal = true;
                    return Err(err);
                }
            };
            if let Err(err) = self.inner.write_all(&record) {
                self.fatal = true;
                return Err(Tls13Error::Io(err));
            }
            self.inner_flush_pending = true;
        }
        if self.inner_flush_pending {
            self.flush_inner_blocking()?;
        }
        Ok(())
    }

    /// Incrementally stages raw incoming TLS 1.3 record bytes in `self.raw_recv_buf` so
    /// `WouldBlock`/`TimedOut` mid-header or mid-body never drops bytes or latches `self.fatal`.
    fn try_read_staged_record(&mut self) -> Result<([u8; 5], Zeroizing<Vec<u8>>), Tls13Error> {
        while self.raw_recv_buf.len() < 5 {
            let need = 5 - self.raw_recv_buf.len();
            let mut tmp = [0_u8; 5];
            match self.inner.read(&mut tmp[..need]) {
                Ok(0) => {
                    self.clear_raw_recv_buf();
                    self.fatal = true;
                    return Err(Tls13Error::Io(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "unexpected EOF reading TLS record header",
                    )));
                }
                Ok(n) if n <= need => {
                    self.raw_recv_buf.extend_from_slice(&tmp[..n]);
                }
                Ok(_) => {
                    self.clear_raw_recv_buf();
                    self.fatal = true;
                    return Err(Tls13Error::Protocol(
                        "underlying stream read returned more bytes than requested".to_owned(),
                    ));
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) if is_retryable_io(&err) => return Err(Tls13Error::Io(err)),
                Err(err) => {
                    self.clear_raw_recv_buf();
                    self.fatal = true;
                    return Err(Tls13Error::Io(err));
                }
            }
        }

        let header = [
            self.raw_recv_buf[0],
            self.raw_recv_buf[1],
            self.raw_recv_buf[2],
            self.raw_recv_buf[3],
            self.raw_recv_buf[4],
        ];
        let payload_len = usize::from(u16::from_be_bytes([header[3], header[4]]));
        if payload_len == 0 || payload_len > MAX_TLS_CIPHERTEXT_LEN {
            self.clear_raw_recv_buf();
            self.fatal = true;
            return Err(Tls13Error::Protocol(format!(
                "invalid TLS record length {payload_len}"
            )));
        }
        if header[0] != CONTENT_APPLICATION_DATA {
            let outer = header[0];
            self.clear_raw_recv_buf();
            self.fatal = true;
            return Err(Tls13Error::Protocol(format!(
                "unexpected record type {outer}"
            )));
        }

        let total_len = 5 + payload_len;
        if total_len > MAX_RAW_RECV_BUF_LEN {
            self.clear_raw_recv_buf();
            self.fatal = true;
            return Err(Tls13Error::BudgetExceeded(
                "TLS 1.3 incoming record staging buffer exceeded",
            ));
        }
        if self.raw_recv_buf.capacity() < total_len {
            let additional = total_len - self.raw_recv_buf.len();
            self.raw_recv_buf.reserve(additional);
        }

        let mut scratch = Zeroizing::new([0_u8; 4096]);
        while self.raw_recv_buf.len() < total_len {
            let remaining = total_len - self.raw_recv_buf.len();
            let to_read = remaining.min(scratch.len());
            match self.inner.read(&mut scratch[..to_read]) {
                Ok(0) => {
                    self.clear_raw_recv_buf();
                    self.fatal = true;
                    return Err(Tls13Error::Io(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "unexpected EOF reading TLS record body",
                    )));
                }
                Ok(n) if n <= to_read => {
                    self.raw_recv_buf.extend_from_slice(&scratch[..n]);
                }
                Ok(_) => {
                    self.clear_raw_recv_buf();
                    self.fatal = true;
                    return Err(Tls13Error::Protocol(
                        "underlying stream read returned more bytes than requested".to_owned(),
                    ));
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) if is_retryable_io(&err) => return Err(Tls13Error::Io(err)),
                Err(err) => {
                    self.clear_raw_recv_buf();
                    self.fatal = true;
                    return Err(Tls13Error::Io(err));
                }
            }
        }

        let payload = Zeroizing::new(self.raw_recv_buf[5..total_len].to_vec());
        self.clear_raw_recv_buf();
        Ok((header, payload))
    }

    /// Reads decrypted application bytes into `buf`, returning `0` on clean `close_notify`.
    ///
    /// Handles bounded post-handshake `NewSessionTicket` (`0x04`) and RFC 8446 §4.6.3
    /// `KeyUpdate` (`0x18`) records transparently. Partial TLS ciphertext read prior to
    /// `WouldBlock`/`TimedOut` stays staged safely without losing bytes.
    pub fn read_application_data(&mut self, buf: &mut [u8]) -> Result<usize, Tls13Error> {
        self.read_application_data_inner(buf, false)
    }

    /// Non-blockingly reads decrypted application bytes into `out`, returning `0` on clean
    /// `close_notify`.
    ///
    /// Drains any buffered plaintext first without touching the underlying stream. Partial
    /// incoming TLS record headers or bodies interrupted by `WouldBlock` or `TimedOut` remain
    /// staged safely with `is_fatal() == false`.
    ///
    /// When a post-handshake `KeyUpdate(update_requested = 1)` arrives while the write side is
    /// still open, the `KeyUpdate(0)` reply is encrypted under the pre-rotation send cipher and
    /// queued into the outbound staging buffer **before** rotating `send_cipher` (performing zero
    /// blocking `write_all` calls), followed by a best-effort non-blocking flush that ignores
    /// `WouldBlock`/`TimedOut`.
    pub fn try_read_application_data(&mut self, out: &mut [u8]) -> Result<usize, Tls13Error> {
        self.read_application_data_inner(out, true)
    }

    fn read_application_data_inner(
        &mut self,
        buf: &mut [u8],
        queue_key_update_reply: bool,
    ) -> Result<usize, Tls13Error> {
        // Check only read/protocol `self.fatal` (not `self.write_fatal`) so callers can finish
        // draining already-queued inbound application records and a peer `close_notify` after
        // write-side teardown (e.g., `BrokenPipe` when echoing a WebSocket `Close` frame).
        if self.fatal {
            return Err(Tls13Error::Protocol(
                "TLS 1.3 connection poisoned by prior fatal error".to_owned(),
            ));
        }
        if buf.is_empty() {
            return Ok(0);
        }
        while self.read_pos >= self.read_buf.len() {
            if self.eof_received {
                return Ok(0);
            }
            self.read_buf.zeroize();
            self.read_buf.clear();
            self.read_pos = 0;
            let (header, payload) = self.try_read_staged_record()?;
            let (inner_type, plain) = match self.recv_cipher.decrypt_record(&header, &payload) {
                Ok(dec) => dec,
                Err(err) => {
                    self.fatal = true;
                    return Err(err);
                }
            };
            match inner_type {
                CONTENT_APPLICATION_DATA => {
                    if !self.post_hs_buf.is_empty() {
                        self.fatal = true;
                        return Err(Tls13Error::Protocol(
                            "interleaved application data during fragmented post-handshake message"
                                .to_owned(),
                        ));
                    }
                    if plain.is_empty() {
                        self.consecutive_empty_app += 1;
                        if self.consecutive_empty_app > MAX_CONSECUTIVE_EMPTY_APP_RECORDS {
                            self.fatal = true;
                            return Err(Tls13Error::BudgetExceeded(
                                "too many consecutive empty application data records",
                            ));
                        }
                    } else {
                        self.consecutive_empty_app = 0;
                        self.consecutive_post_hs = 0;
                        self.read_buf.extend_from_slice(&plain);
                    }
                }
                CONTENT_ALERT if plain.len() == 2 && plain[0] == 1 && plain[1] == 0 => {
                    if !self.post_hs_buf.is_empty() {
                        self.fatal = true;
                        return Err(Tls13Error::Protocol(
                            "close_notify received during fragmented post-handshake message"
                                .to_owned(),
                        ));
                    }
                    self.eof_received = true;
                    return Ok(0);
                }
                CONTENT_ALERT if plain.len() == 2 => {
                    self.fatal = true;
                    return Err(Tls13Error::PeerAlert {
                        level: plain[0],
                        description: plain[1],
                    });
                }
                CONTENT_HANDSHAKE => {
                    self.consecutive_post_hs += 1;
                    if self.consecutive_post_hs > MAX_CONSECUTIVE_POST_HS_RECORDS {
                        self.fatal = true;
                        return Err(Tls13Error::BudgetExceeded(
                            "too many consecutive post-handshake records",
                        ));
                    }
                    if let Err(err) = self.consume_post_handshake(&plain, queue_key_update_reply) {
                        self.fatal = true;
                        return Err(err);
                    }
                }
                other => {
                    self.fatal = true;
                    return Err(Tls13Error::Protocol(format!(
                        "unexpected inner type {other}"
                    )));
                }
            }
        }
        let take = (self.read_buf.len() - self.read_pos).min(buf.len());
        buf[..take].copy_from_slice(&self.read_buf[self.read_pos..self.read_pos + take]);
        self.read_pos += take;
        if self.read_pos >= self.read_buf.len() {
            self.read_buf.zeroize();
            self.read_buf.clear();
            self.read_pos = 0;
        }
        Ok(take)
    }

    fn consume_post_handshake(
        &mut self,
        bytes: &[u8],
        queue_key_update_reply: bool,
    ) -> Result<(), Tls13Error> {
        if bytes.is_empty() {
            return Err(Tls13Error::Protocol(
                "empty post-handshake TLS record".to_owned(),
            ));
        }
        if self.post_hs_buf.len().saturating_add(bytes.len()) > MAX_POST_HANDSHAKE_BYTES {
            return Err(Tls13Error::BudgetExceeded(
                "post-handshake buffer exceeded 32 KiB",
            ));
        }
        self.post_hs_buf.extend_from_slice(bytes);
        while self.post_hs_buf.len() >= 4 {
            let msg_type = self.post_hs_buf[0];
            let body_len = (usize::from(self.post_hs_buf[1]) << 16)
                | (usize::from(self.post_hs_buf[2]) << 8)
                | usize::from(self.post_hs_buf[3]);
            match msg_type {
                HS_NEW_SESSION_TICKET => {
                    if self.peer_cert.is_none() {
                        return Err(Tls13Error::Protocol(
                            "unexpected client-sent NewSessionTicket (RFC 8446 §4.6.1)".to_owned(),
                        ));
                    }
                    let total = 4 + body_len;
                    if total > MAX_POST_HANDSHAKE_BYTES {
                        return Err(Tls13Error::BudgetExceeded(
                            "NewSessionTicket exceeds 32 KiB bound",
                        ));
                    }
                    if self.post_hs_buf.len() < total {
                        break;
                    }
                    self.post_hs_buf[..total].zeroize();
                    self.post_hs_buf.drain(..total);
                }
                HS_KEY_UPDATE => {
                    if body_len != 1 {
                        return Err(Tls13Error::Protocol(
                            "invalid KeyUpdate message length (must be 1)".to_owned(),
                        ));
                    }
                    if self.post_hs_buf.len() < 5 {
                        break;
                    }
                    if self.post_hs_buf.len() != 5 {
                        return Err(Tls13Error::Protocol(
                            "trailing post-handshake bytes across KeyUpdate record boundary"
                                .to_owned(),
                        ));
                    }
                    let request_update = self.post_hs_buf[4];
                    if request_update > 1 {
                        return Err(Tls13Error::Protocol(format!(
                            "invalid KeyUpdate request_update value {request_update}"
                        )));
                    }
                    if self.key_updates_received >= MAX_KEY_UPDATES_PER_CONNECTION {
                        self.fatal = true;
                        return Err(Tls13Error::BudgetExceeded(
                            "too many KeyUpdate messages on TLS 1.3 connection",
                        ));
                    }
                    self.key_updates_received += 1;
                    self.post_hs_buf[..5].zeroize();
                    self.post_hs_buf.drain(..5);
                    let next_recv =
                        next_traffic_secret(self.cipher_suite, &self.recv_app_secret)?;
                    self.recv_cipher = TrafficCipher::from_secret(self.cipher_suite, &next_recv)?;
                    self.recv_app_secret = next_recv;
                    // RFC 8446 §4.6.3 / §6.1: after sending `close_notify`, no further records may
                    // be sent; rotate the receive cipher cleanly without treating an in-flight
                    // `KeyUpdate(update_requested)` as a fatal error.
                    if request_update == 1 && !self.write_closed && !self.write_fatal {
                        let reply = [HS_KEY_UPDATE, 0x00, 0x00, 0x01, 0x00];
                        if queue_key_update_reply {
                            // Encrypt and stage KeyUpdate(0) under the pre-rotation send cipher
                            // BEFORE rotating `self.send_cipher`, avoiding any blocking write.
                            self.queue_encrypted_record(CONTENT_HANDSHAKE, &reply)?;
                            let next_send =
                                next_traffic_secret(self.cipher_suite, &self.send_app_secret)?;
                            self.send_cipher =
                                TrafficCipher::from_secret(self.cipher_suite, &next_send)?;
                            self.send_app_secret = next_send;
                            match self.flush_pending_writes() {
                                Ok(_) => {}
                                Err(Tls13Error::Io(ref err)) if is_retryable_io(err) => {}
                                Err(err) => return Err(err),
                            }
                        } else {
                            if self.raw_send_pos < self.raw_send_buf.len()
                                || self.inner_flush_pending
                            {
                                self.flush_pending_writes_blocking()?;
                            }
                            let rec = self
                                .send_cipher
                                .encrypt_record(CONTENT_HANDSHAKE, &reply)?;
                            self.inner.write_all(&rec)?;
                            self.inner_flush_pending = true;
                            self.flush_inner_blocking()?;
                            let next_send =
                                next_traffic_secret(self.cipher_suite, &self.send_app_secret)?;
                            self.send_cipher =
                                TrafficCipher::from_secret(self.cipher_suite, &next_send)?;
                            self.send_app_secret = next_send;
                        }
                    }
                }
                _ => {
                    return Err(Tls13Error::Protocol(format!(
                        "unsupported post-handshake message type {msg_type}"
                    )));
                }
            }
        }
        Ok(())
    }

    /// Encrypts a TLS 1.3 `close_notify` alert into the outbound staging buffer if the write side
    /// is still open, marks the write side closed, and performs a best-effort non-blocking flush.
    ///
    /// `WouldBlock` and `TimedOut` during the flush are non-fatal; the alert stays queued so
    /// callers can finish delivery with [`Self::flush_pending_writes`]. Repeating this call after
    /// the write side is closed is a no-op (returning `Ok(())` while non-fatal).
    pub fn queue_close_notify(&mut self) -> Result<(), Tls13Error> {
        if self.fatal || self.write_fatal {
            return Err(Tls13Error::Protocol(
                "TLS 1.3 connection poisoned by prior fatal error".to_owned(),
            ));
        }
        if self.write_closed {
            return Ok(());
        }
        if let Err(err) = self.queue_encrypted_record(CONTENT_ALERT, &[1_u8, 0_u8]) {
            self.fatal = true;
            return Err(err);
        }
        self.write_closed = true;
        match self.flush_pending_writes() {
            Ok(_) => Ok(()),
            Err(Tls13Error::Io(ref err)) if is_retryable_io(err) => Ok(()),
            Err(err) => Err(err),
        }
    }

    /// Sends an encrypted TLS 1.3 `close_notify` alert and flushes the stream.
    ///
    /// Poisons the write side (`write_closed = true`) so subsequent calls to
    /// [`Self::write_application_data`] or [`Self::try_write_application_data`] fail closed;
    /// repeating `close_notify` flushes any remaining staged bytes and is otherwise a no-op.
    pub fn close_notify(&mut self) -> Result<(), Tls13Error> {
        if self.fatal || self.write_fatal {
            return Err(Tls13Error::Protocol(
                "TLS 1.3 connection poisoned by prior fatal error".to_owned(),
            ));
        }
        if self.write_closed {
            if self.raw_send_pos < self.raw_send_buf.len() || self.inner_flush_pending {
                self.flush_pending_writes_blocking()?;
            }
            return Ok(());
        }
        if self.raw_send_pos < self.raw_send_buf.len() || self.inner_flush_pending {
            self.flush_pending_writes_blocking()?;
        }
        let rec = match self
            .send_cipher
            .encrypt_record(CONTENT_ALERT, &[1_u8, 0_u8])
        {
            Ok(rec) => rec,
            Err(err) => {
                self.fatal = true;
                return Err(err);
            }
        };
        if let Err(err) = self.inner.write_all(&rec) {
            self.fatal = true;
            return Err(Tls13Error::Io(err));
        }
        self.inner_flush_pending = true;
        self.flush_inner_blocking()?;
        self.write_closed = true;
        Ok(())
    }

    /// Borrows the underlying transport stream.
    #[must_use]
    pub const fn get_ref(&self) -> &S {
        &self.inner
    }

    /// Returns the current outbound AEAD record sequence number (test-only helper).
    #[cfg(test)]
    #[must_use]
    pub(crate) const fn send_cipher_seq_for_test(&self) -> u64 {
        self.send_cipher.seq
    }

    /// Sends a synthetic encrypted post-handshake `NewSessionTicket` record (test-only helper).
    #[cfg(test)]
    pub(crate) fn send_test_new_session_ticket(&mut self, ticket: &[u8]) -> Result<(), Tls13Error> {
        let mut body = Vec::with_capacity(13 + ticket.len());
        body.extend_from_slice(&3600_u32.to_be_bytes()); // ticket_lifetime
        body.extend_from_slice(&0x1234_5678_u32.to_be_bytes()); // ticket_age_add
        body.push(1); // ticket_nonce len
        body.push(0x01); // ticket_nonce
        body.extend_from_slice(&(ticket.len() as u16).to_be_bytes());
        body.extend_from_slice(ticket);
        body.extend_from_slice(&[0x00, 0x00]); // extensions
        let msg = wrap_handshake(HS_NEW_SESSION_TICKET, &body);
        let rec = self.send_cipher.encrypt_record(CONTENT_HANDSHAKE, &msg)?;
        self.inner.write_all(&rec)?;
        self.inner_flush_pending = true;
        self.inner.flush()?;
        self.inner_flush_pending = false;
        Ok(())
    }

    /// Sends an encrypted post-handshake `KeyUpdate` record and rotates the local send cipher
    /// (test-only helper).
    #[cfg(test)]
    pub(crate) fn send_test_key_update(&mut self, request_update: u8) -> Result<(), Tls13Error> {
        let msg = [HS_KEY_UPDATE, 0x00, 0x00, 0x01, request_update];
        let rec = self.send_cipher.encrypt_record(CONTENT_HANDSHAKE, &msg)?;
        self.inner.write_all(&rec)?;
        self.inner_flush_pending = true;
        self.inner.flush()?;
        self.inner_flush_pending = false;
        let next_send = next_traffic_secret(self.cipher_suite, &self.send_app_secret)?;
        self.send_cipher = TrafficCipher::from_secret(self.cipher_suite, &next_send)?;
        self.send_app_secret = next_send;
        Ok(())
    }

    /// Sends a zero-length encrypted `ApplicationData` inner record (test-only helper).
    #[cfg(test)]
    pub(crate) fn send_test_empty_app_data(&mut self) -> Result<(), Tls13Error> {
        let rec = self
            .send_cipher
            .encrypt_record(CONTENT_APPLICATION_DATA, &[])?;
        self.inner.write_all(&rec)?;
        self.inner_flush_pending = true;
        self.inner.flush()?;
        self.inner_flush_pending = false;
        Ok(())
    }

    /// Sends raw encrypted inner `Handshake` bytes (test-only helper).
    #[cfg(test)]
    pub(crate) fn send_test_post_hs_raw(&mut self, payload: &[u8]) -> Result<(), Tls13Error> {
        let rec = self
            .send_cipher
            .encrypt_record(CONTENT_HANDSHAKE, payload)?;
        self.inner.write_all(&rec)?;
        self.inner_flush_pending = true;
        self.inner.flush()?;
        self.inner_flush_pending = false;
        Ok(())
    }
}

fn tls13_error_to_io(err: Tls13Error) -> io::Error {
    match err {
        Tls13Error::Io(io_err) => io_err,
        Tls13Error::PeerAlert { level, description } => io::Error::new(
            io::ErrorKind::ConnectionReset,
            format!("TLS 1.3 peer alert ({level}, 0x{description:02x})"),
        ),
        Tls13Error::Certificate(x509_err) => {
            io::Error::new(io::ErrorKind::InvalidData, x509_err.to_string())
        }
        Tls13Error::BudgetExceeded(detail) => {
            io::Error::new(io::ErrorKind::InvalidData, detail)
        }
        Tls13Error::EntropyFailed => io::Error::other("TLS 1.3 entropy source failed"),
        Tls13Error::Protocol(detail) => io::Error::new(io::ErrorKind::InvalidData, detail),
    }
}

impl<S: Read + Write> Read for Tls13Stream<S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pending_write_bytes() > 0 || self.has_pending_flush() {
            match self.flush_pending_writes() {
                Ok(_) => {}
                Err(Tls13Error::Io(ref err)) if is_retryable_io(err) => {}
                Err(err) => return Err(tls13_error_to_io(err)),
            }
        }
        self.try_read_application_data(buf)
            .map_err(tls13_error_to_io)
    }
}

impl<S: Read + Write> Write for Tls13Stream<S> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.try_write_application_data(buf)
            .map_err(tls13_error_to_io)
    }

    fn flush(&mut self) -> io::Result<()> {
        let _ = self.flush_pending_writes().map_err(tls13_error_to_io)?;
        Ok(())
    }
}

struct HandshakeReader {
    buf: Zeroizing<Vec<u8>>,
    allow_ccs: bool,
    ccs_seen: usize,
}

impl HandshakeReader {
    fn new(allow_ccs: bool) -> Self {
        Self {
            buf: Zeroizing::new(Vec::new()),
            allow_ccs,
            ccs_seen: 0,
        }
    }

    fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    fn read_msg<S: Read + Write>(
        &mut self,
        stream: &mut S,
        mut cipher: Option<&mut TrafficCipher>,
        expected_type: u8,
    ) -> Result<Zeroizing<Vec<u8>>, Tls13Error> {
        loop {
            if self.buf.len() >= 4 {
                let len = (usize::from(self.buf[1]) << 16)
                    | (usize::from(self.buf[2]) << 8)
                    | usize::from(self.buf[3]);
                let total = 4 + len;
                if total > MAX_TLS_HANDSHAKE_BYTES {
                    return Err(Tls13Error::BudgetExceeded(
                        "handshake message exceeds 128 KiB",
                    ));
                }
                if self.buf.len() >= total {
                    let tail = Zeroizing::new(self.buf.split_off(total));
                    let msg = core::mem::replace(&mut self.buf, tail);
                    if msg.first().copied() != Some(expected_type) {
                        return Err(Tls13Error::Protocol(format!(
                            "expected handshake type {expected_type}, got {:?}",
                            msg.first()
                        )));
                    }
                    return Ok(msg);
                }
            }
            let max_len = if cipher.is_some() {
                MAX_TLS_CIPHERTEXT_LEN
            } else {
                MAX_TLS_PLAINTEXT_LEN
            };
            let (outer, header, payload) = read_raw_record(stream, max_len)?;
            if outer == CONTENT_CHANGE_CIPHER_SPEC {
                if !self.allow_ccs {
                    return Err(Tls13Error::Protocol(
                        "unexpected ChangeCipherSpec before ClientHello".to_owned(),
                    ));
                }
                if !self.buf.is_empty() {
                    return Err(Tls13Error::Protocol(
                        "interleaved ChangeCipherSpec during fragmented handshake message"
                            .to_owned(),
                    ));
                }
                if payload != [0x01] {
                    return Err(Tls13Error::Protocol(
                        "invalid middlebox ChangeCipherSpec payload".to_owned(),
                    ));
                }
                if self.ccs_seen >= MAX_HANDSHAKE_CCS_RECORDS {
                    return Err(Tls13Error::Protocol(
                        "too many ChangeCipherSpec records during handshake".to_owned(),
                    ));
                }
                self.ccs_seen += 1;
                continue;
            }
            let (inner_type, bytes) = if let Some(c) = cipher.as_deref_mut() {
                if outer == CONTENT_ALERT && payload.len() == 2 {
                    return Err(Tls13Error::PeerAlert {
                        level: payload[0],
                        description: payload[1],
                    });
                }
                if outer != CONTENT_APPLICATION_DATA {
                    return Err(Tls13Error::Protocol(
                        "expected encrypted handshake record".to_owned(),
                    ));
                }
                c.decrypt_record(&header, &payload)?
            } else {
                (outer, Zeroizing::new(payload))
            };
            if inner_type == CONTENT_ALERT && bytes.len() == 2 {
                return Err(Tls13Error::PeerAlert {
                    level: bytes[0],
                    description: bytes[1],
                });
            }
            if inner_type != CONTENT_HANDSHAKE {
                return Err(Tls13Error::Protocol(format!(
                    "unexpected handshake content {inner_type}"
                )));
            }
            if bytes.is_empty() {
                return Err(Tls13Error::Protocol(
                    "zero-length handshake fragment forbidden (RFC 8446 §5.1)".to_owned(),
                ));
            }
            if self.buf.len().saturating_add(bytes.len()) > MAX_TLS_HANDSHAKE_BYTES {
                return Err(Tls13Error::BudgetExceeded(
                    "handshake buffer exceeded 128 KiB",
                ));
            }
            self.buf.extend_from_slice(&bytes);
        }
    }
}

fn write_plaintext_record<S: Write>(
    stream: &mut S,
    ct: u8,
    payload: &[u8],
) -> Result<(), Tls13Error> {
    if payload.len() > MAX_TLS_PLAINTEXT_LEN {
        return Err(Tls13Error::BudgetExceeded("plaintext TLS record too large"));
    }
    let len = payload.len() as u16;
    stream.write_all(&[
        ct,
        LEGACY_VERSION[0],
        LEGACY_VERSION[1],
        (len >> 8) as u8,
        len as u8,
    ])?;
    stream.write_all(payload)?;
    Ok(())
}

fn is_retryable_io(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
    )
}

fn read_raw_record<S: Read>(
    stream: &mut S,
    max_len: usize,
) -> Result<(u8, [u8; 5], Vec<u8>), Tls13Error> {
    let mut header = [0_u8; 5];
    let mut hdr_read = 0_usize;
    while hdr_read < 5 {
        match stream.read(&mut header[hdr_read..]) {
            Ok(0) => {
                return Err(Tls13Error::Io(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "unexpected EOF reading TLS record header",
                )));
            }
            Ok(n) => hdr_read += n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(Tls13Error::Io(err)),
        }
    }
    let len = usize::from(u16::from_be_bytes([header[3], header[4]]));
    if len == 0 || len > max_len {
        return Err(Tls13Error::Protocol(format!(
            "invalid TLS record length {len}"
        )));
    }
    let mut payload = vec![0_u8; len];
    stream.read_exact(&mut payload).map_err(Tls13Error::Io)?;
    Ok((header[0], header, payload))
}

fn build_hkdf_label(label: &[u8], context: &[u8], length: usize) -> Zeroizing<Vec<u8>> {
    let mut info = Zeroizing::new(Vec::with_capacity(10 + label.len() + context.len()));
    info.extend_from_slice(&(length as u16).to_be_bytes());
    info.push((6 + label.len()) as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(context.len() as u8);
    info.extend_from_slice(context);
    info
}

fn hkdf_expand_label_suite(
    suite: CipherSuite,
    secret: &SecretBuf,
    label: &[u8],
    context: &[u8],
    length: usize,
) -> Result<Zeroizing<Vec<u8>>, Tls13Error> {
    let info = build_hkdf_label(label, context, length);
    suite.hkdf_expand(secret, &info, length)
}

fn derive_secret(
    suite: CipherSuite,
    secret: &SecretBuf,
    label: &[u8],
    hash: &SecretBuf,
) -> Result<SecretBuf, Tls13Error> {
    let expanded = hkdf_expand_label_suite(suite, secret, label, hash.as_slice(), suite.hash_len())?;
    let mut out = SecretBuf::zeroed(suite.hash_len());
    out.bytes[..suite.hash_len()].copy_from_slice(&expanded);
    Ok(out)
}

fn derive_handshake_secrets(
    suite: CipherSuite,
    shared: &[u8; 32],
    ch_sh: &SecretBuf,
) -> Result<(SecretBuf, SecretBuf, SecretBuf), Tls13Error> {
    let hlen = suite.hash_len();
    let zeros = [0_u8; 48];
    let empty = suite.hash_one_shot(&[]);
    let early = suite.hkdf_extract(&zeros[..hlen], &zeros[..hlen]);
    let derived = derive_secret(suite, &early, b"derived", &empty)?;
    let hs = suite.hkdf_extract(derived.as_slice(), shared);
    let c_hs = derive_secret(suite, &hs, b"c hs traffic", ch_sh)?;
    let s_hs = derive_secret(suite, &hs, b"s hs traffic", ch_sh)?;
    Ok((hs, c_hs, s_hs))
}

fn derive_app_secrets(
    suite: CipherSuite,
    hs: &SecretBuf,
    sf_hash: &SecretBuf,
) -> Result<(SecretBuf, SecretBuf), Tls13Error> {
    let hlen = suite.hash_len();
    let zeros = [0_u8; 48];
    let empty = suite.hash_one_shot(&[]);
    let derived = derive_secret(suite, hs, b"derived", &empty)?;
    let master = suite.hkdf_extract(derived.as_slice(), &zeros[..hlen]);
    Ok((
        derive_secret(suite, &master, b"c ap traffic", sf_hash)?,
        derive_secret(suite, &master, b"s ap traffic", sf_hash)?,
    ))
}

fn next_traffic_secret(
    suite: CipherSuite,
    current: &SecretBuf,
) -> Result<SecretBuf, Tls13Error> {
    let expanded = hkdf_expand_label_suite(suite, current, b"traffic upd", &[], suite.hash_len())?;
    let mut next = SecretBuf::zeroed(suite.hash_len());
    next.bytes[..suite.hash_len()].copy_from_slice(&expanded);
    Ok(next)
}

fn compute_finished_mac(
    suite: CipherSuite,
    secret: &SecretBuf,
    hash: &SecretBuf,
) -> Result<SecretBuf, Tls13Error> {
    let fk = hkdf_expand_label_suite(suite, secret, b"finished", &[], suite.hash_len())?;
    Ok(suite.hmac(&fk, hash.as_slice()))
}

fn build_cert_verify_content(transcript_hash: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(64 + 34 + transcript_hash.len());
    out.extend_from_slice(&[0x20_u8; 64]);
    out.extend_from_slice(b"TLS 1.3, server CertificateVerify\x00");
    out.extend_from_slice(transcript_hash);
    out
}

fn wrap_handshake(msg_type: u8, body: &[u8]) -> Vec<u8> {
    let len = body.len() as u32;
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&[
        msg_type,
        ((len >> 16) & 0xff) as u8,
        ((len >> 8) & 0xff) as u8,
        (len & 0xff) as u8,
    ]);
    out.extend_from_slice(body);
    out
}

fn push_ext(buf: &mut Vec<u8>, ext_type: u16, body: &[u8]) {
    buf.extend_from_slice(&ext_type.to_be_bytes());
    buf.extend_from_slice(&(body.len() as u16).to_be_bytes());
    buf.extend_from_slice(body);
}

fn validate_alpn_list(alpn_protocols: &[&[u8]]) -> Result<(), Tls13Error> {
    let mut total = 0_usize;
    for proto in alpn_protocols {
        if proto.is_empty() || proto.len() > 255 {
            return Err(Tls13Error::Protocol(
                "ALPN protocol length must be 1..=255".to_owned(),
            ));
        }
        total = total.saturating_add(1 + proto.len());
        if total > 1024 {
            return Err(Tls13Error::Protocol("ALPN extension too large".to_owned()));
        }
    }
    Ok(())
}

fn build_client_hello(
    random: &[u8; 32],
    server_name: &str,
    key_share: &X25519PublicKey,
    alpn_protocols: &[&[u8]],
    cookie: Option<&[u8]>,
) -> Vec<u8> {
    let mut body = Vec::with_capacity(256);
    body.extend_from_slice(&LEGACY_VERSION);
    body.extend_from_slice(random);
    body.push(0); // empty legacy_session_id
    // Cipher suites: TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256
    body.extend_from_slice(&[
        0x00,
        0x06,
        CIPHER_AES_128_GCM_SHA256[0],
        CIPHER_AES_128_GCM_SHA256[1],
        CIPHER_AES_256_GCM_SHA384[0],
        CIPHER_AES_256_GCM_SHA384[1],
        CIPHER_CHACHA20_POLY1305_SHA256[0],
        CIPHER_CHACHA20_POLY1305_SHA256[1],
        0x01,
        0x00, // legacy_compression_methods: [null]
    ]);
    let mut exts = Vec::with_capacity(192);
    if !server_name.is_empty() && server_name.parse::<IpAddr>().is_err() {
        let nb = server_name.as_bytes();
        let mut sni = Vec::with_capacity(5 + nb.len());
        sni.extend_from_slice(&((3 + nb.len()) as u16).to_be_bytes());
        sni.push(0);
        sni.extend_from_slice(&(nb.len() as u16).to_be_bytes());
        sni.extend_from_slice(nb);
        push_ext(&mut exts, EXT_SERVER_NAME, &sni);
    }
    if !alpn_protocols.is_empty() {
        let mut list = Vec::new();
        for proto in alpn_protocols {
            list.push(proto.len() as u8);
            list.extend_from_slice(proto);
        }
        let mut alpn = Vec::with_capacity(2 + list.len());
        alpn.extend_from_slice(&(list.len() as u16).to_be_bytes());
        alpn.extend_from_slice(&list);
        push_ext(&mut exts, EXT_ALPN, &alpn);
    }
    push_ext(&mut exts, EXT_SUPPORTED_VERSIONS, &[2, 0x03, 0x04]);
    push_ext(&mut exts, EXT_SUPPORTED_GROUPS, &[0, 2, 0x00, 0x1d]);

    // RFC 8446 §4.2.3 signature_algorithms (CertificateVerify — NO PKCS#1 v1.5!)
    let sig_algs: [[u8; 2]; 6] = [
        TLS_SIG_ECDSA_SECP256R1_SHA256,
        TLS_SIG_ECDSA_SECP384R1_SHA384,
        TLS_SIG_ED25519,
        TLS_SIG_RSA_PSS_RSAE_SHA256,
        TLS_SIG_RSA_PSS_RSAE_SHA384,
        TLS_SIG_RSA_PSS_RSAE_SHA512,
    ];
    let mut sa_buf = Vec::with_capacity(2 + sig_algs.len() * 2);
    sa_buf.extend_from_slice(&((sig_algs.len() * 2) as u16).to_be_bytes());
    for s in sig_algs {
        sa_buf.extend_from_slice(&s);
    }
    push_ext(&mut exts, EXT_SIGNATURE_ALGORITHMS, &sa_buf);

    // RFC 8446 §4.2.3 signature_algorithms_cert (permits PKCS#1 v1.5 inside X.509 cert chains)
    let sig_algs_cert: [[u8; 2]; 9] = [
        TLS_SIG_ECDSA_SECP256R1_SHA256,
        TLS_SIG_ECDSA_SECP384R1_SHA384,
        TLS_SIG_ED25519,
        TLS_SIG_RSA_PSS_RSAE_SHA256,
        TLS_SIG_RSA_PSS_RSAE_SHA384,
        TLS_SIG_RSA_PSS_RSAE_SHA512,
        TLS_SIG_RSA_PKCS1_SHA256,
        TLS_SIG_RSA_PKCS1_SHA384,
        TLS_SIG_RSA_PKCS1_SHA512,
    ];
    let mut sac_buf = Vec::with_capacity(2 + sig_algs_cert.len() * 2);
    sac_buf.extend_from_slice(&((sig_algs_cert.len() * 2) as u16).to_be_bytes());
    for s in sig_algs_cert {
        sac_buf.extend_from_slice(&s);
    }
    push_ext(&mut exts, EXT_SIGNATURE_ALGORITHMS_CERT, &sac_buf);

    if let Some(cookie_bytes) = cookie {
        let mut c_ext = Vec::with_capacity(2 + cookie_bytes.len());
        c_ext.extend_from_slice(&(cookie_bytes.len() as u16).to_be_bytes());
        c_ext.extend_from_slice(cookie_bytes);
        push_ext(&mut exts, EXT_COOKIE, &c_ext);
    }

    let ks = [
        &[0, 36, GROUP_X25519[0], GROUP_X25519[1], 0, 32][..],
        key_share.as_bytes(),
    ]
    .concat();
    push_ext(&mut exts, EXT_KEY_SHARE, &ks);
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);
    wrap_handshake(HS_CLIENT_HELLO, &body)
}

fn build_server_hello(
    random: &[u8; 32],
    session_id: &[u8],
    key_share: &X25519PublicKey,
) -> Vec<u8> {
    let mut body = Vec::with_capacity(120);
    body.extend_from_slice(&LEGACY_VERSION);
    body.extend_from_slice(random);
    body.push(session_id.len() as u8);
    body.extend_from_slice(session_id);
    body.extend_from_slice(&[
        CIPHER_CHACHA20_POLY1305_SHA256[0],
        CIPHER_CHACHA20_POLY1305_SHA256[1],
        0,
    ]);
    let mut exts = Vec::with_capacity(52);
    push_ext(&mut exts, EXT_SUPPORTED_VERSIONS, &TLS_13_VERSION);
    let ks = [
        &[GROUP_X25519[0], GROUP_X25519[1], 0, 32][..],
        key_share.as_bytes(),
    ]
    .concat();
    push_ext(&mut exts, EXT_KEY_SHARE, &ks);
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);
    wrap_handshake(HS_SERVER_HELLO, &body)
}

fn parse_client_hello(body: &[u8]) -> Result<(Vec<u8>, X25519PublicKey), Tls13Error> {
    if body.len() < 38 {
        return Err(Tls13Error::Protocol("truncated ClientHello".to_owned()));
    }
    if body[0..2] != LEGACY_VERSION {
        return Err(Tls13Error::Protocol(
            "ClientHello legacy_version must be 0x0303".to_owned(),
        ));
    }
    let mut pos = 34;
    let sid_len = usize::from(body[pos]);
    if sid_len > 32 {
        return Err(Tls13Error::Protocol(
            "ClientHello legacy_session_id exceeds 32 bytes".to_owned(),
        ));
    }
    pos += 1;
    let sid = body
        .get(pos..pos + sid_len)
        .ok_or_else(|| Tls13Error::Protocol("bad sid".to_owned()))?
        .to_vec();
    pos += sid_len;
    let cs_len = usize::from(read_u16(body, &mut pos)?);
    if cs_len < 2 || !cs_len.is_multiple_of(2) {
        return Err(Tls13Error::Protocol(
            "invalid ClientHello cipher_suites length".to_owned(),
        ));
    }
    let cs = body
        .get(pos..pos + cs_len)
        .ok_or_else(|| Tls13Error::Protocol("bad ciphers".to_owned()))?;
    if !cs
        .as_chunks::<2>()
        .0
        .contains(&CIPHER_CHACHA20_POLY1305_SHA256)
    {
        return Err(Tls13Error::Protocol(
            "missing TLS_CHACHA20_POLY1305_SHA256".to_owned(),
        ));
    }
    pos += cs_len;
    let comp_len = usize::from(
        *body
            .get(pos)
            .ok_or_else(|| Tls13Error::Protocol("bad comp".to_owned()))?,
    );
    pos += 1;
    let comp = body
        .get(pos..pos + comp_len)
        .ok_or_else(|| Tls13Error::Protocol("bad comp".to_owned()))?;
    if comp != [0x00] {
        return Err(Tls13Error::Protocol(
            "ClientHello legacy_compression_methods must be [0x00]".to_owned(),
        ));
    }
    pos += comp_len;
    let ext_len = usize::from(read_u16(body, &mut pos)?);
    let exts = body
        .get(pos..pos + ext_len)
        .ok_or_else(|| Tls13Error::Protocol("bad exts".to_owned()))?;
    if pos + ext_len != body.len() {
        return Err(Tls13Error::Protocol(
            "trailing bytes in ClientHello".to_owned(),
        ));
    }
    let mut seen_exts: Vec<u16> = Vec::new();
    let (mut has_tls13, mut pk, mut ep) = (false, None, 0);
    while ep < exts.len() {
        let et = read_u16(exts, &mut ep)?;
        let el = usize::from(read_u16(exts, &mut ep)?);
        let ed = exts
            .get(ep..ep + el)
            .ok_or_else(|| Tls13Error::Protocol("bad ext".to_owned()))?;
        ep += el;
        if seen_exts.contains(&et) {
            return Err(Tls13Error::Protocol(format!(
                "duplicate extension 0x{et:04x} in ClientHello"
            )));
        }
        seen_exts.push(et);
        if et == EXT_SUPPORTED_VERSIONS {
            if ed.len() < 3 {
                return Err(Tls13Error::Protocol(
                    "malformed ClientHello supported_versions".to_owned(),
                ));
            }
            let vlen = usize::from(ed[0]);
            if vlen < 2 || !vlen.is_multiple_of(2) || vlen + 1 != ed.len() {
                return Err(Tls13Error::Protocol(
                    "invalid ClientHello supported_versions length".to_owned(),
                ));
            }
            has_tls13 = ed[1..].as_chunks::<2>().0.contains(&TLS_13_VERSION);
        } else if et == EXT_KEY_SHARE {
            if ed.len() < 2 {
                return Err(Tls13Error::Protocol(
                    "malformed ClientHello key_share".to_owned(),
                ));
            }
            let list_len = usize::from(u16::from_be_bytes([ed[0], ed[1]]));
            if list_len + 2 != ed.len() {
                return Err(Tls13Error::Protocol(
                    "invalid ClientHello key_share list length".to_owned(),
                ));
            }
            let mut seen_groups: Vec<[u8; 2]> = Vec::new();
            let mut kp = 2;
            while kp < ed.len() {
                if kp + 4 > ed.len() {
                    return Err(Tls13Error::Protocol(
                        "truncated ClientHello key_share entry".to_owned(),
                    ));
                }
                let grp = [ed[kp], ed[kp + 1]];
                if seen_groups.contains(&grp) {
                    return Err(Tls13Error::Protocol(
                        "duplicate group in ClientHello key_share".to_owned(),
                    ));
                }
                seen_groups.push(grp);
                let kl = usize::from(u16::from_be_bytes([ed[kp + 2], ed[kp + 3]]));
                kp += 4;
                if kl == 0 {
                    return Err(Tls13Error::Protocol(
                        "empty key_exchange in ClientHello key_share".to_owned(),
                    ));
                }
                let kdata = ed.get(kp..kp + kl).ok_or_else(|| {
                    Tls13Error::Protocol("truncated ClientHello key_share key".to_owned())
                })?;
                if grp == GROUP_X25519 {
                    let raw: [u8; 32] = kdata.try_into().map_err(|_| {
                        Tls13Error::Protocol("invalid X25519 key_share length".to_owned())
                    })?;
                    pk = Some(X25519PublicKey(raw));
                }
                kp += kl;
            }
        }
    }
    if !has_tls13 {
        return Err(Tls13Error::Protocol("client lacks TLS 1.3".to_owned()));
    }
    Ok((
        sid,
        pk.ok_or_else(|| Tls13Error::Protocol("client lacks X25519 key_share".to_owned()))?,
    ))
}

enum ServerHelloOutcome {
    ServerHello {
        suite: CipherSuite,
        server_pk: X25519PublicKey,
        session_id: Vec<u8>,
    },
    HelloRetryRequest {
        suite: CipherSuite,
        session_id: Vec<u8>,
        cookie: Option<Vec<u8>>,
    },
}

fn parse_server_hello_or_hrr(body: &[u8]) -> Result<ServerHelloOutcome, Tls13Error> {
    if body.len() < 38 {
        return Err(Tls13Error::Protocol("truncated ServerHello".to_owned()));
    }
    if body[0..2] != LEGACY_VERSION {
        return Err(Tls13Error::Protocol(
            "ServerHello legacy_version is not 0x0303 (TLS 1.2 downgrade refused)".to_owned(),
        ));
    }
    let is_hrr = body[2..34] == HRR_RANDOM;
    let sid_len = usize::from(body[34]);
    if sid_len > 32 {
        return Err(Tls13Error::Protocol(
            "ServerHello legacy_session_id_echo exceeds 32 bytes".to_owned(),
        ));
    }
    let mut pos = 35;
    let session_id = body
        .get(pos..pos + sid_len)
        .ok_or_else(|| Tls13Error::Protocol("truncated ServerHello session_id".to_owned()))?
        .to_vec();
    pos += sid_len;
    let cs_bytes = body
        .get(pos..pos + 2)
        .ok_or_else(|| Tls13Error::Protocol("truncated ServerHello cipher suite".to_owned()))?;
    let suite = CipherSuite::from_wire([cs_bytes[0], cs_bytes[1]])
        .ok_or_else(|| Tls13Error::Protocol("unsupported server cipher suite".to_owned()))?;
    pos += 2;
    let comp = *body
        .get(pos)
        .ok_or_else(|| Tls13Error::Protocol("truncated ServerHello compression".to_owned()))?;
    if comp != 0 {
        return Err(Tls13Error::Protocol(
            "ServerHello compression method must be null".to_owned(),
        ));
    }
    pos += 1;
    let ext_len = usize::from(read_u16(body, &mut pos)?);
    let exts = body
        .get(pos..pos + ext_len)
        .ok_or_else(|| Tls13Error::Protocol("bad SH exts".to_owned()))?;
    if pos + ext_len != body.len() {
        return Err(Tls13Error::Protocol(
            "trailing bytes in ServerHello".to_owned(),
        ));
    }

    let mut seen_exts: Vec<u16> = Vec::new();
    let (mut ok_v, mut pk, mut cookie, mut ep) = (false, None, None, 0);
    while ep < exts.len() {
        let et = read_u16(exts, &mut ep)?;
        let el = usize::from(read_u16(exts, &mut ep)?);
        let ed = exts
            .get(ep..ep + el)
            .ok_or_else(|| Tls13Error::Protocol("bad SH ext".to_owned()))?;
        ep += el;
        if seen_exts.contains(&et) {
            return Err(Tls13Error::Protocol(format!(
                "duplicate extension 0x{et:04x} in ServerHello"
            )));
        }
        seen_exts.push(et);
        match et {
            EXT_SUPPORTED_VERSIONS if ed == TLS_13_VERSION => {
                ok_v = true;
            }
            EXT_SUPPORTED_VERSIONS => {
                return Err(Tls13Error::Protocol(
                    "server selected non-TLS 1.3 version (downgrade refused)".to_owned(),
                ));
            }
            EXT_KEY_SHARE if is_hrr => {
                return Err(Tls13Error::Protocol(
                    "HelloRetryRequest key_share forbidden (CH1 exclusively sent X25519)"
                        .to_owned(),
                ));
            }
            EXT_KEY_SHARE => {
                if ed.len() == 36 && ed[0..2] == GROUP_X25519 && ed[2..4] == [0, 32] {
                    let mut raw = [0_u8; 32];
                    raw.copy_from_slice(&ed[4..36]);
                    pk = Some(X25519PublicKey(raw));
                } else {
                    return Err(Tls13Error::Protocol(
                        "server selected unsupported key_share group".to_owned(),
                    ));
                }
            }
            EXT_COOKIE if is_hrr => {
                if ed.len() < 3 {
                    return Err(Tls13Error::Protocol(
                        "empty or malformed HelloRetryRequest cookie".to_owned(),
                    ));
                }
                let clen = usize::from(u16::from_be_bytes([ed[0], ed[1]]));
                if clen == 0 || 2 + clen != ed.len() || clen > 4096 {
                    return Err(Tls13Error::Protocol(
                        "invalid HelloRetryRequest cookie length".to_owned(),
                    ));
                }
                cookie = Some(ed[2..].to_vec());
            }
            other => {
                return Err(Tls13Error::Protocol(format!(
                    "unsolicited extension 0x{other:04x} in {}",
                    if is_hrr {
                        "HelloRetryRequest"
                    } else {
                        "ServerHello"
                    }
                )));
            }
        }
    }
    if !ok_v {
        return Err(Tls13Error::Protocol(
            "server did not select TLS 1.3".to_owned(),
        ));
    }
    if is_hrr {
        if cookie.is_none() {
            return Err(Tls13Error::Protocol(
                "HelloRetryRequest lacked required cookie extension".to_owned(),
            ));
        }
        return Ok(ServerHelloOutcome::HelloRetryRequest {
            suite,
            session_id,
            cookie,
        });
    }
    let server_pk =
        pk.ok_or_else(|| Tls13Error::Protocol("missing server X25519 key_share".to_owned()))?;
    Ok(ServerHelloOutcome::ServerHello {
        suite,
        server_pk,
        session_id,
    })
}

fn parse_encrypted_extensions(
    body: &[u8],
    offered_alpn: &[&[u8]],
    sent_sni: bool,
) -> Result<Option<Vec<u8>>, Tls13Error> {
    let mut pos = 0;
    let ext_len = usize::from(read_u16(body, &mut pos)?);
    let exts = body
        .get(pos..pos + ext_len)
        .ok_or_else(|| Tls13Error::Protocol("truncated EncryptedExtensions".to_owned()))?;
    if pos + ext_len != body.len() {
        return Err(Tls13Error::Protocol(
            "trailing bytes in EncryptedExtensions".to_owned(),
        ));
    }
    let mut seen_exts: Vec<u16> = Vec::new();
    let mut selected_alpn = None;
    let mut ep = 0;
    while ep < exts.len() {
        let et = read_u16(exts, &mut ep)?;
        let el = usize::from(read_u16(exts, &mut ep)?);
        let ed = exts
            .get(ep..ep + el)
            .ok_or_else(|| Tls13Error::Protocol("truncated EE extension".to_owned()))?;
        ep += el;
        if seen_exts.contains(&et) {
            return Err(Tls13Error::Protocol(format!(
                "duplicate extension 0x{et:04x} in EncryptedExtensions"
            )));
        }
        seen_exts.push(et);
        match et {
            EXT_ALPN => {
                if offered_alpn.is_empty() {
                    return Err(Tls13Error::Protocol(
                        "server sent unsolicited ALPN extension".to_owned(),
                    ));
                }
                if ed.len() < 4 {
                    return Err(Tls13Error::Protocol(
                        "malformed ALPN extension in EncryptedExtensions".to_owned(),
                    ));
                }
                let list_len = usize::from(u16::from_be_bytes([ed[0], ed[1]]));
                let proto_len = usize::from(ed[2]);
                if list_len + 2 != ed.len() || proto_len == 0 || proto_len + 1 != list_len {
                    return Err(Tls13Error::Protocol(
                        "ALPN response must contain exactly one non-empty protocol".to_owned(),
                    ));
                }
                let proto = &ed[3..3 + proto_len];
                if !offered_alpn.contains(&proto) {
                    return Err(Tls13Error::Protocol(
                        "server selected unoffered ALPN protocol".to_owned(),
                    ));
                }
                selected_alpn = Some(proto.to_vec());
            }
            EXT_SERVER_NAME => {
                if !sent_sni {
                    return Err(Tls13Error::Protocol(
                        "server sent unsolicited server_name extension".to_owned(),
                    ));
                }
                if !ed.is_empty() {
                    return Err(Tls13Error::Protocol(
                        "non-empty server_name extension in EncryptedExtensions".to_owned(),
                    ));
                }
            }
            EXT_SUPPORTED_GROUPS => {
                if ed.len() < 2 {
                    return Err(Tls13Error::Protocol(
                        "malformed supported_groups extension in EncryptedExtensions".to_owned(),
                    ));
                }
                let list_len = usize::from(u16::from_be_bytes([ed[0], ed[1]]));
                if list_len < 2 || !list_len.is_multiple_of(2) || list_len + 2 != ed.len() {
                    return Err(Tls13Error::Protocol(
                        "invalid supported_groups extension in EncryptedExtensions".to_owned(),
                    ));
                }
            }
            other => {
                return Err(Tls13Error::Protocol(format!(
                    "unsolicited extension 0x{other:04x} in EncryptedExtensions"
                )));
            }
        }
    }
    Ok(selected_alpn)
}

#[cfg(test)]
pub(crate) fn parse_encrypted_extensions_for_test(
    body: &[u8],
    offered_alpn: &[&[u8]],
    sent_sni: bool,
) -> Result<Option<Vec<u8>>, Tls13Error> {
    parse_encrypted_extensions(body, offered_alpn, sent_sni)
}

#[cfg(test)]
pub(crate) fn parse_certificate_message_for_test(body: &[u8]) -> Result<Vec<Vec<u8>>, Tls13Error> {
    parse_certificate_message(body)
}

#[cfg(test)]
pub(crate) fn parse_client_hello_for_test(body: &[u8]) -> Result<(), Tls13Error> {
    parse_client_hello(body).map(|_| ())
}

fn build_certificate_message(chain: &[Vec<u8>]) -> Vec<u8> {
    let mut entries = Vec::new();
    for cert in chain {
        let len = cert.len() as u32;
        entries.extend_from_slice(&[
            ((len >> 16) & 0xff) as u8,
            ((len >> 8) & 0xff) as u8,
            (len & 0xff) as u8,
        ]);
        entries.extend_from_slice(cert);
        entries.extend_from_slice(&[0, 0]);
    }
    let ll = entries.len() as u32;
    let mut body = vec![
        0,
        ((ll >> 16) & 0xff) as u8,
        ((ll >> 8) & 0xff) as u8,
        (ll & 0xff) as u8,
    ];
    body.extend_from_slice(&entries);
    wrap_handshake(HS_CERTIFICATE, &body)
}

fn parse_certificate_message(body: &[u8]) -> Result<Vec<Vec<u8>>, Tls13Error> {
    if body.len() < 4 || body[0] != 0 {
        return Err(Tls13Error::Protocol("bad Certificate msg".to_owned()));
    }
    let ll = (usize::from(body[1]) << 16) | (usize::from(body[2]) << 8) | usize::from(body[3]);
    let list = body
        .get(4..4 + ll)
        .ok_or_else(|| Tls13Error::Protocol("truncated Certificate list".to_owned()))?;
    if 4 + ll != body.len() {
        return Err(Tls13Error::Protocol(
            "trailing bytes in Certificate message".to_owned(),
        ));
    }
    let (mut certs, mut pos) = (Vec::new(), 0);
    while pos < list.len() {
        if certs.len() >= MAX_CERT_CHAIN_LEN {
            return Err(Tls13Error::Protocol(
                "Certificate message exceeds maximum chain length".to_owned(),
            ));
        }
        if pos + 3 > list.len() {
            return Err(Tls13Error::Protocol("truncated cert entry".to_owned()));
        }
        let clen = (usize::from(list[pos]) << 16)
            | (usize::from(list[pos + 1]) << 8)
            | usize::from(list[pos + 2]);
        pos += 3;
        if clen == 0 {
            return Err(Tls13Error::Protocol(
                "empty certificate entry in Certificate message".to_owned(),
            ));
        }
        let cert = list
            .get(pos..pos + clen)
            .ok_or_else(|| Tls13Error::Protocol("truncated cert DER".to_owned()))?;
        pos += clen;
        let ext_len = usize::from(read_u16(list, &mut pos)?);
        if ext_len != 0 {
            return Err(Tls13Error::Protocol(
                "unsolicited CertificateEntry extensions in Certificate message".to_owned(),
            ));
        }
        certs.push(cert.to_vec());
    }
    Ok(certs)
}

fn parse_certificate_verify(body: &[u8]) -> Result<([u8; 2], &[u8]), Tls13Error> {
    if body.len() < 5 {
        return Err(Tls13Error::Certificate(X509Error {
            detail: "truncated TLS CertificateVerify message".to_owned(),
        }));
    }
    let scheme = [body[0], body[1]];
    let sig_len = usize::from(u16::from_be_bytes([body[2], body[3]]));
    if sig_len == 0 || sig_len > 512 || body.len() != 4 + sig_len {
        return Err(Tls13Error::Certificate(X509Error {
            detail: "invalid TLS CertificateVerify signature length".to_owned(),
        }));
    }
    Ok((scheme, &body[4..]))
}

fn read_u16(data: &[u8], pos: &mut usize) -> Result<u16, Tls13Error> {
    let s = data
        .get(*pos..*pos + 2)
        .ok_or_else(|| Tls13Error::Protocol("truncated TLS u16".to_owned()))?;
    *pos += 2;
    Ok(u16::from_be_bytes([s[0], s[1]]))
}

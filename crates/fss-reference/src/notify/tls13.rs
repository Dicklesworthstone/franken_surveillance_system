#![forbid(unsafe_code)]
//! First-party pure-Rust RFC 8446 TLS 1.3 client & loopback server transport
//! (`TLS_AES_128_GCM_SHA256`, `TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256`,
//! `x25519`, Ed25519 / ECDSA P-256 / ECDSA P-384 / RSA-PSS WebPKI verification,
//! single-round `HelloRetryRequest`, ALPN, post-handshake `NewSessionTicket` handling,
//! and `Zeroizing` key erasure).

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
use zeroize::Zeroizing;

use super::aes_gcm::{Aes128Gcm, Aes256Gcm};
use super::ed25519::Ed25519SigningKey;
use super::sha384::{
    Sha384Hasher, hkdf_sha384_expand, hkdf_sha384_extract, hmac_sha384, sha384,
};
use super::x509::{
    ERR_NOTIFY_TLS_CERT_001, TLS_SIG_ECDSA_SECP256R1_SHA256, TLS_SIG_ECDSA_SECP384R1_SHA384,
    TLS_SIG_ED25519, TLS_SIG_RSA_PKCS1_SHA256, TLS_SIG_RSA_PKCS1_SHA384, TLS_SIG_RSA_PKCS1_SHA512,
    TLS_SIG_RSA_PSS_RSAE_SHA256, TLS_SIG_RSA_PSS_RSAE_SHA384, TLS_SIG_RSA_PSS_RSAE_SHA512,
    TlsTrustPolicy, VerifiedPeerCert, X509Error, verify_certificate_chain,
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
/// Maximum buffered post-handshake `NewSessionTicket` bytes (32 KiB).
const MAX_POST_HANDSHAKE_BYTES: usize = 32 * 1024;
/// Maximum consecutive post-handshake `NewSessionTicket` records skipped in one read call.
const MAX_CONSECUTIVE_POST_HS_RECORDS: usize = 16;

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
                buf.bytes[..32].copy_from_slice(&hmac_sha256(key, data));
            }
            Self::Aes256GcmSha384 => {
                buf.bytes[..48].copy_from_slice(&hmac_sha384(key, data));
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
            CipherSuite::Aes256GcmSha384 => Self::Sha384(Box::new(Sha384Hasher::new())),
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
    read_buf: Zeroizing<Vec<u8>>,
    read_pos: usize,
    post_hs_buf: Vec<u8>,
    peer_cert: Option<VerifiedPeerCert>,
    negotiated_alpn: Option<Vec<u8>>,
    eof_received: bool,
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
        if server_name.len() > 253 {
            return Err(Tls13Error::Protocol("SNI hostname exceeds 253 bytes".to_owned()));
        }
        validate_alpn_list(alpn_protocols)?;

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

        let mut hs_buf = HandshakeReader::new();
        let sh1_msg = hs_buf.read_msg(&mut stream, None, HS_SERVER_HELLO)?;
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
        let negotiated_alpn = parse_encrypted_extensions(&ee_msg[4..], alpn_protocols)?;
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

        Ok(Self {
            inner: stream,
            cipher_suite: suite,
            send_cipher: TrafficCipher::from_secret(suite, &c_ap)?,
            recv_cipher: TrafficCipher::from_secret(suite, &s_ap)?,
            read_buf: Zeroizing::new(Vec::new()),
            read_pos: 0,
            post_hs_buf: Vec::new(),
            peer_cert: Some(verified_cert),
            negotiated_alpn,
            eof_received: false,
        })
    }

    /// Performs a full RFC 8446 TLS 1.3 server handshake (used for loopback E2E servers).
    pub fn accept_server(
        mut stream: S,
        cert_chain_der: &[Vec<u8>],
        leaf_signing_key: &Ed25519SigningKey,
        entropy: &mut dyn EntropySource,
    ) -> Result<Self, Tls13Error> {
        let suite = CipherSuite::ChaCha20Poly1305Sha256;
        let mut hs_buf = HandshakeReader::new();
        let ch_msg = hs_buf.read_msg(&mut stream, None, HS_CLIENT_HELLO)?;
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

        let ee_msg = wrap_handshake(HS_ENCRYPTED_EXTENSIONS, &[0x00, 0x00]);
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
            stream.write_all(&send_hs.encrypt_record(CONTENT_HANDSHAKE, msg)?)?;
        }
        stream.flush()?;

        let (c_ap, s_ap) = derive_app_secrets(suite, &hs_secret, &sf_hash)?;
        let cf_msg = hs_buf.read_msg(&mut stream, Some(&mut recv_hs), HS_FINISHED)?;
        let expected_cf = compute_finished_mac(suite, &c_hs, &sf_hash)?;
        if cf_msg.len() != 36 || !constant_time_eq(&cf_msg[4..36], expected_cf.as_slice()) {
            return Err(Tls13Error::Protocol(
                "client Finished MAC mismatch".to_owned(),
            ));
        }
        Ok(Self {
            inner: stream,
            cipher_suite: suite,
            send_cipher: TrafficCipher::from_secret(suite, &s_ap)?,
            recv_cipher: TrafficCipher::from_secret(suite, &c_ap)?,
            read_buf: Zeroizing::new(Vec::new()),
            read_pos: 0,
            post_hs_buf: Vec::new(),
            peer_cert: None,
            negotiated_alpn: None,
            eof_received: false,
        })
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

    /// Encrypts and writes all application bytes in RFC 8446 bounded fragments.
    pub fn write_application_data(&mut self, data: &[u8]) -> Result<(), Tls13Error> {
        for chunk in data.chunks(MAX_TLS_PLAINTEXT_LEN) {
            let record = self
                .send_cipher
                .encrypt_record(CONTENT_APPLICATION_DATA, chunk)?;
            self.inner.write_all(&record)?;
        }
        self.inner.flush()?;
        Ok(())
    }

    /// Reads decrypted application bytes into `buf`, returning `0` on clean `close_notify`.
    ///
    /// Gracefully skips bounded post-handshake `NewSessionTicket` (`0x04`) records sent by
    /// servers (such as OpenSSL, nginx, or Cloudflare) immediately after `Finished`.
    pub fn read_application_data(&mut self, buf: &mut [u8]) -> Result<usize, Tls13Error> {
        if buf.is_empty() {
            return Ok(0);
        }
        let mut skipped_post_hs = 0_usize;
        while self.read_pos >= self.read_buf.len() {
            if self.eof_received {
                return Ok(0);
            }
            self.read_buf.clear();
            self.read_pos = 0;
            let (outer, header, payload) = read_raw_record(&mut self.inner)?;
            if outer != CONTENT_APPLICATION_DATA {
                return Err(Tls13Error::Protocol(format!(
                    "unexpected record type {outer}"
                )));
            }
            let (inner_type, plain) = self.recv_cipher.decrypt_record(&header, &payload)?;
            match inner_type {
                CONTENT_APPLICATION_DATA => {
                    if !self.post_hs_buf.is_empty() {
                        return Err(Tls13Error::Protocol(
                            "interleaved application data during fragmented post-handshake message"
                                .to_owned(),
                        ));
                    }
                    self.read_buf.extend_from_slice(&plain);
                }
                CONTENT_ALERT if plain.len() == 2 && plain[0] == 1 && plain[1] == 0 => {
                    self.eof_received = true;
                    return Ok(0);
                }
                CONTENT_ALERT if plain.len() == 2 => {
                    return Err(Tls13Error::PeerAlert {
                        level: plain[0],
                        description: plain[1],
                    });
                }
                CONTENT_HANDSHAKE => {
                    skipped_post_hs += 1;
                    if skipped_post_hs > MAX_CONSECUTIVE_POST_HS_RECORDS {
                        return Err(Tls13Error::BudgetExceeded(
                            "too many consecutive post-handshake records",
                        ));
                    }
                    self.consume_post_handshake(&plain)?;
                }
                other => {
                    return Err(Tls13Error::Protocol(format!(
                        "unexpected inner type {other}"
                    )));
                }
            }
        }
        let take = (self.read_buf.len() - self.read_pos).min(buf.len());
        buf[..take].copy_from_slice(&self.read_buf[self.read_pos..self.read_pos + take]);
        self.read_pos += take;
        Ok(take)
    }

    fn consume_post_handshake(&mut self, bytes: &[u8]) -> Result<(), Tls13Error> {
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
            if msg_type != HS_NEW_SESSION_TICKET {
                return Err(Tls13Error::Protocol(format!(
                    "unsupported post-handshake message type {msg_type}"
                )));
            }
            let body_len = (usize::from(self.post_hs_buf[1]) << 16)
                | (usize::from(self.post_hs_buf[2]) << 8)
                | usize::from(self.post_hs_buf[3]);
            let total = 4 + body_len;
            if total > MAX_POST_HANDSHAKE_BYTES {
                return Err(Tls13Error::BudgetExceeded(
                    "NewSessionTicket exceeds 32 KiB bound",
                ));
            }
            if self.post_hs_buf.len() < total {
                break;
            }
            self.post_hs_buf.drain(..total);
        }
        Ok(())
    }

    /// Sends an encrypted TLS 1.3 `close_notify` alert and flushes the stream.
    pub fn close_notify(&mut self) -> Result<(), Tls13Error> {
        let rec = self
            .send_cipher
            .encrypt_record(CONTENT_ALERT, &[1_u8, 0_u8])?;
        self.inner.write_all(&rec)?;
        self.inner.flush()?;
        Ok(())
    }

    /// Borrows the underlying transport stream.
    #[must_use]
    pub const fn get_ref(&self) -> &S {
        &self.inner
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
        self.inner.flush()?;
        Ok(())
    }
}

struct HandshakeReader {
    buf: Vec<u8>,
}

impl HandshakeReader {
    const fn new() -> Self {
        Self { buf: Vec::new() }
    }

    const fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    fn read_msg<S: Read + Write>(
        &mut self,
        stream: &mut S,
        mut cipher: Option<&mut TrafficCipher>,
        expected_type: u8,
    ) -> Result<Vec<u8>, Tls13Error> {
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
                    let tail = self.buf.split_off(total);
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
            let (outer, header, payload) = read_raw_record(stream)?;
            if outer == CONTENT_CHANGE_CIPHER_SPEC {
                if payload != [0x01] {
                    return Err(Tls13Error::Protocol(
                        "invalid middlebox ChangeCipherSpec payload".to_owned(),
                    ));
                }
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
                let (t, p) = c.decrypt_record(&header, &payload)?;
                (t, p.to_vec())
            } else {
                (outer, payload)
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

fn read_raw_record<S: Read>(stream: &mut S) -> Result<(u8, [u8; 5], Vec<u8>), Tls13Error> {
    let mut header = [0_u8; 5];
    stream.read_exact(&mut header)?;
    let len = usize::from(u16::from_be_bytes([header[3], header[4]]));
    if len == 0 || len > MAX_TLS_CIPHERTEXT_LEN {
        return Err(Tls13Error::Protocol(format!(
            "invalid TLS record length {len}"
        )));
    }
    let mut payload = vec![0_u8; len];
    stream.read_exact(&mut payload)?;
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
    let mut pos = 34;
    let sid_len = usize::from(body[pos]);
    pos += 1;
    let sid = body
        .get(pos..pos + sid_len)
        .ok_or_else(|| Tls13Error::Protocol("bad sid".to_owned()))?
        .to_vec();
    pos += sid_len;
    let cs_len = usize::from(read_u16(body, &mut pos)?);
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
    pos += 1 + comp_len;
    let ext_len = usize::from(read_u16(body, &mut pos)?);
    let exts = body
        .get(pos..pos + ext_len)
        .ok_or_else(|| Tls13Error::Protocol("bad exts".to_owned()))?;
    let (mut has_tls13, mut pk, mut ep) = (false, None, 0);
    while ep < exts.len() {
        let et = read_u16(exts, &mut ep)?;
        let el = usize::from(read_u16(exts, &mut ep)?);
        let ed = exts
            .get(ep..ep + el)
            .ok_or_else(|| Tls13Error::Protocol("bad ext".to_owned()))?;
        ep += el;
        if et == EXT_SUPPORTED_VERSIONS && ed.len() >= 3 {
            has_tls13 = ed[1..].as_chunks::<2>().0.contains(&TLS_13_VERSION);
        } else if et == EXT_KEY_SHARE && ed.len() >= 2 {
            let mut kp = 2;
            while kp + 4 <= ed.len() {
                let grp = [ed[kp], ed[kp + 1]];
                let kl = usize::from(u16::from_be_bytes([ed[kp + 2], ed[kp + 3]]));
                kp += 4;
                if grp == GROUP_X25519 && kl == 32 && kp + 32 <= ed.len() {
                    let mut raw = [0_u8; 32];
                    raw.copy_from_slice(&ed[kp..kp + 32]);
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

    let (mut ok_v, mut pk, mut cookie, mut hrr_group, mut ep) = (false, None, None, None, 0);
    while ep < exts.len() {
        let et = read_u16(exts, &mut ep)?;
        let el = usize::from(read_u16(exts, &mut ep)?);
        let ed = exts
            .get(ep..ep + el)
            .ok_or_else(|| Tls13Error::Protocol("bad SH ext".to_owned()))?;
        ep += el;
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
                if ed.len() != 2 {
                    return Err(Tls13Error::Protocol(
                        "malformed HelloRetryRequest key_share extension".to_owned(),
                    ));
                }
                hrr_group = Some([ed[0], ed[1]]);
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
            _ => {}
        }
    }
    if !ok_v {
        return Err(Tls13Error::Protocol(
            "server did not select TLS 1.3".to_owned(),
        ));
    }
    if is_hrr {
        if let Some(grp) = hrr_group
            && grp != GROUP_X25519
        {
            return Err(Tls13Error::Protocol(format!(
                "HelloRetryRequest requested unsupported group 0x{:02x}{:02x}",
                grp[0], grp[1]
            )));
        }
        if cookie.is_none() && hrr_group.is_none() {
            return Err(Tls13Error::Protocol(
                "HelloRetryRequest lacked cookie and key_share change".to_owned(),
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
    let mut selected_alpn = None;
    let mut ep = 0;
    while ep < exts.len() {
        let et = read_u16(exts, &mut ep)?;
        let el = usize::from(read_u16(exts, &mut ep)?);
        let ed = exts
            .get(ep..ep + el)
            .ok_or_else(|| Tls13Error::Protocol("truncated EE extension".to_owned()))?;
        ep += el;
        if et == EXT_ALPN {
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
    }
    Ok(selected_alpn)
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
        if pos + 3 > list.len() {
            return Err(Tls13Error::Protocol("truncated cert entry".to_owned()));
        }
        let clen = (usize::from(list[pos]) << 16)
            | (usize::from(list[pos + 1]) << 8)
            | usize::from(list[pos + 2]);
        pos += 3;
        let cert = list
            .get(pos..pos + clen)
            .ok_or_else(|| Tls13Error::Protocol("truncated cert DER".to_owned()))?;
        pos += clen;
        let ext_len = usize::from(read_u16(list, &mut pos)?);
        if pos + ext_len > list.len() {
            return Err(Tls13Error::Protocol("truncated cert ext".to_owned()));
        }
        pos += ext_len;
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

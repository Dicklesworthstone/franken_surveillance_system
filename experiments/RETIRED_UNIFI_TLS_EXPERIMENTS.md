# Retirement of `experiments/unifi_tls_*` Rustls-Patching Crates (`RC-19`)

The seven excluded `experiments/unifi_tls_*` Cargo crates (`unifi_tls_05_server_lab`,
`unifi_tls_acceptor_lab`, `unifi_tls_async_lab`, `unifi_tls_owned_lab`, `unifi_tls_pure_lab`,
`unifi_tls_scoped_entropy_lab`, and `unifi_tls_v1_lab`) that explored patching external `rustls`
for scoped entropy were formally retired under `RC-19` (`fss-rc-bridge-epic-tzu2o.7`).

## Replacement

All six FSS TLS transports — `notify`, `s3`, `observer_net`, `rtsp` (`rtsps://`), `onvif`
(`https://`), and `unifi_direct` (`https://` / `rtsps://`) — now share the first-party,
`#![forbid(unsafe_code)]`, zero-external-TLS pure-Rust RFC 8446 TLS 1.3 + X.509 WebPKI transport
layer exposed via `fss_reference::net::tls13` (backed by `crates/fss-reference/src/notify/tls13.rs`
and `x509.rs`), with explicit `Cx`-scoped entropy, `asupersync::io::{AsyncRead, AsyncWrite}`
(`AsyncTls13Stream`), SPKI SHA-256 pinning, custom CA PEM support, OS root bundle loading, and
RFC 8446 post-handshake `KeyUpdate` rotation.

## Preserved Historical Records

The seven `Cargo.toml`, `Cargo.lock`, and `rustls-0.23.46-*.patch` files were removed and dropped
from the root `Cargo.toml` `[workspace] exclude` list. Historical laboratory `README.md` notes and
Python/JS oracle fixtures referenced by `docs/UNIFI_DIRECT_REFERENCE.md` and
`architecture/dep_records/DEP-TLS-001-rustls.md` remain archived in place for historical traceability.

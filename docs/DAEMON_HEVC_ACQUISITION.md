# HEVC acquisition in the supervised daemon

The daemon accepts `"adapter": "rtsp_hevc"` in its
`fss.site_manifest.v1` camera entries. This route connects the native RTSP/TCP
HEVC receiver and pure-Rust HEVC decoder to the daemon's normal camera ring,
perception input, source archive, retention, and reconnect lifecycle.

The existing `"rtsp"` adapter continues to select H.264. The explicit HEVC
spelling makes codec admission part of the manifest identity and avoids guessing
from a URL or silently changing the meaning of an existing deployment.

## Configuration

```json
{
  "schema": "fss.site_manifest.v1",
  "site_id": "site-example",
  "cameras": [
    {
      "sensor_id": "sensor:entry-hevc",
      "adapter": "rtsp_hevc",
      "endpoint": "rtsp://192.0.2.10:554/live",
      "secret_id": "secret:entry-hevc",
      "auth_realm": "camera-realm",
      "zone_id": "entry",
      "dimensions": [1920, 1080],
      "gop_frames": 8
    }
  ]
}
```

Use the camera's actual dimensions and exact Digest authentication realm. The
default realm is `fss` when `auth_realm` is omitted, matching the existing RTSP
route. `secret_id` resolves through the RTSP vault adapter family; credentials
remain outside the manifest and are borrowed only for the native Digest request.
Unauthenticated endpoints can omit both credential fields. Existing endpoint
credential rejection and vault provisioning requirements still apply.

The selected SDP media description must supply exactly one `sprop-vps`, one
`sprop-sps`, and one `sprop-pps`. The daemon validates the complete tuple with
both the packet configuration parser and native decoder before issuing SETUP.
On every connection the visible size after cropping must match the camera's
`dimensions`. A mismatch closes the connection before SETUP with
`frame_dimensions_mismatch`. The decoder output must match too. Correcting
the approved dimensions requires a drained restart. Reconnecting does not
update the manifest or grant access to a different mode.

The AVC adapter applies the same size check to SDP parameter sets. With
`allow_inband_sps_pps` enabled, an absent pair can defer that check until
the first assembled picture. The daemon checks each picture's SPS before
decoding it. Equal visible sizes alone cannot establish an unchanged crop
origin, firmware, calibration or device identity.

The admitted HEVC profile is Main, 8-bit, 4:2:0 within the native decoder's
existing syntax and resource limits. Main10 and unsupported coding tools are
refused explicitly.

This route uses RTSP interleaved RTP over TCP. The AVC-specific
`allow_inband_sps_pps` and `setup_companion_tracks` opt-ins are refused. In-band
HEVC configuration changes, ambiguous multiple parameter tuples, unsupported
profile expansion, UDP, audio, and companion-track SETUP are outside this lane.
The daemon does not retry a failed HEVC stream as AVC or another adapter.
A parameter-only prefix superseded by an AUD is also refused in this first lane.
Its parameters have not yet reached complete-group validation; dropping them and
decoding later slices with the old tuple would conceal a possible configuration
change. A metadata-only EOF tail may drain already proven pictures because no
later source picture can cross that boundary.

## Source ownership, ordering, and time

Each published `CameraFrame` owns its original reconstructed HEVC access unit in
Annex-B form, including the selected parameter tuple at the start and at random
access pictures. Its SHA-256 digest binds exactly those archived bytes. This is
encoded picture custody; it is not a claim to archive every raw RTP packet.

Native decoder output can arrive in display order. A bounded map joins each
decoded picture to the source access unit with the same decoder index, then
releases frames in original decode order. B-picture pixels cannot be attached to
the newest packet merely because they became available on the same poll. The
frame codec is `H265`, and the existing FSMC storage writer retains that codec,
original bytes, source digest, sequence, and keyframe/discontinuity flags.

The original 90 kHz RTP timestamp supplies media time. Signed modular extension
allows B-picture timestamps to move backwards and handles ordinary timestamp
wrap. The host receipt timestamp is retained separately. Neither timestamp is
promoted into a stronger physical capture-time claim. A half-cycle ambiguity or
backwards host receipt time closes the current generation.

At most 32 source pictures and 128 MiB of retained source/decoded data may wait
for the ordering join, with a 32 MiB source access-unit bound. Codec, packet,
session, and socket owners retain their own existing limits. Each daemon poll
performs at most 32 native connection steps before yielding.

## EOF, loss, and reconnect

A clean input close drains already accepted packet work, complete tail pictures,
and delayed decoder output before reporting the network disconnect. The decoder
must prove exactly one complete picture for every retained source group. An
end-of-input group alone does not certify complete source decoding.

Packet loss, an interrupted fragment or picture, a sender restart, a changed
parameter tuple, an intentionally skipped source picture, a native decode
refusal, or a resource-bound failure closes the source owner. Pending frames are
discarded when their source/pixel association cannot be established. No blank
frames, concealed pixels, synthetic detections, or replacement encoded pictures
are manufactured to bridge the gap.
A standalone end-of-sequence/end-of-bitstream marker also requires a fresh
generation. In particular, an EOS after an access-unit delimiter cannot be
silently dropped while later predictive pictures reuse the old references.

The existing supervisor reconnects with a fresh stream generation and fresh
native decoder state. The first frame of a generation after the initial
generation carries `discontinuity_before`; old predictive references and delayed
output cannot cross that boundary.

## Regression contracts and qualification boundary

```sh
cargo +nightly-2026-08-31 test --locked -p fss-daemon --lib sensor_network::hevc_decode::tests
cargo +nightly-2026-08-31 test --locked -p fss-daemon --lib sensor_network::hevc_network::tests
```

The decoder contracts compare real B-picture output against the checked-in
independent I420 oracle and bind source bytes, timestamps, and decode indices.
They also cover timestamp wrap/ambiguity, unsupported Main10, changed
configuration, and incomplete source pictures.

The network contracts use a loopback RTSP server and real HEVC fixtures to cover
DESCRIBE/SETUP/PLAY, packet reconstruction, native RGB output, EOF drain, explicit
source refusal, generation discontinuity, and exact H265 media bytes recovered
from the daemon's durable storage after restart. Manifest parsing, distinct
manifest commitments, and RTSP vault-family routing have direct assertions.
An actual SHA-256 Digest exchange checks challenge-driven credentials, a fresh
request correlation, and rejection of an unexpected realm before credentials
are sent to it.
The sequence-termination contract sends a picture, AUD, standalone EOS, and later
predictive pictures through the real socket path and requires explicit refusal.

These contracts define local implementation coverage. They do not establish
physical camera compatibility, fleet qualification, a production uptime window,
or acceptance of every legal HEVC stream. Those claims require their own actual
device and operational evidence.

## Validation status — 2026-11-28

The exact production `hevc_decode.rs` module compiled with the actual `fss-core`,
`fss-packet` and `fss-codec-h265` crates. A scratch harness supplied module layout
only, with no mocks or replacement implementation. All three decoder tests passed:

- `reordered_hevc_keeps_each_original_access_unit_with_its_exact_pixels_and_clock`
- `hevc_clock_wrap_and_ambiguous_epoch_preserve_or_refuse_generation`
- `hevc_refuses_changed_configuration_truncated_picture_and_unsupported_profile`

The same three tests were rerun successfully after synchronizing the committed
source. This proves the tested decoder/source association and refusal behavior.
The other five authored test functions require the full daemon: loopback RTSP,
Digest credentials, durable storage reopen, manifest routing and standalone EOS
refusal. They have not executed. The metadata-retirement case is included in the
network refusal test.

Full native builds were blocked by repeated shared-host memory/disk exhaustion and
executor resets. Source reviews checked routing, original-source/pixel association,
generation boundaries and bounded ownership. Most changed Rust source was parsed
by the pinned formatter before the last outage; the final metadata-retirement
test addition still needs the normal formatting/build check. The two sequence
boundary regressions above address concrete findings from independent review.
Passing decoder components do not qualify daemon integration, live cameras or a
release.

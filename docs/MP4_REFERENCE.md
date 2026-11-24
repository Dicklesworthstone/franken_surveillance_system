# Source-linked fragmented MP4 reference

FSS-115 / WP-060: `fss-container` adds a native safe-Rust, single-track AVC
fragmented MP4 derivative. This is reference source, not a qualified media
service, general MP4 implementation, H.264 decoder, or CMAF compliance claim.
It depends only on the first-party `fss-packet` interface.

## Remux without transcoding

`AvcMuxer` consumes borrowed `AvcPictureGroup`s from the packet/AVC receiver.
It emits an immutable initialization segment (`ftyp` + `moov`) and `moof` +
`mdat` fragments. The track uses `avc1`, exact out-of-band SPS/PPS and four-byte
NAL lengths. All admitted NAL bodies remain byte-identical. In-band parameter
sets move to `avcC`; every such move has an explicit mapping into the exact
initialization bytes. Other mappings preserve original RTP spans, including
synthesized FU-header provenance. MP4 bytes alone do not replace the source
custody graph, boundary classifications or companion mapping receipts.

This first subset admits progressive Baseline/Main/High 8-bit 4:2:0 groups.
Each fragment must start with an observed IDR. Non-IDR intra pictures do not
qualify. Unverified EOF tails, missing initial macroblocks, declared
input discontinuities, mixed owner epochs and changed exact parameters fail
closed. These gates do not prove that entropy-coded pictures are complete or
decodable; original assembly evidence remains visible in the sample receipts.

## Explicit time and transactional state

The caller supplies positive track time scale, decode times, durations and
signed composition offsets. The writer never guesses decode time from RTP
sampling timestamps, arrival time, VUI, frame numbers or a nominal frame rate.
`tfdt` is version one; `trun` carries signed version-one composition offsets.
Presentation/decode arithmetic is checked. Decode times must be contiguous
inside a fragment; gaps between independent IDR-led fragments are explicit
receipt intervals, never filled with fabricated frames.

Sample, NAL, source-span, initialization and fragment-byte bounds are checked
before copying media. Bounded allocations are fallible. Refusals leave fragment
sequence, previous end time and source cursor unchanged; input pictures remain
owned by the caller. Source overlap/replay is rejected even under new timestamps.
Sequence numbers do not wrap to zero. This synchronous bounded component has
no retained media queue, worker, file, socket or implicit publication authority.

## CMAF segment framing and deterministic stream assembly (FSS-115)

`fss-container::cmaf` adds bounded ISO/IEC 23000-19 CMAF (`styp` + `moof` + `mdat`)
media-segment framing over immutable `AvcFragment` (`avc1`) and `HevcFragment` (`hev1`)
outputs without altering the underlying `AvcMuxer` / `HevcMuxer` fragment bytes:

- `CmafSegment::from_avc_fragment` and `CmafSegment::from_hevc_fragment` emit a
  deterministic `styp` box (`major_brand = cmf2`, `minor_version = 0`, compatible brands
  `cmfc`, `iso6`, `msdh`, and `avc1` or `hev1`), bounded by `Mp4Limits` and
  `MAX_CMAF_STYP_BYTES` (64 bytes).
- `CmafSegmentReceipt` commits segment profile, sequence, byte lengths, sample count,
  first decode time, duration, optional explicit `timeline_gap`, payload SHA-256, and
  canonical domain-separated receipt digest (`fss.cmaf_segment_receipt.v1`, registered as
  `SCHEMA-DOMAIN-CMAF-SEGMENT-RECEIPT-001`).
- `CmafStreamAssembler` builds a bounded byte stream (`ftyp` + `moov` + ordered
  `styp`/`moof`/`mdat` segments) transactionally: profile drift, duplicate/rewound
  sequence numbers, decode-time rewind, and segment/byte ceilings refuse without
  mutating stream bytes or receipts.
- `demux::AvcMp4` admits CMAF brands (`cmfc`, `cmf2`, `cmfs`, `msdh`, `msix`, `hev1`,
  `hvc1`), validates every `styp` box layout fail-closed, refuses trailing orphan `styp`
  boxes in strict mode, and trims trailing orphan `styp` / `moof` crash tails in
  `parse_recovering_tail` so `truncated_tail()` points to the start of the incomplete
  CMAF segment.

## Reproduction and limits of evidence

```sh
cargo test --locked --offline -p fss-container --lib --test fmp4_cmaf_roundtrip_contract --test avc_mux_contract --test hevc_remux_contract --test demux_malformed_gauntlet
bash scripts/e2e/run.sh scripts/e2e/fss_115_fmp4_cmaf.sh
python3 scripts/check_mp4_fixtures.py
bash scripts/qualify.sh --lane rust
```

The Rust contracts compare initialization/header bytes against an independent
Python layout oracle, verify every emitted NAL/source range and CMAF `styp` +
`moof` + `mdat` round-trip back through `demux::AvcMp4` and Annex-B extraction
for AVC Baseline, AVC High (B-pictures with signed composition offsets), and
HEVC Main8 with explicit timeline gaps, exercise byte-level power-loss recovery,
cooperative cancellation checkpoints, transactional refusals, and survive the
36,000-mutant malformed-media gauntlet (`18,000` MP4 + `18,000` MKV mutants).
The laboratory script (`scripts/check_mp4_fixtures.py`) remuxes the two synthetic
AVC bitstreams, checks golden bytes, and compares decoded frame hashes with the
originals using FFmpeg. Normal runs do not rewrite goldens; `--regenerate` is an
explicit laboratory maintenance action.

Verified locally / via remote `rch` Rust build workers (`nightly-2026-08-31`):
- `fss-container` unit & contract suite: `152` lib tests, `12` `avc_mux_contract`,
  `11` `hevc_remux_contract`, `6` `fmp4_cmaf_roundtrip_contract`, and `2`
  `demux_malformed_gauntlet` (36,000 mutants) passing;
- `scripts/check_mp4_fixtures.py`: passing against FFmpeg 8.0.1 (`baseline` 4 frames,
  `high_cropped` 6 frames, byte-identical golden init/prefix and frame MD5 parity).
This does **not** claim full ISO/IEC 23000-19 CMAF player certification, audio/subtitle
muxing, encryption (`cenc`/`cbcs`), live media service qualification, or complete
workspace `scripts/qualify.sh` sign-off.

One timestamp divergence is deliberately retained: FFmpeg 7.1's MOV demuxer
adds `-min(CTS, 0)` to presentation times when composition offsets are negative.
For the High/B-picture fixture that is 3,600 ticks (40 ms at 90 kHz). Raw `trun`
offsets match caller timing exactly; the oracle's normalized PTS are recorded
separately. No wire timestamp is changed to hide that behavior. Cross-player
absolute timing qualification remains open. The primary implementation reference
is FFmpeg 7.1 `libavformat/mov.c`, `mov_update_dts_shift` / `mov_read_trun`.

The format layout follows the W3C ISO BMFF byte-stream requirements for init,
movie-fragment-relative addressing, `tfdt`, and complete sample byte ranges:
https://w3c.github.io/mse-byte-stream-format-isobmff/ . Foreign encoders/decoders
remain laboratory tools, not production dependencies or runtime fallbacks.

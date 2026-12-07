#![forbid(unsafe_code)]
//! Native source replay must keep the boundary observed before timing lookahead.

use super::*;
use crate::rtsp::recording::hevc::verify_hevc_recording;
use fss_core::{SensorId, StreamId};
use fss_packet::hevc::{
    HevcAssembler, HevcAssemblyLimits, HevcAssemblyStep, HevcConfigurationLimits,
};
use fss_packet::{H265Depacketizer, H265Limits};

type Error = Box<dyn std::error::Error>;
type Test = std::result::Result<(), Error>;
const KEY: StreamKey = StreamKey {
    ingress: 1,
    generation: 1,
    ssrc: 7,
};
const PT: u8 = 98;
const FIXTURE: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../tests/fixtures/media/hevc/remux_main8.nals.hex"
));

struct Fixture {
    nals: Vec<Vec<u8>>,
    packets: Vec<Vec<u8>>,
}
impl Fixture {
    fn new() -> std::result::Result<Self, Error> {
        let nals: Vec<Vec<u8>> = FIXTURE
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(|line| {
                (0..line.len())
                    .step_by(2)
                    .map(|at| u8::from_str_radix(&line[at..at + 2], 16))
                    .collect::<std::result::Result<Vec<_>, _>>()
            })
            .collect::<std::result::Result<_, _>>()?;
        let timestamps = [0, 0, 0, 0, 18_000, 36_000, 36_000, 36_000, 36_000, 54_000];
        let packets = nals
            .iter()
            .zip(timestamps)
            .enumerate()
            .map(|(index, (nal, timestamp))| packet(index as u16 + 1, timestamp, nal))
            .collect();
        Ok(Self { nals, packets })
    }

    fn collector(&self) -> std::result::Result<HevcRecordingCollector, Error> {
        Ok(HevcRecordingCollector::new(
            RecordingScope {
                sensor: SensorId::parse("sensor-hevc-witness")?,
                stream: StreamId::parse("stream-hevc-witness")?,
                generation: KEY.generation,
                anchor: ContentDigest::sha256(b"owner-anchor"),
                receive_clock: ContentDigest::sha256(b"receive-clock"),
            },
            KEY,
            PT,
            HevcConfiguration::parse(
                &self.nals[0],
                &self.nals[1],
                &self.nals[2],
                HevcConfigurationLimits::default(),
            )?,
            90_000,
            CollectorLimits::default(),
        )?)
    }

    fn push(&self, collector: &mut HevcRecordingCollector, start: usize, end: usize) -> Test {
        for (index, bytes) in self.packets.iter().enumerate().take(end).skip(start) {
            let sequence = index as u64 + 1;
            collector.push_source(
                KEY,
                RecordingPacket {
                    sequence,
                    received_ns: 100 + sequence,
                    bytes,
                },
                0,
            )?;
        }
        Ok(())
    }

    fn pictures(&self) -> std::result::Result<Vec<(u64, HevcPictureGroup)>, Error> {
        let mut dep = H265Depacketizer::new(KEY, PT, 0, H265Limits::default())?;
        let mut assembler = HevcAssembler::new(KEY, HevcAssemblyLimits::default())?;
        let mut pictures = Vec::new();
        for (index, bytes) in self.packets.iter().enumerate() {
            let sequence = index as u64 + 1;
            let output = dep.push(
                KEY,
                sequence,
                RtpPacket::parse(bytes, PacketLimits::default())?,
                0,
            )?;
            assert!(!output.gap_before);
            assert!(output.discarded.is_none());
            for nal in output.nals {
                match assembler.push(nal, 0) {
                    HevcAssemblyStep::Accepted(output) => {
                        assert!(output.retired.is_none());
                        assert!(output.standalone.is_none());
                        if let Some(picture) = output.picture {
                            pictures.push((sequence, picture));
                        }
                    }
                    HevcAssemblyStep::Refused(refusal) => return Err(refusal.reason.into()),
                }
            }
        }
        assert!(dep.finish().is_none());
        Ok(pictures)
    }
}

fn packet(sequence: u16, timestamp: u32, payload: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0x80, PT];
    bytes.extend_from_slice(&sequence.to_be_bytes());
    bytes.extend_from_slice(&timestamp.to_be_bytes());
    bytes.extend_from_slice(&KEY.ssrc.to_be_bytes());
    bytes.extend_from_slice(payload);
    bytes
}
fn timing(index: u64) -> HevcRecordingTiming {
    HevcRecordingTiming {
        decode_time: index * 18_000,
        duration: 18_000,
        composition_offset: 0,
    }
}

#[test]
fn delayed_timing_preserves_the_original_replay_verified_boundary() -> Test {
    let fixture = Fixture::new()?;
    let pictures = fixture.pictures()?;
    let (first_boundary, first) = &pictures[0];
    let next_boundary = pictures[1].0;
    assert!(next_boundary > *first_boundary);
    let mut immediate = fixture.collector()?;
    let mut delayed = fixture.collector()?;
    assert!(delayed.is_pristine());
    assert_eq!(delayed.picture_witness_sequence(), Err(E::MissingSource));
    fixture.push(&mut immediate, 0, *first_boundary as usize)?;
    fixture.push(&mut delayed, 0, *first_boundary as usize)?;
    let witness = delayed.picture_witness_sequence()?;
    assert_eq!(witness, *first_boundary);
    immediate.push_picture(first, timing(0), 0)?;
    assert!(immediate.seal(0)?.window_ready);
    let expected = immediate.take_ready().ok_or("missing immediate root")?;

    fixture.push(
        &mut delayed,
        *first_boundary as usize,
        next_boundary as usize,
    )?;
    assert_eq!(delayed.picture_witness_sequence()?, next_boundary);
    delayed.push_picture_with_witness(first, timing(0), witness, 0)?;
    assert!(delayed.seal(0)?.window_ready);
    let actual = delayed.take_ready().ok_or("missing delayed root")?;
    assert_eq!(actual.manifest(), expected.manifest());
    assert_eq!(actual.summary().samples, 1);
    assert_eq!(
        actual.packets()?.last().ok_or("boundary packet")?.sequence,
        witness
    );
    verify_hevc_recording(actual.manifest(), actual.objects(), &delayed.scope)?;
    assert!(!delayed.is_pristine());
    let retirement = delayed.cancel();
    assert_eq!(
        retirement
            .sources
            .last()
            .ok_or("lookahead source")?
            .sequence(),
        next_boundary
    );
    assert!(
        !delayed.is_pristine(),
        "draining cannot erase historical input"
    );

    // The old immediate-admission API does not silently accept extra complete
    // pictures in its source prefix. Only the frozen cursor permits delayed timing.
    let mut unfrozen = fixture.collector()?;
    fixture.push(&mut unfrozen, 0, next_boundary as usize)?;
    unfrozen.push_picture(first, timing(0), 0)?;
    assert!(matches!(unfrozen.seal(0), Err(E::Recording(_))));
    assert!(!unfrozen.has_ready());
    Ok(())
}

#[test]
fn absent_and_premature_boundary_cursors_refuse_without_consuming_the_picture() -> Test {
    let fixture = Fixture::new()?;
    let pictures = fixture.pictures()?;
    let (boundary, first) = &pictures[0];
    let mut collector = fixture.collector()?;
    fixture.push(&mut collector, 0, pictures[1].0 as usize)?;
    let packets = collector.retained_packets();
    let bytes = collector.retained_source_bytes();
    for (witness, error) in [(1, E::SourceOrder), (pictures[1].0 + 1, E::MissingSource)] {
        assert_eq!(
            collector
                .push_picture_with_witness(first, timing(0), witness, 1)
                .err(),
            Some(error)
        );
        assert_eq!(collector.retained_samples(), 0);
        assert_eq!(collector.retained_packets(), packets);
        assert_eq!(collector.retained_source_bytes(), bytes);
        assert_eq!(collector.last_ns, 0);
    }
    collector.push_picture_with_witness(first, timing(0), *boundary, 1)?;
    assert!(collector.seal(1)?.window_ready);
    let window = collector
        .take_ready()
        .ok_or("corrected cursor did not seal")?;
    verify_hevc_recording(window.manifest(), window.objects(), &collector.scope)?;
    Ok(())
}

#[test]
fn frozen_witness_never_splits_a_packet_that_closes_an_extra_picture() -> Test {
    let mut fixture = Fixture::new()?;
    let aggregate = |nals: &[Vec<u8>]| {
        let mut payload = vec![0x60, 1];
        for nal in nals {
            payload.extend_from_slice(&(nal.len() as u16).to_be_bytes());
            payload.extend_from_slice(nal);
        }
        payload
    };
    let mut end = fixture.nals[5..9].to_vec();
    end.push(vec![0x48, 1, 0x80]);
    fixture.packets = vec![
        packet(1, 0, &aggregate(&fixture.nals[..4])),
        packet(2, 18_000, &fixture.nals[4]),
        packet(3, 36_000, &aggregate(&end)),
    ];
    let pictures = fixture.pictures()?;
    assert_eq!(pictures.len(), 3);
    assert_eq!((pictures[1].0, pictures[2].0), (3, 3));
    let mut collector = fixture.collector()?;
    fixture.push(&mut collector, 0, 3)?;
    for (index, (witness, picture)) in pictures.iter().take(2).enumerate() {
        collector.push_picture_with_witness(picture, timing(index as u64), *witness, 0)?;
    }
    assert!(matches!(collector.seal(0), Err(E::Recording(_))));
    assert_eq!(collector.retained_samples(), 2);
    assert!(!collector.has_ready());
    let retained = collector.cancel();
    assert_eq!(retained.sources.len(), 3);
    assert_eq!(retained.pictures.len(), 2);
    Ok(())
}

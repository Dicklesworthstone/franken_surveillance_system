#![forbid(unsafe_code)]
//! Real loopback BYE retirement through native automatic supervision.

use super::*;
use crate::rtsp::avc_client::AvcClientPoll;
use crate::rtsp::client::{ClientProgress, ClientState};
use crate::rtsp::live_avc::tests::{Authority, credentials, description, response, scope};
use crate::rtsp::tcp::TcpWriteStep;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::time::Duration;

type Test<T = ()> = Result<T, Box<dyn std::error::Error>>;

// Conventional compound RTCP: RR, matching SDES CNAME, then an exact source BYE.
pub(super) fn compound_goodbye() -> Vec<u8> {
    vec![
        0x80, 201, 0, 1, 0, 0, 0, 7, 0x81, 202, 0, 2, 0, 0, 0, 7, 1, 1, b'x', 0, 0x81, 203, 0, 1,
        0, 0, 0, 7,
    ]
}

struct Fixture {
    owner: SupervisedAvcConnection,
    listener: TcpListener,
    peer: TcpStream,
    authority: Authority,
}

impl Fixture {
    fn playing(chunk: usize) -> Test<Self> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let (mut config, authority) = scope(listener.local_addr()?)?;
        config.transport.chunk_bytes = chunk;
        let policy = ReconnectPolicy {
            max_attempts: 3,
            initial_backoff_ns: 10,
            max_backoff_ns: 100,
            deadline_ns: config.deadline_ns,
            max_steps: 100_000,
        };
        let mut owner = SupervisedAvcConnection::new(config.binding.clone(), policy, 0)?;
        owner.connect(config, 0, &authority)?;
        let (peer, _) = listener.accept()?;
        peer.set_read_timeout(Some(Duration::from_secs(2)))?;
        peer.set_write_timeout(Some(Duration::from_secs(2)))?;
        peer.set_nodelay(true)?;
        let mut fixture = Self {
            owner,
            listener,
            peer,
            authority,
        };
        let cseq = fixture.command(0, ClientCommand::Describe)?;
        fixture.reply(
            &response(cseq, "Content-Type: application/sdp\r\n", description()),
            1,
            ClientState::Described,
        )?;
        let cseq = fixture.command(2, ClientCommand::Setup)?;
        fixture.reply(
            &response(cseq, "Session: bye-fixture;timeout=60\r\nTransport: RTP/AVP/TCP;unicast;interleaved=0-1;ssrc=7\r\n", ""),
            3, ClientState::Ready,
        )?;
        let cseq = fixture.command(4, ClientCommand::Play)?;
        fixture.reply(
            &response(cseq, "Session: bye-fixture\r\n", ""),
            5,
            ClientState::Playing,
        )?;
        Ok(fixture)
    }

    fn poll(&mut self, now: u64, readable: bool, writable: bool) -> Test<SupervisedAvcStep> {
        Ok(self.owner.poll(
            SocketReadiness { readable, writable },
            &credentials()?,
            [0; 16],
            now,
            &self.authority,
        )?)
    }

    fn command(&mut self, now: u64, expected: ClientCommand) -> Test<u32> {
        let SupervisedAvcStep::Connection {
            output: AutomaticAvcStep::Queued(queued),
            ..
        } = self.poll(now, false, false)?
        else {
            return Err("automatic AVC did not queue a request".into());
        };
        assert_eq!(queued.command, expected);
        for _ in 0..32_768 {
            if let SupervisedAvcStep::Connection {
                output:
                    AutomaticAvcStep::Live(LiveAvcStep::Write(TcpWriteStep::Sent { cseq, bytes })),
                ..
            } = self.poll(now, false, true)?
            {
                assert_eq!((cseq, bytes), (queued.cseq, queued.bytes));
                let mut request = vec![0; bytes];
                self.peer.read_exact(&mut request)?;
                return Ok(cseq);
            }
        }
        Err("bounded AVC request did not finish".into())
    }

    fn reply(&mut self, wire: &[u8], now: u64, expected: ClientState) -> Test {
        self.peer.write_all(wire)?;
        let mut original = Vec::new();
        for _ in 0..32_768 {
            match self.poll(now, true, false)? {
                SupervisedAvcStep::Connection {
                    output: AutomaticAvcStep::Live(LiveAvcStep::Wire(chunk)),
                    ..
                } => original.extend_from_slice(chunk.expose()),
                SupervisedAvcStep::Connection {
                    output:
                        AutomaticAvcStep::Live(LiveAvcStep::Protocol {
                            event: DigestAvcPoll::Client { event, .. },
                            transport: None,
                        }),
                    ..
                } if matches!(*event, AvcClientPoll::Control(ClientProgress::Accepted(state))
                    if state == expected) =>
                {
                    assert_eq!(original, wire);
                    return Ok(());
                }
                _ => std::thread::yield_now(),
            }
        }
        Err("bounded AVC response did not finish".into())
    }
}

#[test]
fn supervised_avc_bye_stops_without_reclassifying_other_faults_or_reconnecting() -> Test {
    for chunk in [1, 17, 4096] {
        for (channel, expected) in [
            (1, ReconnectStop::SourceEnded),
            (2, ReconnectStop::PermanentFailure),
        ] {
            let mut fixture = Fixture::playing(chunk)?;
            let reserved = fixture.owner.resource_budget();
            let payload = compound_goodbye();
            let mut wire = vec![b'$', channel];
            wire.extend_from_slice(&u16::try_from(payload.len())?.to_be_bytes());
            wire.extend_from_slice(&payload);
            fixture.peer.write_all(&wire)?;
            let mut original = Vec::new();
            let mut terminal = None;
            for _ in 0..32_768 {
                match fixture.poll(6, true, false)? {
                    SupervisedAvcStep::Connection {
                        output: AutomaticAvcStep::Live(LiveAvcStep::Wire(chunk)),
                        ..
                    } => original.extend_from_slice(chunk.expose()),
                    SupervisedAvcStep::Connection {
                        output:
                            AutomaticAvcStep::Live(LiveAvcStep::Protocol {
                                event: DigestAvcPoll::Client { event, .. },
                                transport: Some(transport),
                            }),
                        ..
                    } => {
                        terminal = Some((event, transport));
                        break;
                    }
                    _ => std::thread::yield_now(),
                }
            }
            let (event, transport) = terminal.ok_or("source retirement was not transferred")?;
            let AvcClientPoll::Fault { reason, source, .. } = *event else {
                return Err("BYE or wrong-channel input did not retain its fault".into());
            };
            assert_eq!(
                reason,
                AvcClientError::Session(if channel == 1 {
                    ClientError::SourceEnded
                } else {
                    ClientError::MediaNotAdmitted
                })
            );
            assert_eq!(
                source.ok_or("terminal RTCP source was lost")?.payload(),
                payload
            );
            assert_eq!(original, wire);
            assert!(!transport.totals.peer_eof);
            assert_eq!(fixture.owner.status(), ReconnectStatus::Stopped(expected));
            assert_eq!(fixture.owner.resource_budget(), reserved);
            assert!(
                fixture
                    .owner
                    .acknowledge_retirement(7, &fixture.authority)
                    .is_err()
            );
            assert!(fixture.owner.cancel().is_none());
            assert_eq!(fixture.owner.status(), ReconnectStatus::Stopped(expected));
            assert_eq!(fixture.owner.next_wake_ns(), None);
            fixture.listener.set_nonblocking(true)?;
            assert_eq!(
                fixture
                    .listener
                    .accept()
                    .err()
                    .ok_or("unexpected retry socket")?
                    .kind(),
                ErrorKind::WouldBlock,
            );
        }
    }
    Ok(())
}

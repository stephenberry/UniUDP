use std::net::{Ipv6Addr, SocketAddrV6};

use super::common::*;
use uniudp::sender::{FanoutRequest, SendFailure};

fn receive_complete(socket: &mut UdpSocket, key: MessageKey) -> Vec<u8> {
    let report = Receiver::new()
        .receive_message(
            socket,
            receive_options! {
                key: Some(key),
                inactivity_timeout: Duration::from_millis(200),
                overall_timeout: Duration::from_secs(5),
                ..ReceiveOptions::default()
            },
        )
        .expect("receive fan-out message");
    assert!(report.is_complete(), "fan-out message should arrive whole");
    report.try_materialize_complete().expect("complete payload")
}

fn unreachable_ipv6(port: u16) -> SocketAddr {
    // An IPv4 socket cannot send to an IPv6 address, so this fails at once.
    SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, port, 0, 0))
}

fn fec_options() -> SendOptions {
    SendOptions::new()
        .with_chunk_size(256)
        .with_redundancy(2)
        .with_fec_mode(FecMode::ReedSolomon {
            data_shards: 4,
            parity_shards: 2,
        })
}

#[test]
fn fanout_delivers_one_key_to_every_destination() {
    let sender_socket = bind_local();
    let mut receiver_a = bind_local();
    let mut receiver_b = bind_local();
    let destinations = [
        receiver_a.local_addr().unwrap(),
        receiver_b.local_addr().unwrap(),
    ];
    let payload: Vec<u8> = (0..1500).map(|i| (i % 251) as u8).collect();
    let sender = Sender::new();

    let key = sender
        .send_fanout_with_socket(
            &sender_socket,
            FanoutRequest::new(&destinations, &payload).with_options(fec_options()),
        )
        .expect("fan-out send");

    assert_eq!(receive_complete(&mut receiver_a, key), payload);
    assert_eq!(receive_complete(&mut receiver_b, key), payload);

    let next = sender.reserve_message_key().unwrap();
    assert_eq!(
        next.message_id,
        key.message_id + 1,
        "a fan-out send reserves exactly one message_id"
    );
}

#[test]
fn fanout_with_scratch_reuses_buffers_across_sends() {
    let sender_socket = bind_local();
    let mut receiver_a = bind_local();
    let mut receiver_b = bind_local();
    let destinations = [
        receiver_a.local_addr().unwrap(),
        receiver_b.local_addr().unwrap(),
    ];
    let sender = Sender::new();
    let mut scratch = SendScratch::new();

    for payload in [&b"first message"[..], &b"second, longer message"[..]] {
        let key = sender
            .send_fanout_with_socket_with_scratch(
                &sender_socket,
                FanoutRequest::new(&destinations, payload).with_options(fec_options()),
                &mut scratch,
            )
            .expect("fan-out send");
        assert_eq!(receive_complete(&mut receiver_a, key), payload);
        assert_eq!(receive_complete(&mut receiver_b, key), payload);
    }
}

#[test]
fn fanout_drops_failed_destination_and_delivers_to_the_rest() {
    let sender_socket = bind_local();
    let mut receiver = bind_local();
    let failing = unreachable_ipv6(9);
    let destinations = [failing, receiver.local_addr().unwrap()];
    let payload: Vec<u8> = (0..1500).map(|i| (i % 253) as u8).collect();

    let failure = Sender::new()
        .send_fanout_with_socket(
            &sender_socket,
            FanoutRequest::new(&destinations, &payload).with_options(fec_options()),
        )
        .expect_err("one destination cannot be reached");

    assert!(matches!(failure, SendFailure::Fanout(_)));
    let key = failure.key().expect("fan-out failure carries the key");
    let failures = failure.destination_failures();
    assert_eq!(failures.len(), 1);
    assert_eq!(failures[0].destination(), failing);
    assert_eq!(failures[0].packets_sent(), 0);
    assert!(matches!(failures[0].error(), UniUdpError::Io(_)));
    assert!(
        failure.packets_sent() > 0,
        "the reachable destination got packets"
    );

    assert_eq!(receive_complete(&mut receiver, key), payload);
}

#[test]
fn fanout_reports_every_destination_when_all_fail() {
    let sender_socket = bind_local();
    let destinations = [unreachable_ipv6(9), unreachable_ipv6(10)];

    let failure = Sender::new()
        .send_fanout_with_socket(
            &sender_socket,
            FanoutRequest::new(&destinations, b"payload"),
        )
        .expect_err("no destination can be reached");

    let failed: Vec<SocketAddr> = failure
        .destination_failures()
        .iter()
        .map(|failure| failure.destination())
        .collect();
    assert_eq!(failed, destinations);
    assert_eq!(failure.packets_sent(), 0);
    assert!(matches!(failure.into_error(), UniUdpError::Io(_)));
}

#[test]
fn fanout_rejects_bad_destination_lists_before_reserving_a_key() {
    let sender_socket = bind_local();
    let destination = bind_local().local_addr().unwrap();
    let sender = Sender::new();

    for destinations in [&[][..], &[destination, destination][..]] {
        let failure = sender
            .send_fanout_with_socket(&sender_socket, FanoutRequest::new(destinations, b"payload"))
            .expect_err("destination list is invalid");
        assert!(matches!(failure, SendFailure::Preflight(_)));
        assert!(matches!(
            failure.error(),
            UniUdpError::Validation {
                detail: Some(detail),
                ..
            } if detail.field == "destinations"
        ));
    }

    assert_eq!(
        sender.reserve_message_key().unwrap().message_id,
        0,
        "rejected fan-out sends must not consume message ids"
    );
}

#[test]
fn single_send_failure_is_still_an_emission_failure() {
    let sender_socket = bind_local();
    let failure = Sender::new()
        .send_with_socket(
            &sender_socket,
            SendRequest::new(unreachable_ipv6(9), b"payload"),
        )
        .expect_err("destination cannot be reached");
    assert!(matches!(failure, SendFailure::Emission { .. }));
    assert!(failure.destination_failures().is_empty());
}

/// Reads `count` datagrams from each capture socket and returns them
/// interleaved, the order a receiver in two overlapping broadcast domains
/// would see a fan-out in.
fn capture_interleaved(a: &UdpSocket, b: &UdpSocket, count: usize) -> Vec<Vec<u8>> {
    let mut datagrams = Vec::new();
    let mut buffer = [0_u8; MAX_RECEIVE_DATAGRAM_SIZE];
    for _ in 0..count {
        for socket in [a, b] {
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let len = socket.recv(&mut buffer).expect("captured datagram");
            datagrams.push(buffer[..len].to_vec());
        }
    }
    datagrams
}

fn fanout_overlapping_copies(receiver: &UdpSocket) -> MessageKey {
    let capture_a = bind_local();
    let capture_b = bind_local();
    let destinations = [
        capture_a.local_addr().unwrap(),
        capture_b.local_addr().unwrap(),
    ];
    // Three chunks, one attempt each: three datagrams per destination.
    let key = Sender::new()
        .send_fanout_with_socket(
            &bind_local(),
            FanoutRequest::new(&destinations, b"twelve bytes")
                .with_options(SendOptions::new().with_chunk_size(4)),
        )
        .expect("fan-out send");

    let relay = bind_local();
    let target = receiver.local_addr().unwrap();
    for datagram in capture_interleaved(&capture_a, &capture_b, 3) {
        relay.send_to(&datagram, target).unwrap();
    }
    key
}

#[test]
fn receiver_completes_overlapping_fanout_copies_once() {
    let mut receiver_socket = bind_local();
    let key = fanout_overlapping_copies(&receiver_socket);
    let mut receiver = Receiver::new();
    let options = receive_options! {
        key: Some(key),
        inactivity_timeout: Duration::from_millis(200),
        overall_timeout: Duration::from_secs(2),
        ..ReceiveOptions::default()
    };

    let report = receiver
        .receive_message(&mut receiver_socket, options)
        .expect("receive overlapping copies");
    assert!(report.is_complete());
    assert_eq!(report.materialize_payload_lossy(), b"twelve bytes");
    // The copies of chunks 0 and 1 overlap reassembly and are replays.
    let diagnostics = receiver.last_receive_diagnostics();
    assert_eq!(diagnostics.replay_rejections, 2);
    assert_eq!(diagnostics.duplicate_packets, 0);

    // The copy of the last chunk arrives after completion: a duplicate.
    receiver
        .receive_message(&mut receiver_socket, options)
        .expect_err("no second message");
    assert_eq!(receiver.last_receive_diagnostics().duplicate_packets, 1);
}

#[test]
fn strict_receiver_fails_on_overlapping_fanout_copy() {
    let mut receiver_socket = bind_local();
    let key = fanout_overlapping_copies(&receiver_socket);

    let err = Receiver::new()
        .receive_message(
            &mut receiver_socket,
            receive_options! {
                key: Some(key),
                strict_rejections: true,
                inactivity_timeout: Duration::from_millis(200),
                overall_timeout: Duration::from_secs(2),
                ..ReceiveOptions::default()
            },
        )
        .expect_err("strict mode rejects the overlapping copy");
    assert!(matches!(
        err,
        UniUdpError::RejectedPacket {
            reason: ReceiveRejectReason::Replay
        }
    ));
}

#[test]
fn fanout_failure_exposes_details_through_its_payload() {
    let sender_socket = bind_local();
    let receiver = bind_local();
    let failing = unreachable_ipv6(9);
    let destinations = [receiver.local_addr().unwrap(), failing];

    let SendFailure::Fanout(failure) = Sender::new()
        .send_fanout_with_socket(
            &sender_socket,
            FanoutRequest::new(&destinations, b"payload"),
        )
        .expect_err("one destination cannot be reached")
    else {
        panic!("expected a fan-out failure");
    };

    assert_eq!(failure.first().destination(), failing);
    assert_eq!(failure.failures().len(), 1);
    assert_eq!(failure.packets_sent(), 1);
    assert!(failure.to_string().contains(&failing.to_string()));
    let failures = failure.into_failures();
    assert!(matches!(failures[0].error(), UniUdpError::Io(_)));
}

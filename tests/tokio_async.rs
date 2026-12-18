#![cfg(feature = "tokio")]

use std::collections::BTreeSet;
use std::time::Duration;

use tokio::net::UdpSocket;
use uniudp::options::{FecMode, ReceiveOptions, SendIdentityOverrides, SendOptions};
use uniudp::receiver::{ReceiveLoopControl, Receiver};
use uniudp::sender::{FanoutRequest, SendRequest, SendScratch, Sender};

#[tokio::test(flavor = "current_thread")]
async fn tokio_socket_send_receive_end_to_end() {
    let sender_socket = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind sender socket");
    let receiver_socket = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind receiver socket");
    let destination = receiver_socket.local_addr().expect("receiver local addr");

    let tx = Sender::new();
    let mut rx = Receiver::new();
    let payload = b"hello async uniudp".to_vec();

    let key = tx
        .send_with_tokio_socket(
            &sender_socket,
            SendRequest::new(destination, &payload)
                .with_options(SendOptions::new().with_chunk_size(512).with_redundancy(1)),
        )
        .await
        .expect("async send should succeed");

    let report = rx
        .receive_message_async(
            &receiver_socket,
            ReceiveOptions::new()
                .with_key(key)
                .with_inactivity_timeout(Duration::from_millis(200))
                .with_overall_timeout(Duration::from_secs(2)),
        )
        .await
        .expect("async receive should succeed");

    assert_eq!(report.materialize_payload_lossy(), payload);
}

#[tokio::test(flavor = "current_thread")]
async fn tokio_convenience_send_with_identity_roundtrip() {
    let receiver_socket = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind receiver socket");
    let destination = receiver_socket.local_addr().expect("receiver local addr");

    let tx = Sender::new();
    let mut rx = Receiver::new();
    let payload = b"identity override async send".to_vec();
    let identity = SendIdentityOverrides::new().with_message_id(42);

    let key = tx
        .send_async_oneshot(
            SendRequest::new(destination, &payload)
                .with_options(SendOptions::new().with_chunk_size(256).with_redundancy(1))
                .with_identity(identity),
        )
        .await
        .expect("async convenience send should succeed");

    let report = rx
        .receive_message_async(
            &receiver_socket,
            ReceiveOptions::new()
                .with_key(key)
                .with_inactivity_timeout(Duration::from_millis(200))
                .with_overall_timeout(Duration::from_secs(2)),
        )
        .await
        .expect("async receive should succeed");

    assert_eq!(report.materialize_payload_lossy(), payload);
}

#[tokio::test(flavor = "current_thread")]
async fn tokio_receive_loop_streams_messages_until_callback_stops() {
    let sender_socket = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind sender socket");
    let receiver_socket = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind receiver socket");
    let destination = receiver_socket.local_addr().expect("receiver local addr");

    let tx = Sender::new();
    let mut rx = Receiver::new();
    let payload_a = vec![0x10, 0x11, 0x12];
    let payload_b = vec![0x90, 0x91];

    tx.send_with_tokio_socket(
        &sender_socket,
        SendRequest::new(destination, &payload_a)
            .with_options(SendOptions::new().with_chunk_size(256).with_redundancy(1)),
    )
    .await
    .expect("first async send should succeed");
    tx.send_with_tokio_socket(
        &sender_socket,
        SendRequest::new(destination, &payload_b)
            .with_options(SendOptions::new().with_chunk_size(256).with_redundancy(1)),
    )
    .await
    .expect("second async send should succeed");

    let payloads = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let delivered = rx
        .receive_loop_async(
            &receiver_socket,
            ReceiveOptions::new()
                .with_inactivity_timeout(Duration::from_millis(200))
                .with_overall_timeout(Duration::from_secs(2)),
            |report| {
                let payloads = std::sync::Arc::clone(&payloads);
                async move {
                    let mut payloads = payloads
                        .lock()
                        .expect("payload lock should not be poisoned");
                    payloads.push(report.materialize_payload_lossy());
                    if payloads.len() >= 2 {
                        ReceiveLoopControl::Stop
                    } else {
                        ReceiveLoopControl::Continue
                    }
                }
            },
        )
        .await
        .expect("async receive loop should succeed");

    assert_eq!(delivered, 2);
    let got: BTreeSet<Vec<u8>> = payloads
        .lock()
        .expect("payload lock should not be poisoned")
        .clone()
        .into_iter()
        .collect();
    let expected: BTreeSet<Vec<u8>> = [payload_a, payload_b].into_iter().collect();
    assert_eq!(got, expected);
}

#[tokio::test(flavor = "current_thread")]
async fn tokio_receive_loop_rejects_keyed_receive_options() {
    let receiver_socket = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind receiver socket");
    let mut rx = Receiver::new();

    let err = rx
        .receive_loop_async(
            &receiver_socket,
            ReceiveOptions::new()
                .with_key(uniudp::message::MessageKey {
                    sender_id: uniudp::message::SenderId(0xB01),
                    session_nonce: 0,
                    message_id: 0x201,
                })
                .with_inactivity_timeout(Duration::from_millis(200))
                .with_overall_timeout(Duration::from_secs(2)),
            |_| async { ReceiveLoopControl::Stop },
        )
        .await
        .unwrap_err();

    assert!(matches!(
        err,
        uniudp::UniUdpError::Validation {
            context: uniudp::ValidationContext::ReceiveOptions,
            message: "receive_loop does not support keyed ReceiveOptions; use receive_message for keyed receive",
            ..
        }
    ));
}

#[tokio::test(flavor = "current_thread")]
async fn tokio_send_with_scratch_reuses_sender_buffers() {
    let sender_socket = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind sender socket");
    let receiver_socket = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind receiver socket");
    let destination = receiver_socket.local_addr().expect("receiver local addr");

    let tx = Sender::new();
    let mut rx = Receiver::new();
    let mut scratch = SendScratch::new();

    let key1 = tx
        .send_with_tokio_socket_with_scratch(
            &sender_socket,
            SendRequest::new(destination, b"first").with_options(SendOptions::default()),
            &mut scratch,
        )
        .await
        .expect("first async send with scratch should succeed");
    let key2 = tx
        .send_with_tokio_socket_with_scratch(
            &sender_socket,
            SendRequest::new(destination, b"second").with_options(SendOptions::default()),
            &mut scratch,
        )
        .await
        .expect("second async send with scratch should succeed");

    let report1 = rx
        .receive_message_async(
            &receiver_socket,
            ReceiveOptions::new()
                .with_key(key1)
                .with_inactivity_timeout(Duration::from_millis(200))
                .with_overall_timeout(Duration::from_secs(2)),
        )
        .await
        .expect("first async receive should succeed");
    let report2 = rx
        .receive_message_async(
            &receiver_socket,
            ReceiveOptions::new()
                .with_key(key2)
                .with_inactivity_timeout(Duration::from_millis(200))
                .with_overall_timeout(Duration::from_secs(2)),
        )
        .await
        .expect("second async receive should succeed");

    assert_eq!(report1.materialize_payload_lossy(), b"first");
    assert_eq!(report2.materialize_payload_lossy(), b"second");
}

#[tokio::test(flavor = "current_thread")]
async fn tokio_fanout_delivers_one_key_to_every_destination() {
    let sender_socket = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind sender socket");
    let receiver_a = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind receiver a");
    let receiver_b = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind receiver b");
    let destinations = [
        receiver_a.local_addr().expect("receiver a addr"),
        receiver_b.local_addr().expect("receiver b addr"),
    ];
    let payload: Vec<u8> = (0..1500).map(|i| (i % 251) as u8).collect();
    let tx = Sender::new();

    let key = tx
        .send_fanout_with_tokio_socket(
            &sender_socket,
            FanoutRequest::new(&destinations, &payload).with_options(
                SendOptions::new()
                    .with_chunk_size(256)
                    .with_redundancy(2)
                    .with_fec_mode(FecMode::ReedSolomon {
                        data_shards: 4,
                        parity_shards: 2,
                    }),
            ),
        )
        .await
        .expect("async fan-out send should succeed");

    for socket in [&receiver_a, &receiver_b] {
        let report = Receiver::new()
            .receive_message_async(
                socket,
                ReceiveOptions::new()
                    .with_key(key)
                    .with_inactivity_timeout(Duration::from_millis(200))
                    .with_overall_timeout(Duration::from_secs(2)),
            )
            .await
            .expect("async receive should succeed");
        assert!(report.is_complete());
        assert_eq!(report.materialize_payload_lossy(), payload);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn tokio_fanout_drops_failed_destination_and_reuses_scratch() {
    let sender_socket = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind sender socket");
    let receiver_socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind receiver");
    let failing = std::net::SocketAddr::V6(std::net::SocketAddrV6::new(
        std::net::Ipv6Addr::LOCALHOST,
        9,
        0,
        0,
    ));
    let tx = Sender::new();
    let mut scratch = SendScratch::new();

    let receive = |key| {
        let socket = &receiver_socket;
        async move {
            Receiver::new()
                .receive_message_async(
                    socket,
                    ReceiveOptions::new()
                        .with_key(key)
                        .with_inactivity_timeout(Duration::from_millis(200))
                        .with_overall_timeout(Duration::from_secs(2)),
                )
                .await
                .expect("async receive should succeed")
                .materialize_payload_lossy()
        }
    };

    let destinations = [failing, receiver_socket.local_addr().unwrap()];
    let failure = tx
        .send_fanout_with_tokio_socket_with_scratch(
            &sender_socket,
            FanoutRequest::new(&destinations, b"first"),
            &mut scratch,
        )
        .await
        .expect_err("ipv6 destination fails");
    assert_eq!(failure.destination_failures().len(), 1);
    assert_eq!(failure.destination_failures()[0].destination(), failing);
    let first_key = failure.key().expect("fan-out failure carries the key");
    assert_eq!(receive(first_key).await, b"first");

    let destinations = [receiver_socket.local_addr().unwrap()];
    let second_key = tx
        .send_fanout_with_tokio_socket_with_scratch(
            &sender_socket,
            FanoutRequest::new(&destinations, b"second"),
            &mut scratch,
        )
        .await
        .expect("fan-out send with reused scratch");
    assert_eq!(second_key.message_id, first_key.message_id + 1);
    assert_eq!(receive(second_key).await, b"second");
}

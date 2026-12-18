use std::net::UdpSocket;
use std::thread::sleep;
use std::time::Duration;

#[cfg(feature = "tokio")]
use tokio::net::UdpSocket as TokioUdpSocket;

use super::*;

impl Sender {
    /// Sends with a caller-provided UDP socket.
    ///
    /// Prefer this in repeated/high-throughput paths so the socket can be
    /// reused across calls, avoiding per-call bind overhead and ephemeral-port
    /// churn.
    ///
    /// This API is blocking. If `SendOptions::with_delay(...)` is non-zero, it
    /// uses `std::thread::sleep` between packet sends.
    ///
    /// This method only requires `&self`, so one `Sender` can be shared via
    /// `Arc<Sender>` across threads to keep a single monotonic identity/ID
    /// sequence.
    ///
    /// **Note:** the `message_id` is reserved before network I/O begins. If
    /// emission fails (e.g. socket error), the reserved ID is consumed and the
    /// next send will use the following ID. This is intentional — rolling back
    /// IDs is not possible when multiple threads share a sender. The receiver
    /// tolerates ID gaps via its freshness window.
    pub fn send_with_socket(
        &self,
        socket: &UdpSocket,
        request: SendRequest<'_>,
    ) -> std::result::Result<MessageKey, SendFailure> {
        self.send_with_socket_with_pacer(socket, request, sleep)
    }

    /// Sends with a caller-provided UDP socket and reusable scratch buffers.
    ///
    /// Prefer this in hot loops to avoid per-call packet buffer allocations.
    pub fn send_with_socket_with_scratch(
        &self,
        socket: &UdpSocket,
        request: SendRequest<'_>,
        scratch: &mut SendScratch,
    ) -> std::result::Result<MessageKey, SendFailure> {
        self.send_with_socket_with_pacer_and_scratch(socket, request, sleep, scratch)
    }

    /// Sends with a caller-provided UDP socket and custom pacing callback.
    pub fn send_with_socket_with_pacer<F>(
        &self,
        socket: &UdpSocket,
        request: SendRequest<'_>,
        pace: F,
    ) -> std::result::Result<MessageKey, SendFailure>
    where
        F: FnMut(Duration),
    {
        let mut scratch = SendScratch::default();
        self.send_with_socket_with_pacer_and_scratch(socket, request, pace, &mut scratch)
    }

    fn send_with_socket_with_pacer_and_scratch<F>(
        &self,
        socket: &UdpSocket,
        request: SendRequest<'_>,
        pace: F,
        scratch: &mut SendScratch,
    ) -> std::result::Result<MessageKey, SendFailure>
    where
        F: FnMut(Duration),
    {
        let SendRequest {
            destination,
            data,
            options,
            identity,
        } = request;
        let plan = self
            .prepare_send_plan(data, &options, &identity)
            .map_err(SendFailure::preflight)?;
        let mut targets = [emit::EmitTarget::new(destination)];
        let outcome = emit::emit_with_socket_and_pacer_with_scratch(
            socket,
            &mut targets,
            data,
            identity.packet_auth(),
            plan,
            pace,
            scratch,
        )
        .map_err(SendFailure::emission_from_emit)?;
        Self::single_destination_result(outcome)
    }

    /// One-shot convenience API that binds a fresh ephemeral UDP socket per
    /// call.
    ///
    /// Prefer [`Sender::send_with_socket`] in loops/high-throughput paths to
    /// avoid repeated bind overhead and ephemeral port churn.
    pub fn send_oneshot(
        &self,
        request: SendRequest<'_>,
    ) -> std::result::Result<MessageKey, SendFailure> {
        let bind_addr = if request.destination.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        let socket = UdpSocket::bind(bind_addr)
            .map_err(UniUdpError::from)
            .map_err(SendFailure::preflight)?;
        self.send_with_socket(&socket, request)
    }

    /// Async variant of [`Sender::send_with_socket`] for Tokio sockets.
    #[cfg(feature = "tokio")]
    pub async fn send_with_tokio_socket(
        &self,
        socket: &TokioUdpSocket,
        request: SendRequest<'_>,
    ) -> std::result::Result<MessageKey, SendFailure> {
        let mut scratch = SendScratch::default();
        self.send_with_tokio_socket_with_scratch(socket, request, &mut scratch)
            .await
    }

    /// Async variant of [`Sender::send_with_socket_with_scratch`] for Tokio
    /// sockets.
    #[cfg(feature = "tokio")]
    pub async fn send_with_tokio_socket_with_scratch(
        &self,
        socket: &TokioUdpSocket,
        request: SendRequest<'_>,
        scratch: &mut SendScratch,
    ) -> std::result::Result<MessageKey, SendFailure> {
        let SendRequest {
            destination,
            data,
            options,
            identity,
        } = request;
        let plan = self
            .prepare_send_plan(data, &options, &identity)
            .map_err(SendFailure::preflight)?;
        let mut targets = [emit::EmitTarget::new(destination)];
        let outcome = emit::emit_with_tokio_socket_with_scratch(
            socket,
            &mut targets,
            data,
            identity.packet_auth(),
            plan,
            scratch,
        )
        .await
        .map_err(SendFailure::emission_from_emit)?;
        Self::single_destination_result(outcome)
    }

    /// Async one-shot convenience API that binds a fresh ephemeral Tokio UDP
    /// socket per call.
    ///
    /// Prefer [`Sender::send_with_tokio_socket`] in loops/high-throughput paths
    /// to avoid repeated bind overhead and ephemeral port churn.
    #[cfg(feature = "tokio")]
    pub async fn send_async_oneshot(
        &self,
        request: SendRequest<'_>,
    ) -> std::result::Result<MessageKey, SendFailure> {
        let bind_addr = if request.destination.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        let socket = TokioUdpSocket::bind(bind_addr)
            .await
            .map_err(UniUdpError::from)
            .map_err(SendFailure::preflight)?;
        self.send_with_tokio_socket(&socket, request).await
    }

    /// Sends one message to several destinations under a single message key.
    ///
    /// One `message_id` is reserved, as for [`Sender::send_with_socket`], and
    /// every destination receives the same packets. Each datagram goes to all
    /// destinations before the next is built, so the destinations progress
    /// together and FEC parity is encoded once. A non-zero
    /// [`SendOptions::with_delay`](crate::options::SendOptions::with_delay) is
    /// applied between datagrams, not between their copies, so each
    /// destination sees the same pacing as a single send.
    ///
    /// To send to broadcast addresses, enable broadcast on `socket` first
    /// ([`UdpSocket::set_broadcast`]).
    ///
    /// If sending to a destination fails, that destination is dropped and the
    /// others still receive the whole message; the call then returns
    /// [`SendFailure::Fanout`], which lists each failed destination. Any send
    /// error drops a destination, transient ones (`ENOBUFS`, `WouldBlock`)
    /// included, and a socket-wide error fails every destination. An error
    /// building a datagram stops the whole send as
    /// [`SendFailure::Emission`]. An empty or repeated destination list is
    /// rejected as [`SendFailure::Preflight`] before a key is reserved.
    ///
    /// A receiver that hears more than one copy (overlapping broadcast
    /// domains) completes the message once and rejects the other copies the
    /// way it rejects repeats from `redundancy > 1`; see
    /// [`FanoutRequest`] for details.
    pub fn send_fanout_with_socket(
        &self,
        socket: &UdpSocket,
        request: FanoutRequest<'_>,
    ) -> std::result::Result<MessageKey, SendFailure> {
        let mut scratch = SendScratch::default();
        self.send_fanout_with_socket_with_scratch(socket, request, &mut scratch)
    }

    /// [`Sender::send_fanout_with_socket`] with reusable scratch buffers.
    ///
    /// Prefer this in hot loops to avoid per-call buffer allocations.
    pub fn send_fanout_with_socket_with_scratch(
        &self,
        socket: &UdpSocket,
        request: FanoutRequest<'_>,
        scratch: &mut SendScratch,
    ) -> std::result::Result<MessageKey, SendFailure> {
        self.send_fanout_with_socket_with_pacer_and_scratch(socket, request, sleep, scratch)
    }

    pub(super) fn send_fanout_with_socket_with_pacer_and_scratch<F>(
        &self,
        socket: &UdpSocket,
        request: FanoutRequest<'_>,
        pace: F,
        scratch: &mut SendScratch,
    ) -> std::result::Result<MessageKey, SendFailure>
    where
        F: FnMut(Duration),
    {
        request
            .validate_destinations()
            .map_err(SendFailure::preflight)?;
        let FanoutRequest {
            destinations,
            data,
            options,
            identity,
        } = request;
        let plan = self
            .prepare_send_plan(data, &options, &identity)
            .map_err(SendFailure::preflight)?;
        let mut targets = scratch.take_fanout_targets(destinations);
        let emitted = emit::emit_with_socket_and_pacer_with_scratch(
            socket,
            &mut targets,
            data,
            identity.packet_auth(),
            plan,
            pace,
            scratch,
        );
        scratch.return_fanout_targets(targets);
        Self::fanout_result(emitted.map_err(SendFailure::emission_from_emit)?)
    }

    /// Async variant of [`Sender::send_fanout_with_socket`] for Tokio
    /// sockets.
    #[cfg(feature = "tokio")]
    pub async fn send_fanout_with_tokio_socket(
        &self,
        socket: &TokioUdpSocket,
        request: FanoutRequest<'_>,
    ) -> std::result::Result<MessageKey, SendFailure> {
        let mut scratch = SendScratch::default();
        self.send_fanout_with_tokio_socket_with_scratch(socket, request, &mut scratch)
            .await
    }

    /// Async variant of [`Sender::send_fanout_with_socket_with_scratch`] for
    /// Tokio sockets.
    #[cfg(feature = "tokio")]
    pub async fn send_fanout_with_tokio_socket_with_scratch(
        &self,
        socket: &TokioUdpSocket,
        request: FanoutRequest<'_>,
        scratch: &mut SendScratch,
    ) -> std::result::Result<MessageKey, SendFailure> {
        request
            .validate_destinations()
            .map_err(SendFailure::preflight)?;
        let FanoutRequest {
            destinations,
            data,
            options,
            identity,
        } = request;
        let plan = self
            .prepare_send_plan(data, &options, &identity)
            .map_err(SendFailure::preflight)?;
        let mut targets = scratch.take_fanout_targets(destinations);
        let emitted = emit::emit_with_tokio_socket_with_scratch(
            socket,
            &mut targets,
            data,
            identity.packet_auth(),
            plan,
            scratch,
        )
        .await;
        scratch.return_fanout_targets(targets);
        Self::fanout_result(emitted.map_err(SendFailure::emission_from_emit)?)
    }

    /// Maps a one-destination emission to the result of a single send, where
    /// a failed destination is an [`SendFailure::Emission`].
    fn single_destination_result(
        outcome: emit::EmitOutcome,
    ) -> std::result::Result<MessageKey, SendFailure> {
        match outcome.failures.into_iter().next() {
            None => Ok(outcome.key),
            Some(failure) => Err(SendFailure::Emission {
                key: outcome.key,
                packets_sent: outcome.packets_sent,
                error: Box::new(failure.into_error()),
            }),
        }
    }

    fn fanout_result(outcome: emit::EmitOutcome) -> std::result::Result<MessageKey, SendFailure> {
        match FanoutFailure::new(outcome.key, outcome.packets_sent, outcome.failures) {
            None => Ok(outcome.key),
            Some(failure) => Err(SendFailure::Fanout(Box::new(failure))),
        }
    }
}

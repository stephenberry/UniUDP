use std::net::{SocketAddr, UdpSocket};
use std::time::Duration;

#[cfg(feature = "tokio")]
use tokio::net::UdpSocket as TokioUdpSocket;
#[cfg(feature = "tokio")]
use tokio::time::sleep as tokio_sleep;

use crate::error::{EncodeContext, Result, UniUdpError, ValidationContext};
use crate::fec::{pack_rs_parity_field, FecMode};
use crate::header_validation::validate_header_invariants;
use crate::packet::{write_header, PacketEncodeSecurity};
use crate::types::{MessageKey, PacketAuth, PacketHeader, HEADER_LENGTH};

use super::plan::{ParityContext, SendPlan};
use super::DestinationFailure;

#[derive(Debug, Default, Clone)]
#[non_exhaustive]
/// Reusable sender-side scratch buffers for high-throughput paths.
///
/// Reuse one instance across repeated sends to avoid per-call packet/parity
/// buffer allocations.  The RS codec is cached so that its generator matrix is
/// not rebuilt on every parity group.
pub struct SendScratch {
    packet_buffer: Vec<u8>,
    rs_data_buffers: Vec<Vec<u8>>,
    rs_parity_buffers: Vec<Vec<u8>>,
    rs_codec: Option<reed_solomon_engine::Codec>,
    fanout_targets: Vec<EmitTarget>,
}

impl SendScratch {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Lends out the reusable destination list for a fan-out send, filled
    /// with `destinations`. Hand it back with [`Self::return_fanout_targets`].
    pub(super) fn take_fanout_targets(&mut self, destinations: &[SocketAddr]) -> Vec<EmitTarget> {
        let mut targets = std::mem::take(&mut self.fanout_targets);
        targets.clear();
        targets.extend(destinations.iter().copied().map(EmitTarget::new));
        targets
    }

    pub(super) fn return_fanout_targets(&mut self, targets: Vec<EmitTarget>) {
        self.fanout_targets = targets;
    }

    fn ensure_for_plan(&mut self, plan: &SendPlan) {
        let packet_len = HEADER_LENGTH + plan.chunk_size;
        if self.packet_buffer.len() != packet_len {
            self.packet_buffer.resize(packet_len, 0_u8);
        }
        match plan.fec_mode {
            FecMode::None => {}
            FecMode::ReedSolomon {
                data_shards,
                parity_shards,
            } => {
                let ds = usize::from(data_shards);
                let ps = usize::from(parity_shards);
                self.rs_data_buffers.resize_with(ds, Vec::new);
                for buf in &mut self.rs_data_buffers[..ds] {
                    buf.resize(plan.chunk_size, 0_u8);
                }
                self.rs_parity_buffers.resize_with(ps, Vec::new);
                for buf in &mut self.rs_parity_buffers[..ps] {
                    buf.resize(plan.chunk_size, 0_u8);
                }
                // Cache the RS encoder so it is not rebuilt per parity group.
                let needs_rebuild = self
                    .rs_codec
                    .as_ref()
                    .is_none_or(|c| c.data_shards() != ds || c.parity_shards() != ps);
                if needs_rebuild {
                    self.rs_codec = reed_solomon_engine::Codec::new(ds, ps).ok();
                }
            }
        }
    }
}

/// One destination of an emission and how far sending to it got.
#[derive(Debug, Clone, Copy)]
pub(super) struct EmitTarget {
    destination: SocketAddr,
    packets_sent: usize,
    failed: bool,
}

impl EmitTarget {
    pub(super) fn new(destination: SocketAddr) -> Self {
        Self {
            destination,
            packets_sent: 0,
            failed: false,
        }
    }
}

/// An emission that ran to its end: every packet went to every destination
/// that had not failed by then. `failures` lists the destinations that did,
/// in the order they failed; when it names them all, emission stopped early.
#[derive(Debug)]
pub(super) struct EmitOutcome {
    pub(super) key: MessageKey,
    pub(super) packets_sent: usize,
    pub(super) failures: Vec<DestinationFailure>,
}

/// An error that stopped emission to every destination at once, such as a
/// packet that could not be encoded. Destinations that had already failed
/// are not reported alongside it.
#[derive(Debug)]
pub(super) struct EmitFailure {
    pub(super) key: MessageKey,
    pub(super) packets_sent: usize,
    pub(super) error: Box<UniUdpError>,
}

impl EmitFailure {
    fn new(key: MessageKey, packets_sent: usize, error: UniUdpError) -> Self {
        Self {
            key,
            packets_sent,
            error: Box::new(error),
        }
    }
}

/// Why emission stopped before the last packet.
enum EmitAbort {
    /// An error that affects every destination alike.
    Fatal(UniUdpError),
    /// Every destination has failed, so there is no one left to send to.
    NoDestinationsLeft,
}

impl From<UniUdpError> for EmitAbort {
    fn from(error: UniUdpError) -> Self {
        Self::Fatal(error)
    }
}

type EmitStep = std::result::Result<(), EmitAbort>;

fn finish_emission(
    key: MessageKey,
    step_result: EmitStep,
    packets_sent: usize,
    failures: Vec<DestinationFailure>,
) -> std::result::Result<EmitOutcome, EmitFailure> {
    match step_result {
        Ok(()) | Err(EmitAbort::NoDestinationsLeft) => Ok(EmitOutcome {
            key,
            packets_sent,
            failures,
        }),
        Err(EmitAbort::Fatal(error)) => Err(EmitFailure::new(key, packets_sent, error)),
    }
}

/// Records how one datagram send to `target` went. A failed destination is
/// dropped from the rest of the emission.
fn record_send_result(
    target: &mut EmitTarget,
    result: Result<()>,
    packets_sent: &mut usize,
    failures: &mut Vec<DestinationFailure>,
) {
    match result {
        Ok(()) => {
            target.packets_sent = target.packets_sent.saturating_add(1);
            *packets_sent = packets_sent.saturating_add(1);
        }
        Err(error) => {
            target.failed = true;
            failures.push(DestinationFailure::new(
                target.destination,
                target.packets_sent,
                error,
            ));
        }
    }
}

fn check_full_send(sent: usize, packet_len: usize) -> Result<()> {
    if sent == packet_len {
        Ok(())
    } else {
        Err(UniUdpError::encode(
            EncodeContext::Packet,
            "short UDP datagram send",
        ))
    }
}

fn rs_codec_missing() -> UniUdpError {
    UniUdpError::encode(EncodeContext::Packet, "RS codec not initialized")
}

#[derive(Debug, Clone, Copy)]
struct EmitContext<'a> {
    socket: &'a UdpSocket,
    packet_auth: Option<&'a PacketAuth>,
    delay: Duration,
}

struct EmitRuntime<'a> {
    buffer: &'a mut [u8],
    pace: &'a mut dyn FnMut(Duration),
    packets_sent: usize,
    targets: &'a mut [EmitTarget],
    failures: Vec<DestinationFailure>,
}

#[cfg(feature = "tokio")]
#[derive(Debug, Clone, Copy)]
struct TokioEmitContext<'a> {
    socket: &'a TokioUdpSocket,
    packet_auth: Option<&'a PacketAuth>,
    delay: Duration,
}

#[cfg(feature = "tokio")]
struct TokioEmitRuntime<'a> {
    buffer: &'a mut [u8],
    packets_sent: usize,
    targets: &'a mut [EmitTarget],
    failures: Vec<DestinationFailure>,
}

/// Emits every packet of `plan` to each of `targets`.
///
/// Each datagram goes to all remaining destinations before the next one is
/// built, so the destinations progress together and FEC parity is encoded
/// once. The pacing delay is applied between datagrams, not between their
/// copies. A destination whose send fails is dropped and reported in
/// [`EmitOutcome::failures`]; the others continue.
pub(super) fn emit_with_socket_and_pacer_with_scratch<F>(
    socket: &UdpSocket,
    targets: &mut [EmitTarget],
    data: &[u8],
    packet_auth: Option<&PacketAuth>,
    plan: SendPlan,
    mut pace: F,
    scratch: &mut SendScratch,
) -> std::result::Result<EmitOutcome, EmitFailure>
where
    F: FnMut(Duration),
{
    debug_assert!(!targets.is_empty(), "emission needs a destination");
    scratch.ensure_for_plan(&plan);
    let emit_context = EmitContext {
        socket,
        packet_auth,
        delay: plan.delay,
    };
    let parity_context = plan.parity_context();
    let mut runtime = EmitRuntime {
        buffer: scratch.packet_buffer.as_mut_slice(),
        pace: &mut pace,
        packets_sent: 0,
        targets,
        failures: Vec::new(),
    };
    let mut rs = match plan.fec_mode {
        FecMode::None => None,
        FecMode::ReedSolomon { .. } => match scratch.rs_codec.as_ref() {
            Some(codec) => Some(RsScratchRef {
                data_buffers: &mut scratch.rs_data_buffers,
                parity_buffers: &mut scratch.rs_parity_buffers,
                codec,
            }),
            None => return Err(EmitFailure::new(plan.key, 0, rs_codec_missing())),
        },
    };

    // Keep sync/async loops structurally parallel for readability.
    let mut step_result = Ok(());
    for chunk_idx in 0..plan.total_chunks {
        step_result = emit_chunk(
            &plan,
            &parity_context,
            chunk_idx,
            data,
            rs.as_mut(),
            &emit_context,
            &mut runtime,
        );
        if step_result.is_err() {
            break;
        }
    }

    finish_emission(
        plan.key,
        step_result,
        runtime.packets_sent,
        runtime.failures,
    )
}

#[cfg(feature = "tokio")]
pub(super) async fn emit_with_tokio_socket_with_scratch(
    socket: &TokioUdpSocket,
    targets: &mut [EmitTarget],
    data: &[u8],
    packet_auth: Option<&PacketAuth>,
    plan: SendPlan,
    scratch: &mut SendScratch,
) -> std::result::Result<EmitOutcome, EmitFailure> {
    debug_assert!(!targets.is_empty(), "emission needs a destination");
    scratch.ensure_for_plan(&plan);
    let emit_context = TokioEmitContext {
        socket,
        packet_auth,
        delay: plan.delay,
    };
    let parity_context = plan.parity_context();
    let mut runtime = TokioEmitRuntime {
        buffer: scratch.packet_buffer.as_mut_slice(),
        packets_sent: 0,
        targets,
        failures: Vec::new(),
    };
    let mut rs = match plan.fec_mode {
        FecMode::None => None,
        FecMode::ReedSolomon { .. } => match scratch.rs_codec.as_ref() {
            Some(codec) => Some(RsScratchRef {
                data_buffers: &mut scratch.rs_data_buffers,
                parity_buffers: &mut scratch.rs_parity_buffers,
                codec,
            }),
            None => return Err(EmitFailure::new(plan.key, 0, rs_codec_missing())),
        },
    };

    let mut step_result = Ok(());
    for chunk_idx in 0..plan.total_chunks {
        step_result = emit_chunk_async(
            &plan,
            &parity_context,
            chunk_idx,
            data,
            rs.as_mut(),
            &emit_context,
            &mut runtime,
        )
        .await;
        if step_result.is_err() {
            break;
        }
    }

    finish_emission(
        plan.key,
        step_result,
        runtime.packets_sent,
        runtime.failures,
    )
}

fn emit_chunk(
    plan: &SendPlan,
    parity_context: &ParityContext,
    chunk_idx: usize,
    data: &[u8],
    rs: Option<&mut RsScratchRef<'_>>,
    emit_context: &EmitContext<'_>,
    runtime: &mut EmitRuntime<'_>,
) -> EmitStep {
    let (start_idx, stop_idx) = plan.chunk_bounds(chunk_idx);
    let payload_slice = &data[start_idx..stop_idx];
    let mut header = plan.data_header(chunk_idx, payload_slice.len());
    emit_attempts(emit_context, runtime, &mut header, payload_slice)?;
    if let Some(rs) = rs {
        maybe_emit_rs_parity_group(
            parity_context,
            chunk_idx,
            payload_slice,
            rs,
            emit_context,
            runtime,
        )?;
    }
    Ok(())
}

#[cfg(feature = "tokio")]
async fn emit_chunk_async(
    plan: &SendPlan,
    parity_context: &ParityContext,
    chunk_idx: usize,
    data: &[u8],
    rs: Option<&mut RsScratchRef<'_>>,
    emit_context: &TokioEmitContext<'_>,
    runtime: &mut TokioEmitRuntime<'_>,
) -> EmitStep {
    let (start_idx, stop_idx) = plan.chunk_bounds(chunk_idx);
    let payload_slice = &data[start_idx..stop_idx];
    let mut header = plan.data_header(chunk_idx, payload_slice.len());
    emit_attempts_async(emit_context, runtime, &mut header, payload_slice).await?;
    if let Some(rs) = rs {
        maybe_emit_rs_parity_group_async(
            parity_context,
            chunk_idx,
            payload_slice,
            rs,
            emit_context,
            runtime,
        )
        .await?;
    }
    Ok(())
}

fn write_packet_into(
    buffer: &mut [u8],
    header: &PacketHeader,
    payload: &[u8],
    packet_auth: Option<&PacketAuth>,
) -> Result<usize> {
    if payload.len() > usize::from(header.chunk_size) {
        return Err(UniUdpError::validation(
            ValidationContext::PacketWrite,
            "payload is longer than chunk_size",
        ));
    }
    if buffer.len() < HEADER_LENGTH + payload.len() {
        return Err(UniUdpError::validation(
            ValidationContext::PacketWrite,
            "packet buffer too small",
        ));
    }

    let mut header = *header;
    header.payload_len = payload.len() as u16;
    if let Err(violation) = validate_header_invariants(&header, payload.len()) {
        return Err(UniUdpError::validation_detail(
            ValidationContext::PacketWrite,
            violation.message,
            violation.field,
            violation.expected,
            violation.actual,
        ));
    }
    write_header(
        &mut buffer[..HEADER_LENGTH],
        &header,
        payload,
        PacketEncodeSecurity { packet_auth },
    )?;
    if !payload.is_empty() {
        buffer[HEADER_LENGTH..HEADER_LENGTH + payload.len()].copy_from_slice(payload);
    }
    Ok(HEADER_LENGTH + payload.len())
}

fn emit_attempts(
    context: &EmitContext<'_>,
    runtime: &mut EmitRuntime<'_>,
    header: &mut PacketHeader,
    payload: &[u8],
) -> EmitStep {
    let EmitRuntime {
        buffer,
        pace,
        packets_sent,
        targets,
        failures,
    } = runtime;
    for attempt in 1..=header.redundancy {
        header.attempt = attempt;
        let packet_len = write_packet_into(buffer, header, payload, context.packet_auth)?;
        if *packets_sent > 0 && !context.delay.is_zero() {
            pace(context.delay);
        }
        let datagram = &buffer[..packet_len];
        for target in targets.iter_mut().filter(|target| !target.failed) {
            let result = context
                .socket
                .send_to(datagram, target.destination)
                .map_err(UniUdpError::from)
                .and_then(|sent| check_full_send(sent, packet_len));
            record_send_result(target, result, packets_sent, failures);
        }
        if failures.len() == targets.len() {
            return Err(EmitAbort::NoDestinationsLeft);
        }
    }
    Ok(())
}

#[cfg(feature = "tokio")]
async fn emit_attempts_async(
    context: &TokioEmitContext<'_>,
    runtime: &mut TokioEmitRuntime<'_>,
    header: &mut PacketHeader,
    payload: &[u8],
) -> EmitStep {
    let TokioEmitRuntime {
        buffer,
        packets_sent,
        targets,
        failures,
    } = runtime;
    for attempt in 1..=header.redundancy {
        header.attempt = attempt;
        let packet_len = write_packet_into(buffer, header, payload, context.packet_auth)?;
        if *packets_sent > 0 && !context.delay.is_zero() {
            tokio_sleep(context.delay).await;
        }
        let datagram = &buffer[..packet_len];
        for target in targets.iter_mut().filter(|target| !target.failed) {
            let result = context
                .socket
                .send_to(datagram, target.destination)
                .await
                .map_err(UniUdpError::from)
                .and_then(|sent| check_full_send(sent, packet_len));
            record_send_result(target, result, packets_sent, failures);
        }
        if failures.len() == targets.len() {
            return Err(EmitAbort::NoDestinationsLeft);
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Shared parity header builder
// ---------------------------------------------------------------------------

fn build_parity_header(ctx: &ParityContext, group_start: usize, fec_field: u16) -> PacketHeader {
    let chunk_index =
        u32::try_from(group_start).expect("parity group_start validated in send plan");
    let total_chunks =
        u32::try_from(ctx.total_chunks).expect("total_chunks validated in send plan");
    let message_length =
        u32::try_from(ctx.message_length).expect("message_length validated in send plan");
    PacketHeader {
        sender_id: ctx.sender_id,
        message_id: ctx.message_id,
        session_nonce: ctx.session_nonce,
        chunk_index,
        total_chunks,
        message_length,
        chunk_size: ctx.chunk_size_u16,
        payload_len: ctx.chunk_size_u16,
        redundancy: ctx.redundancy_u16,
        attempt: 0,
        fec_field,
    }
}

// ---------------------------------------------------------------------------
// Reed-Solomon parity emission
// ---------------------------------------------------------------------------

/// Bundles the RS-specific scratch state passed through the emit pipeline.
struct RsScratchRef<'a> {
    data_buffers: &'a mut [Vec<u8>],
    parity_buffers: &'a mut [Vec<u8>],
    codec: &'a reed_solomon_engine::Codec,
}

fn buffer_rs_data_shard(
    fec_group_size: usize,
    chunk_idx: usize,
    payload_slice: &[u8],
    chunk_size: usize,
    rs_data_buffers: &mut [Vec<u8>],
) {
    let group_offset = chunk_idx % fec_group_size;
    let buf = &mut rs_data_buffers[group_offset];
    buf[..chunk_size].fill(0_u8);
    buf[..payload_slice.len()].copy_from_slice(payload_slice);
}

/// Buffers this chunk's data shard and reports whether its parity group is
/// now complete.
fn buffer_rs_shard_and_check_group(
    parity_context: &ParityContext,
    chunk_idx: usize,
    payload_slice: &[u8],
    rs: &mut RsScratchRef<'_>,
) -> bool {
    let chunk_size = usize::from(parity_context.chunk_size_u16);
    buffer_rs_data_shard(
        parity_context.fec_group_size,
        chunk_idx,
        payload_slice,
        chunk_size,
        rs.data_buffers,
    );

    let group_offset = chunk_idx % parity_context.fec_group_size;
    group_offset == (parity_context.fec_group_size - 1)
        || chunk_idx == (parity_context.total_chunks - 1)
}

/// Encodes the parity shards of the group that ends at `chunk_idx` into
/// `rs.parity_buffers`.
fn encode_rs_parity(
    parity_context: &ParityContext,
    chunk_idx: usize,
    rs: &mut RsScratchRef<'_>,
) -> Result<()> {
    let (data_shards, parity_shards) = parity_context.fec_mode.rs_params();
    let ds = usize::from(data_shards);
    let ps = usize::from(parity_shards);
    let group_offset = chunk_idx % parity_context.fec_group_size;
    let actual_data = group_offset + 1;
    let chunk_size = usize::from(parity_context.chunk_size_u16);

    // Zero-fill unused data slots in final (partial) group
    for buf in rs.data_buffers.iter_mut().take(ds).skip(actual_data) {
        buf[..chunk_size].fill(0_u8);
    }
    // Zero-fill parity buffers before encode
    for buf in rs.parity_buffers.iter_mut().take(ps) {
        buf[..chunk_size].fill(0_u8);
    }

    // `ensure_for_plan` sized every buffer to exactly `chunk_size`, and the codec
    // takes any slice of byte containers, so the shards go in as they are.
    // Collecting pointer slices here cost two allocations per parity group.
    rs.codec
        .encode(&rs.data_buffers[..ds], &mut rs.parity_buffers[..ps])
        .map_err(|_| UniUdpError::encode(EncodeContext::Packet, "RS encoding failed"))
}

fn maybe_emit_rs_parity_group(
    parity_context: &ParityContext,
    chunk_idx: usize,
    payload_slice: &[u8],
    rs: &mut RsScratchRef<'_>,
    emit_context: &EmitContext<'_>,
    runtime: &mut EmitRuntime<'_>,
) -> EmitStep {
    if !buffer_rs_shard_and_check_group(parity_context, chunk_idx, payload_slice, rs) {
        return Ok(());
    }
    encode_rs_parity(parity_context, chunk_idx, rs)?;

    let (data_shards, parity_shards) = parity_context.fec_mode.rs_params();
    let chunk_size = usize::from(parity_context.chunk_size_u16);
    let group_start = chunk_idx - chunk_idx % parity_context.fec_group_size;
    for (pi, parity_buf) in rs
        .parity_buffers
        .iter()
        .enumerate()
        .take(usize::from(parity_shards))
    {
        let parity_field = pack_rs_parity_field(data_shards, parity_shards, pi as u8)?;
        let mut header = build_parity_header(parity_context, group_start, parity_field);
        emit_attempts(
            emit_context,
            runtime,
            &mut header,
            &parity_buf[..chunk_size],
        )?;
    }
    Ok(())
}

#[cfg(feature = "tokio")]
async fn maybe_emit_rs_parity_group_async(
    parity_context: &ParityContext,
    chunk_idx: usize,
    payload_slice: &[u8],
    rs: &mut RsScratchRef<'_>,
    emit_context: &TokioEmitContext<'_>,
    runtime: &mut TokioEmitRuntime<'_>,
) -> EmitStep {
    if !buffer_rs_shard_and_check_group(parity_context, chunk_idx, payload_slice, rs) {
        return Ok(());
    }
    encode_rs_parity(parity_context, chunk_idx, rs)?;

    let (data_shards, parity_shards) = parity_context.fec_mode.rs_params();
    let chunk_size = usize::from(parity_context.chunk_size_u16);
    let group_start = chunk_idx - chunk_idx % parity_context.fec_group_size;
    for (pi, parity_buf) in rs
        .parity_buffers
        .iter()
        .enumerate()
        .take(usize::from(parity_shards))
    {
        let parity_field = pack_rs_parity_field(data_shards, parity_shards, pi as u8)?;
        let mut header = build_parity_header(parity_context, group_start, parity_field);
        emit_attempts_async(
            emit_context,
            runtime,
            &mut header,
            &parity_buf[..chunk_size],
        )
        .await?;
    }
    Ok(())
}

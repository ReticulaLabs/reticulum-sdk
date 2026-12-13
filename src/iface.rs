pub mod backbone;
pub mod hdlc;
pub mod ifac;
// Serial / packet-radio interfaces. KISS framing and RNode run over serial
// ports (termios) and are only available with the `serial` feature.
#[cfg(feature = "serial")]
pub mod kiss;
// The LoRa interface's Linux GPIO path needs the (Linux-only) gpio-cdev crate.
#[cfg(feature = "lora")]
pub mod lora;
pub mod modem73;
pub mod reconnect_pacer;
#[cfg(feature = "serial")]
pub mod rnode;
pub mod tcp_client;
pub mod tcp_server;
#[cfg(feature = "serial")]
pub mod serial;
pub mod udp;

use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use portable_atomic::AtomicU64;

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio::sync::mpsc::error::TrySendError;
use tokio::task;
use tokio::io::AsyncWriteExt;
use tokio::time::{self, Duration, Instant};
use tokio_util::sync::CancellationToken;

#[cfg(target_os = "linux")]
use std::os::unix::io::AsRawFd;

use getrandom::SysRng;
use rand_core::{Rng, UnwrapErr};

use crate::buffer::InputBuffer;
use crate::error::RnsError;
use crate::hash::ADDRESS_HASH_SIZE;
use crate::hash::AddressHash;
use crate::hash::Hash;
use crate::iface::ifac::IfacConfig;
use crate::iface::reconnect_pacer::ReconnectPacer;
use crate::packet::{HeaderType, Packet, PacketContext, PacketType, RETICULUM_MAX_HEADER_SIZE};
use crate::serde::Serialize;

pub type InterfaceTxSender = mpsc::Sender<TxMessage>;
pub type InterfaceTxReceiver = mpsc::Receiver<TxMessage>;

pub type InterfaceRxSender = mpsc::Sender<RxMessage>;
pub type InterfaceRxReceiver = mpsc::Receiver<RxMessage>;

// Python Reticulum keeps hardware/interface MTU distinct from the fixed
// interoperable Reticulum packet MTU. Fast interfaces can negotiate higher
// effective transfer sizes later, but the base packet wire format remains 500
// bytes. These constants model interface capacity rather than packet format.
//
// TODO: some of these (such as INTERFACE_TX_QUEUE_CAP could become
// configuration items as reticulum grows. The unlimited max of the Python
// implementation isn't great from a security standpoint.
pub const DEFAULT_HW_MTU: usize = 2048;
pub const MAX_AUTOCONFIGURED_HW_MTU: usize = 524_288;
pub(crate) const DEFAULT_ANNOUNCE_CAP: f64 = 0.06;
const DEFAULT_INTERFACE_TX_QUEUE_CAP: usize = 16_384;
const MAX_QUEUED_ANNOUNCES: usize = 16_384;

// Channel load thresholds to reduce non-essential traffic such as announcements.
// Low == "announce at announce_cap"
// High == "reduce/queue things like announcements to clear space for data"
pub(crate) const CHANNEL_LOAD_LOW_THRESHOLD: f64 = 30.0;
pub(crate) const CHANNEL_LOAD_HIGH_THRESHOLD: f64 = 50.0;

const QUEUE_WARN_THRESHOLD: usize = 1000;
const QUEUE_WARN_INTERVAL: Duration = Duration::from_secs(300);

// --- Ingress burst limiting (ported from Python Reticulum) ---
/// How many timestamps to keep for frequency calculation.
const INGRESS_FREQ_SAMPLES: usize = 48;
/// Announce burst threshold for interfaces < 2 hours old (Hz).
const INGRESS_BURST_FREQ_NEW: f64 = 3.0;
/// Announce burst threshold for established interfaces (Hz).
const INGRESS_BURST_FREQ: f64 = 10.0;
/// Path request burst threshold for new interfaces (Hz).
const INGRESS_PR_BURST_FREQ_NEW: f64 = 3.0;
/// Path request burst threshold for established interfaces (Hz).
const INGRESS_PR_BURST_FREQ: f64 = 8.0;
/// How long burst mode remains active after rate drops below threshold (s).
const INGRESS_BURST_HOLD_S: u64 = 15;
/// Min samples before frequency can be computed.
const INGRESS_DEQUE_MIN_SAMPLE: usize = 2;
/// Frequency decay window: samples older than this are dropped from the
/// frequency calculation, matching Python's `AR_FREQ_DECAY` / `PR_FREQ_DECAY`
/// (10 seconds).  Without it, a slow-trickle interface's deque would grow to
/// hold every historical sample and the computed frequency would no longer
/// reflect the current rate.
const INGRESS_FREQ_DECAY_S: u64 = 10;
/// Egress path-request frequency threshold (Hz). When an interface's
/// outgoing PR rate exceeds this, a warning is logged.
const EGRESS_PR_FREQ: f64 = 5.0;
/// How old an interface must be to be considered "established" (s).
const INGRESS_NEW_TIME_S: u64 = 2 * 60 * 60; // 2 hours
const SATURATED_QUEUE_LOG_INTERVAL: Duration = Duration::from_secs(10);

/// Initial reconnect backoff for client-style interfaces that reconnect on
/// link loss.  Doubles up to [`MAX_RECONNECT_BACKOFF`] on each failed or
/// short-lived connection.
pub(crate) const INITIAL_RECONNECT_BACKOFF: Duration = Duration::from_secs(1);
/// Maximum reconnect backoff for client-style interfaces.
pub(crate) const MAX_RECONNECT_BACKOFF: Duration = Duration::from_secs(30);
/// Number of pacer rejections from a single source IP before that IP is
/// blocklisted and all subsequent connections from it are dropped immediately
/// (without even the backoff check).  Guards the public backbone server
/// against connection-flooding clients.
pub(crate) const RECONNECT_REJECTION_BLOCK_THRESHOLD: usize = 200;
/// Duration a blocklisted IP remains blocked before it is allowed to attempt
/// a connection again.  Matches Python's `BackboneInterface.FAST_FLAP_EXPIRY`.
/// A blocked IP that keeps attempting (and thus keeps getting rejected) stays
/// blocked, mirroring Python's behavior of refreshing the flap window on each
/// teardown.
pub(crate) const RECONNECT_BLOCK_EXPIRY: Duration = Duration::from_secs(12 * 60 * 60);
/// Maximum time a single client-side connect attempt may take before it is
/// abandoned and the reconnect backoff path is engaged.  Prevents a silent
/// (SYN-dropping or firewalled) remote from pinning the interface in a
/// long-lived connect that stalls reconnect pacing and fills the tx queue.
pub(crate) const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Wait until `retry_at` before the next client-side reconnect attempt,
/// waking early on outbound traffic so the transmit channel keeps draining
/// while the interface is down.  Returns `true` if the interface is being
/// shut down and the reconnect loop should exit.
pub(crate) async fn await_reconnect_delay(
    cancel: &CancellationToken,
    tx_channel: &Arc<tokio::sync::Mutex<InterfaceTxReceiver>>,
    retry_at: Instant,
) -> bool {
    loop {
        let mut tx_channel = tx_channel.lock().await;

        tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                return true;
            }
            _ = time::sleep_until(retry_at) => {
                return false;
            }
            Some(_) = tx_channel.recv() => {}
        }
    }
}

/// Advance the reconnect backoff after a client connection drops.
///
/// A connection that stayed up long enough to be considered stable
/// (`>= max`) resets the backoff so a fresh drop recovers quickly, while
/// short-lived connections escalate it to avoid rapid reconnect loops
/// (e.g. against a peer that accepts connections then immediately drops
/// them).  Returns the delay the caller should wait before the next
/// reconnect attempt.
pub(crate) fn reconnect_backoff_after_drop(
    connected_at: Instant,
    backoff: &mut Duration,
    initial: Duration,
    max: Duration,
) -> Duration {
    if connected_at.elapsed() >= max {
        *backoff = initial;
    } else {
        *backoff = max.min(backoff.saturating_mul(2));
    }
    *backoff
}

/// Add random jitter to a reconnect delay so that many clients on the same
/// backoff schedule don't synchronize their reconnect attempts into a
/// thundering herd against a recovering server.  The base delay is never
/// reduced, preserving the storm-prevention pacing, and up to `base` of
/// additional delay is added at random (so the wait lands in
/// `[base, 2*base]`).
pub(crate) fn jitter_reconnect_delay(delay: Duration) -> Duration {
    let base_ms = delay.as_millis() as u64;
    if base_ms == 0 {
        return delay;
    }

    let mut rng = UnwrapErr(SysRng);
    let jitter_ms = rng.next_u64() % (base_ms + 1);
    delay + Duration::from_millis(jitter_ms)
}

/// Wait `delay` (with jitter applied) before the next reconnect attempt,
/// waking early on outbound traffic so the transmit channel keeps draining
/// while the interface is down.  Returns `true` if the interface is being
/// shut down and the reconnect loop should exit.
pub(crate) async fn wait_to_reconnect(
    cancel: &CancellationToken,
    tx_channel: &Arc<tokio::sync::Mutex<InterfaceTxReceiver>>,
    delay: Duration,
) -> bool {
    let retry_at = Instant::now() + jitter_reconnect_delay(delay);
    await_reconnect_delay(cancel, tx_channel, retry_at).await
}

/// Apply TCP socket tuning to client connections: disable Nagle and, on
/// Linux, enable keepalive plus a user-level timeout so dead peers are
/// detected promptly instead of leaving the interface wedged.
pub(crate) fn set_tcp_sockopts(stream: &TcpStream) {
    let _ = stream.set_nodelay(true);

    #[cfg(target_os = "linux")]
    {
        let fd = stream.as_raw_fd();
        let on: libc::c_int = 1;
        let idle: libc::c_int = 5;
        let intvl: libc::c_int = 2;
        let cnt: libc::c_int = 12;
        let uto: libc::c_int = 24_000;
        unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_KEEPALIVE,
                &on as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
            libc::setsockopt(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_KEEPIDLE,
                &idle as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
            libc::setsockopt(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_KEEPINTVL,
                &intvl as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
            libc::setsockopt(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_KEEPCNT,
                &cnt as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
            libc::setsockopt(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_USER_TIMEOUT,
                &uto as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }
}

/// Spawn a task that drains (and discards) outbound messages on a
/// server-style interface whose inbound handling is provided by
/// per-connection child interfaces (e.g. a TCP server that spawns a client
/// per accepted connection).  Without this, outbound traffic would fill the
/// bounded tx queue and stall the transport sender.
pub(crate) fn spawn_tx_drain_task(
    cancel: CancellationToken,
    tx_channel: Arc<tokio::sync::Mutex<InterfaceTxReceiver>>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            if cancel.is_cancelled() {
                break;
            }

            let mut tx_channel = tx_channel.lock().await;

            tokio::select! {
                _ = cancel.cancelled() => {
                    break;
                }
                _ = tx_channel.recv() => {}
            }
        }
    })
}

/// Deadline for a single socket write/flush in a peer-facing TX drain task.
///
/// A connected peer that stops reading will fill its kernel socket buffer;
/// `write_all` then blocks with zero progress for as long as the connection
/// stays up (TCP keepalive defaults are hours).  Without a deadline that
/// write pins the drain task — and keeps its TX queue saturated — forever,
/// which previously contributed to transport head-of-line blocking.  This
/// bounds the stall so the transport reclaims the interface instead.
pub(crate) const TX_WRITE_DEADLINE: Duration = Duration::from_secs(15);

/// Write a pre-encoded frame to a peer stream with a deadline.
///
/// Returns `true` if the interface should be torn down: the write or flush
/// failed, timed out, or the task was cancelled.  Returns `false` once the
/// frame has been fully written.  The caller must `stop.cancel()` and break
/// out of its drain loop when this returns `true`.
///
/// The timeout is only reached when the kernel socket buffer stays full for
/// the whole deadline (i.e. the peer is not reading at all), so it will not
/// false-positive on slow-but-progressing links: `write_all` returns as soon
/// as the kernel has accepted the bytes.
pub(crate) async fn write_frame_with_deadline<W>(
    stream: &mut W,
    frame: &[u8],
    who: &str,
    stop: &CancellationToken,
    cancel: &CancellationToken,
) -> bool
where
    W: tokio::io::AsyncWrite + Unpin,
{
    let write = time::timeout(TX_WRITE_DEADLINE, stream.write_all(frame));
    tokio::select! {
        _ = cancel.cancelled() => return true,
        _ = stop.cancelled() => return true,
        result = write => {
            match result {
                Ok(Ok(())) => {}
                Ok(Err(err)) => {
                    log::debug!("{who}: tx write failed: {err}");
                    return true;
                }
                Err(_) => {
                    log::warn!(
                        "{who}: tx write timed out after {TX_WRITE_DEADLINE:?} (peer not reading); tearing down",
                    );
                    return true;
                }
            }
        }
    }

    let flush = time::timeout(TX_WRITE_DEADLINE, stream.flush());
    tokio::select! {
        _ = cancel.cancelled() => return true,
        _ = stop.cancelled() => return true,
        result = flush => {
            match result {
                Ok(Ok(())) => false,
                Ok(Err(err)) => {
                    log::debug!("{who}: tx flush failed: {err}");
                    true
                }
                Err(_) => {
                    log::warn!(
                        "{who}: tx flush timed out after {TX_WRITE_DEADLINE:?} (peer not reading); tearing down",
                    );
                    true
                }
            }
        }
    }
}

#[derive(Debug, PartialEq, Eq, Copy, Clone)]
pub enum TxMessageType {
    /// Broadcast to every interface, optionally excluding the given one.
    /// `Broadcast(Some(addr))` excludes `addr`; `Broadcast(None)` sends to all.
    Broadcast(Option<AddressHash>),
    /// Send only to the given interface.
    Direct(AddressHash),
    /// Broadcast to every interface *including* the one the packet was
    /// received on, using the given address as the origin for
    /// interface-mode-based announce filtering. This matches the Python
    /// reference implementation, which rebroadcasts received announces on
    /// all interfaces (loop prevention is handled by packet-hash
    /// deduplication and echo counting, not by excluding the ingress
    /// interface).
    BroadcastFrom(AddressHash),
}

#[derive(Debug, PartialEq, Eq, Clone)]
pub struct TxMessage {
    pub tx_type: TxMessageType,
    pub packet: Packet,
}

#[derive(Debug, Clone)]
pub struct RxMessage {
    pub address: AddressHash, // Address of source interface
    pub snr: Option<f32>,     // Signal-to-noise ratio (RNode only)
    pub rssi: Option<i16>,    // Received signal strength (RNode only)
    pub packet: Packet,       // Received packet
}

/// Compute the on-wire size of a packet, matching the formula used by
/// both the data pacer and the announce pacer.
pub(crate) fn packet_wire_len(packet: &Packet) -> usize {
    let transport_size = if packet.header.header_type == HeaderType::Type2 {
        ADDRESS_HASH_SIZE
    } else {
        0
    };
    2 + transport_size + ADDRESS_HASH_SIZE + 1 + packet.data.len()
}

/// Reserve added to an interface's negotiated `hw_mtu` to guarantee a
/// serialized packet of the largest permitted payload always fits in the
/// transmit buffer.  A serialized packet is `RETICULUM_MAX_HEADER_SIZE`
/// (header) + MDU, where the MDU is derived from the MTU after subtracting
/// the minimum header/token overhead — so the serialized length is always
/// below `hw_mtu`, and this header-sized reserve is more than sufficient.
const MAX_PACKET_FRAME_RESERVE: usize = RETICULUM_MAX_HEADER_SIZE;

/// HDLC framing overhead: one leading flag and one trailing flag.
const HDLC_FLAG_OVERHEAD: usize = 2;

/// Compute the TX buffer sizes (in bytes) needed for an interface whose
/// negotiated hardware MTU is `hw_mtu`.
///
/// Returns `(serialized_capacity, hdlc_capacity)`:
/// - `serialized_capacity` is the size of the buffer that holds the
///   serialized (pre-HDLC) packet.  It must fit any packet up to the
///   interface's maximum MTU.
/// - `hdlc_capacity` is the size of the buffer that holds the HDLC-encoded
///   frame.  HDLC escaping can double the frame in the worst case, plus the
///   two flag bytes, so it is sized from the serialized capacity with full
///   escape headroom.  Sizing it to the raw MTU (as a single
///   `MAX_AUTOCONFIGURED_HW_MTU + 2`) would silently overflow (and truncate)
///   frames whose escaped length exceeds the buffer.
///
/// This is driven by the connection's *actual* `hw_mtu` so the buffers scale
/// to every possible incoming packet MTU for that connection while not
/// wasting a full 512 KiB per connection on interfaces that negotiate a
/// smaller MTU.
pub(crate) fn tx_frame_buffer_sizes(hw_mtu: usize) -> (usize, usize) {
    let serialized = hw_mtu.saturating_add(MAX_PACKET_FRAME_RESERVE);
    let hdlc = serialized
        .saturating_mul(2)
        .saturating_add(HDLC_FLAG_OVERHEAD);
    (serialized, hdlc)
}

/// Compute the RX frame-buffer capacity (in bytes) needed to accumulate an
/// incoming HDLC frame of up to `hw_mtu` payload bytes.
///
/// Incoming bytes are the *encoded* HDLC frame, so in the worst case every
/// payload byte is escaped (doubling the frame) plus the two flag bytes.
/// The buffer must be large enough to hold the largest possible incoming
/// frame for the connection's negotiated MTU without truncating it.
pub(crate) fn rx_frame_capacity(hw_mtu: usize) -> usize {
    hw_mtu
        .saturating_mul(2)
        .saturating_add(HDLC_FLAG_OVERHEAD)
}

/// Sleep for a data-pacing delay. Sub-millisecond pacing waits are spun on
/// rather than passed to `tokio::time::sleep`, whose timer wake-up overhead
/// dominates tiny delays. At high packet rates a per-packet timer sleep
/// (even for a few microseconds) throttles throughput far below the intended
/// pacing rate on fast, reliable links.
pub(crate) async fn sleep_pacing(wait: Duration) {
    const SPIN_THRESHOLD: Duration = Duration::from_micros(1000);
    if wait < SPIN_THRESHOLD {
        let deadline = std::time::Instant::now() + wait;
        while std::time::Instant::now() < deadline {
            std::hint::spin_loop();
        }
    } else {
        time::sleep(wait).await;
    }
}

/// Queue length snapshot for a single interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterfaceQueueLength {
    /// Interface address the queue lengths belong to.
    pub address: AddressHash,
    /// Number of outbound packets currently queued for the interface worker.
    pub tx: usize,
    /// Number of forwarded announces waiting in the interface announce pacer.
    pub announce: usize,
    /// Cumulative number of packets sent through this interface.
    pub packets_tx: u64,
    /// Cumulative number of data bytes sent through this interface.
    pub bytes_tx: u64,
    /// Cumulative number of packets received on this interface.
    pub packets_rx: u64,
    /// Cumulative number of data bytes received on this interface.
    pub bytes_rx: u64,
    /// Cumulative microseconds spent in pacing waits for this interface.
    pub pacing_wait_us: u64,
    /// Last computed pacing interval in microseconds (0 if not pacing).
    pub last_pacing_interval_us: u64,
    /// Current channel load as a percentage × 1000 (e.g. 6.9% → 6900).
    pub channel_load: u64,
}

/// Interface metadata for RPC listing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterfaceInfo {
    pub name: String,
    pub interface_type: String,
    pub address: AddressHash,
    pub error_count: u64,
    pub mode: InterfaceMode,
}

/// Per-interface statistics for the RPC `get interface_stats` operation.
///
/// Unlike [`InterfaceInfo`], this carries the traffic counters and queue
/// depths that the Python `rnstatus` utility expects when it queries a shared
/// instance over RPC.
#[derive(Debug, Clone, PartialEq)]
pub struct InterfaceStats {
    pub name: String,
    pub interface_type: String,
    pub address: AddressHash,
    pub error_count: u64,
    pub mode: InterfaceMode,
    /// Cumulative number of packets sent through this interface.
    pub packets_tx: u64,
    /// Cumulative number of data bytes sent through this interface.
    pub bytes_tx: u64,
    /// Cumulative number of packets received on this interface.
    pub packets_rx: u64,
    /// Cumulative number of data bytes received on this interface.
    pub bytes_rx: u64,
    /// Number of outbound packets currently queued for the interface worker.
    pub tx_queue: usize,
    /// Number of forwarded announces waiting in the interface announce pacer.
    pub announce_queue: usize,
    /// Current channel load as a percentage × 1000 (e.g. 6.9% → 6900).
    pub channel_load: u64,
    /// Interface bitrate in bps, if known.
    pub bitrate: Option<f64>,
    /// Hardware MTU, if known.
    pub mtu: Option<usize>,
    /// Interface gravity.
    pub gravity: i64,
}

/// Queue length snapshot for the interface manager.
#[derive(Debug, Default, PartialEq, Eq, Clone)]
pub struct InterfaceQueueLengths {
    /// Number of inbound packets queued from interface workers to transport.
    pub rx: usize,
    /// Per-interface outbound queue lengths.
    pub interfaces: Vec<InterfaceQueueLength>,
}

/// Reconnect-pacer metrics for a single backbone server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamedReconnectPacerMetrics {
    /// Human-readable address/name of the backbone server (e.g. "0.0.0.0:1234").
    pub name: String,
    /// Number of source IPs currently within their backoff window.
    pub entries_in_backoff: usize,
    /// Total number of source IPs tracked by this pacer.
    pub total_tracked_ips: usize,
    /// Number of source IPs blocklisted for exceeding the rejection threshold.
    pub blocked_ips: usize,
    /// Configured initial backoff in milliseconds.
    pub initial_backoff_ms: u64,
    /// Configured maximum backoff in milliseconds.
    pub max_backoff_ms: u64,
    /// Number of rejections that triggers a blocklist.
    pub block_threshold: usize,
    /// Duration (seconds) a blocklist remains effective before it expires.
    pub block_expiry_secs: u64,
}

pub struct InterfaceChannel {
    pub address: AddressHash,
    pub rx_channel: InterfaceRxSender,
    pub tx_channel: InterfaceTxReceiver,
    pub stop: CancellationToken,
    /// Interface Access Code configuration, shared with the interface
    /// manager (`LocalInterface`) so it can be enabled or changed at
    /// runtime and is visible on both the transmit and receive paths.
    pub ifac_config: Arc<Mutex<Option<IfacConfig>>>,
    pub channel_load: Option<Arc<Mutex<f64>>>,
}

impl InterfaceChannel {
    pub fn make_rx_channel(cap: usize) -> (InterfaceRxSender, InterfaceRxReceiver) {
        mpsc::channel(cap)
    }

    pub fn make_tx_channel(cap: usize) -> (InterfaceTxSender, InterfaceTxReceiver) {
        mpsc::channel(cap)
    }

    pub fn new(
        rx_channel: InterfaceRxSender,
        tx_channel: InterfaceTxReceiver,
        address: AddressHash,
        stop: CancellationToken,
    ) -> Self {
        Self {
            address,
            rx_channel,
            tx_channel,
            stop,
            ifac_config: Arc::new(Mutex::new(None)),
            channel_load: None,
        }
    }

    /// Deserialize a received packet buffer and verify the IFAC if this
    /// channel has IFAC configured.
    ///
    /// Returns the parsed `Packet` with the IFAC field stripped and the
    /// IFAC flag cleared (the transport layer does not inspect the IFAC).
    pub fn receive(&self, data: &[u8]) -> Result<Packet, crate::error::RnsError> {
        let config = self.ifac_config.lock().unwrap().clone();
        decode_rx(config.as_ref(), data)
    }

    pub fn set_ifac_config(&mut self, config: Option<IfacConfig>) {
        *self.ifac_config.lock().unwrap() = config;
    }

    /// Current IFAC configuration (a snapshot; the manager may change it).
    pub fn ifac_config(&self) -> Option<IfacConfig> {
        self.ifac_config.lock().unwrap().clone()
    }

    pub fn address(&self) -> &AddressHash {
        &self.address
    }

    pub fn split(self) -> (InterfaceRxSender, InterfaceTxReceiver) {
        (self.rx_channel, self.tx_channel)
    }
}

/// Serialize a packet for transmission on an interface, applying the
/// interface's IFAC mask if configured. Returns the number of bytes
/// written to `buffer`.
///
/// This is the single place where the Python-compatible HKDF packet mask
/// is applied: the packet is serialized with the IFAC flag set and the IFAC
/// field inserted, then the whole frame is XOR-masked in place. When no IFAC
/// is configured this is exactly `packet.serialize()`.
pub fn encode_tx(
    ifac_config: Option<&IfacConfig>,
    packet: &Packet,
    buffer: &mut [u8],
) -> Result<usize, RnsError> {
    // Mirror Python's `Packet.send()`/`Transport._outbound()`: a packet at or
    // above the hop limit must never be transmitted. Python peers reject such
    // frames on unpack, so sending one only wastes bandwidth.
    if packet.header.hops >= crate::packet::HOP_LIMIT {
        log::debug!(
            "iface: refusing to send packet with hop count {} (limit {})",
            packet.header.hops,
            crate::packet::HOP_LIMIT,
        );
        return Err(RnsError::PacketError);
    }

    let mut out = crate::buffer::OutputBuffer::new(buffer);
    packet.serialize(&mut out)?;
    let len = out.offset();

    if let Some(config) = ifac_config {
        config.mask_frame(&mut buffer[..len])?;
    }

    Ok(len)
}

/// Decode a received frame, unmasking and verifying the interface IFAC if
/// configured. Returns the decoded `Packet`.
///
/// When IFAC is configured this inverts `encode_tx` and authenticates the
/// packet (matching Python `Transport.inbound`). When it is not configured,
/// frames that carry the IFAC flag are rejected, because they were produced
/// by a peer on an IFAC-protected interface and must not be processed here.
pub fn decode_rx(
    ifac_config: Option<&IfacConfig>,
    data: &[u8],
) -> Result<Packet, RnsError> {
    if let Some(config) = ifac_config {
        let clean = config.decode_frame(data)?;
        Packet::deserialize(&mut InputBuffer::new(&clean))
    } else {
        // No IFAC configured: drop frames that carry the IFAC flag.
        if !data.is_empty() && data[0] & 0x80 == 0x80 {
            return Err(RnsError::PacketError);
        }
        Packet::deserialize(&mut InputBuffer::new(data))
    }
}

/// Interface modes control how Reticulum handles announce propagation,
/// path discovery and path expiry for a given interface.  These match
/// the modes defined in the Python Reticulum reference implementation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InterfaceMode {
    /// Default mode.  All discovery, meshing and transport functionality
    /// is available.  Paths have the standard expiry time (1 week).
    Full = 0x01,
    /// Intended for interfaces with exactly one reachable peer.
    PointToPoint = 0x02,
    /// Network access point.  Announces are not automatically broadcast
    /// on this interface, and paths have a shorter expiry time (1 day).
    AccessPoint = 0x03,
    /// Roaming (physically mobile) interface.  Paths have a shorter
    /// expiry time (6 hours).
    Roaming = 0x04,
    /// Connects to network segments that are significantly different
    /// from the local one (e.g. a high-speed Internet link from a
    /// LoRa-based network).  Affects announce propagation rules.
    Boundary = 0x05,
    /// Gateway interface that actively discovers unknown paths on
    /// behalf of nodes connected via this interface.
    Gateway = 0x06,
    /// Internal interface – part of a network distinct from any
    /// `Boundary` interface.  Affects announce propagation rules.
    Internal = 0x07,
}

impl InterfaceMode {
    /// Which interface modes a transport node should actively discover
    /// paths for (matching Python's `DISCOVER_PATHS_FOR`).
    pub const DISCOVER_PATHS_FOR: &'static [InterfaceMode] = &[
        InterfaceMode::AccessPoint,
        InterfaceMode::Gateway,
        InterfaceMode::Roaming,
        InterfaceMode::Internal,
    ];

    /// Which interface modes a recursive path request received on a
    /// `Boundary` interface may be forwarded to (matching Python's
    /// `BOUNDARY_SEARCH_MODES`).
    pub const BOUNDARY_SEARCH_MODES: &'static [InterfaceMode] = &[
        InterfaceMode::Boundary,
        InterfaceMode::Gateway,
    ];

    pub fn as_str(&self) -> &'static str {
        match self {
            InterfaceMode::Full => "full",
            InterfaceMode::PointToPoint => "point_to_point",
            InterfaceMode::AccessPoint => "access_point",
            InterfaceMode::Roaming => "roaming",
            InterfaceMode::Boundary => "boundary",
            InterfaceMode::Gateway => "gateway",
            InterfaceMode::Internal => "internal",
        }
    }
}

pub trait Interface {
    fn hw_mtu(&self) -> usize;

    fn name(&self) -> &str {
        ""
    }

    fn interface_type(&self) -> &'static str {
        std::any::type_name::<Self>()
    }

    /// Whether this interface type supports the interface discovery
    /// protocol. When `true`, the interface can be registered with
    /// `Transport::register_discoverable_interface()` to announce its
    /// presence to the network.
    fn supports_discovery(&self) -> bool {
        false
    }

    fn bitrate(&self) -> Option<f64> {
        None
    }

    /// A shared, live-updatable bitrate source (bps as `f64` bits). When an
    /// interface exposes one (e.g. Modem73 derives its bitrate from the TNC
    /// configuration at runtime), data pacing reads the current value on
    /// every send instead of the snapshot taken at registration. Defaults to
    /// `None` (no live updates).
    fn bitrate_source(&self) -> Option<Arc<AtomicU64>> {
        None
    }

    /// The interface mode, which controls announce propagation,
    /// path expiry and discovery behaviour.
    fn interface_mode(&self) -> InterfaceMode {
        InterfaceMode::Full
    }

    /// Interface gravity, used to prefer one interface over another when
    /// the same destination announce is heard on several interfaces at the
    /// same hop count (matching Python's `Interface.gravity`).  Higher
    /// gravity interfaces win.  Defaults to 0.
    fn gravity(&self) -> i64 {
        0
    }

    fn announce_cap(&self) -> f64 {
        DEFAULT_ANNOUNCE_CAP
    }

    /// Whether announces received on an Internal-mode interface should be
    /// forwarded through this interface.  When `false`, announces originating
    /// from an Internal-mode interface are blocked.  Defaults to `true`.
    /// Matches Python's `Interface.announces_from_internal`.
    fn announces_from_internal(&self) -> bool {
        true
    }

    /// Whether path requests received on this interface should be
    /// recursively forwarded to other interfaces when the destination
    /// is unknown.  When `false`, the transport only forwards recursive
    /// path requests if the interface mode is in `DISCOVER_PATHS_FOR`.
    /// Defaults to `false`.  Matches Python's `Interface.recursive_prs`.
    fn recursive_prs(&self) -> bool {
        false
    }

    /// Whether this interface provides its own channel-load measurement
    /// from hardware (e.g. RNode's CCA / CMD_STAT_CHTM).  When `true`,
    /// the interface manager will skip spawning the theoretical channel
    /// load background task that would otherwise overwrite the hardware
    /// measurement.
    fn has_hardware_channel_load(&self) -> bool {
        false
    }

    /// Whether this interface should auto-size its HW_MTU from the bitrate
    /// and participate in link MTU discovery / upgrades.
    fn autoconfigure_mtu(&self) -> bool {
        false
    }

    /// Whether this interface has a user-configured fixed MTU and should
    /// participate in link MTU discovery / upgrades.
    fn fixed_mtu(&self) -> bool {
        false
    }

    /// Returns a shared MTU atomic for live updates. If the interface
    /// updates its HW_MTU at runtime (e.g. Modem73), it should return
    /// `Some(arc)` pointing to the same `Arc<AtomicUsize>` used by
    /// `hw_mtu()`. The default returns `None`, causing the registration
    /// path to snapshot the value returned by `hw_mtu()`.
    fn hw_mtu_source(&self) -> Option<Arc<AtomicUsize>> {
        None
    }
}

pub(crate) fn configured_bitrate(bitrate: f64) -> Option<f64> {
    if bitrate.is_finite() && bitrate > 0.0 {
        Some(bitrate)
    } else {
        None
    }
}

/// Compute the frequency (Hz) of events from a deque of timestamps.
/// Samples older than the decay window are dropped, matching Python's
/// `incoming_announce_frequency`/`incoming_pr_frequency`.
fn ingress_freq(deque: &mut VecDeque<Instant>, now: Instant) -> f64 {
    let n = deque.len();
    if n < INGRESS_DEQUE_MIN_SAMPLE {
        return 0.0;
    }
    let oldest = deque.front().copied().unwrap_or(now);
    let span = now.duration_since(oldest);
    if span > Duration::from_secs(INGRESS_FREQ_DECAY_S) {
        deque.pop_front();
        return ingress_freq(deque, now);
    }
    let span_s = span.as_secs_f64();
    if span_s <= 0.0 {
        return 0.0;
    }
    n as f64 / span_s
}

/// Select the ingress frequency threshold based on the interface age.
/// New interfaces (age < INGRESS_NEW_TIME_S) get a lower threshold.
fn ingress_threshold(created_at: Instant, new_threshold: f64, mature_threshold: f64) -> f64 {
    if Instant::now().duration_since(created_at) < Duration::from_secs(INGRESS_NEW_TIME_S) {
        new_threshold
    } else {
        mature_threshold
    }
}

/// Shared ingress burst recording logic for both announces and path requests.
/// Records a timestamp, computes frequency, evaluates burst state, and returns
/// `true` if the packet should be dropped.
#[allow(clippy::too_many_arguments)]
fn ingress_record_impl(
    freq_deque: &std::sync::Mutex<VecDeque<Instant>>,
    burst_active: &AtomicBool,
    burst_activated: &std::sync::Mutex<Instant>,
    created_at: Instant,
    new_threshold: f64,
    mature_threshold: f64,
) -> bool {
    let now = Instant::now();

    let mut deque = freq_deque.lock().unwrap();
    deque.push_back(now);
    if deque.len() > INGRESS_FREQ_SAMPLES {
        deque.pop_front();
    }

    let freq = ingress_freq(&mut deque, now);
    let threshold = ingress_threshold(created_at, new_threshold, mature_threshold);
    let deque_len = deque.len();
    drop(deque);

    let mut burst_activated = burst_activated.lock().unwrap();

    if burst_active.load(Ordering::Relaxed) {
        if freq < threshold
            && now.duration_since(*burst_activated) > Duration::from_secs(INGRESS_BURST_HOLD_S)
            && deque_len >= INGRESS_DEQUE_MIN_SAMPLE
        {
            burst_active.store(false, Ordering::Relaxed);
            return false;
        }
        true
    } else {
        if freq > threshold {
            burst_active.store(true, Ordering::Relaxed);
            *burst_activated = now;
            return true;
        }
        false
    }
}

/// Shared ingress burst evaluation for periodic cleanup.
fn ingress_evaluate_impl(
    freq_deque: &std::sync::Mutex<VecDeque<Instant>>,
    burst_active: &AtomicBool,
    burst_activated: &std::sync::Mutex<Instant>,
    created_at: Instant,
    new_threshold: f64,
    mature_threshold: f64,
) {
    let now = Instant::now();
    let mut deque = freq_deque.lock().unwrap();
    let freq = ingress_freq(&mut deque, now);
    let threshold = ingress_threshold(created_at, new_threshold, mature_threshold);
    let deque_len = deque.len();
    drop(deque);

    let mut burst_activated = burst_activated.lock().unwrap();

    if burst_active.load(Ordering::Relaxed) {
        if freq < threshold
            && now.duration_since(*burst_activated) > Duration::from_secs(INGRESS_BURST_HOLD_S)
            && deque_len >= INGRESS_DEQUE_MIN_SAMPLE
        {
            burst_active.store(false, Ordering::Relaxed);
        }
    } else {
        if freq > threshold {
            burst_active.store(true, Ordering::Relaxed);
            *burst_activated = now;
        }
    }
}

struct LocalInterface {
    name: String,
    interface_type: String,
    error_counter: AtomicU64,
    address: AddressHash,
    /// If this interface was spawned by a parent (e.g. BackboneClient by
    /// BackboneServer), this field holds the parent's interface address.
    /// Matches Python's `Interface.parent_interface`.  Used for aggregated
    /// ingress burst control and traffic accounting.
    parent_interface: Option<AddressHash>,
    tx_send: InterfaceTxSender,
    stop: CancellationToken,
    announce_pacer: Option<AnnouncePacer>,
    saturated_queue_logger: SaturatedQueueLogger,
    rpc_instance_client: bool,
    /// Hardware MTU atomic, shared with the interface for live updates.
    /// `None` means the interface does not participate in link MTU
    /// discovery / upgrades.
    hw_mtu: Option<Arc<AtomicUsize>>,
    /// Interface Access Code configuration, shared with the interface
    /// (`InterfaceChannel.ifac_config`). When set, outbound packets will
    /// have an Ed25519 IFAC signature attached before transmission.
    ifac_config: Arc<Mutex<Option<IfacConfig>>>,
    /// Interface bitrate in bps, used for data pacing on slow links.
    bitrate: Option<f64>,
    /// Shared bitrate source (`f64` bits) for live pacing updates. When
    /// present, `effective_bitrate()` reads from here on every send instead
    /// of the `bitrate` snapshot.
    bitrate_source: Option<Arc<AtomicU64>>,
    /// Interface mode controlling announce propagation, path expiry
    /// and discovery behaviour.
    mode: InterfaceMode,
    /// Interface gravity: preferred for path selection when the same
    /// destination announce is heard on multiple interfaces at the same
    /// hop count.  Higher gravity wins (matching Python's `Interface.gravity`).
    gravity: i64,
    /// Whether announces from Internal-mode interfaces are forwarded
    /// through this interface.  Matches Python's `announces_from_internal`.
    announces_from_internal: bool,
    /// Whether path requests received on this interface should be
    /// recursively forwarded.  Matches Python's `recursive_prs`.
    recursive_prs: bool,
    /// Timestamp of the last data packet send, used for inter-packet pacing.
    last_data_send: std::sync::Mutex<Instant>,
    /// Cumulative number of packets sent through this interface.
    packets_tx: AtomicU64,
    /// Cumulative number of data bytes sent through this interface.
    bytes_tx: Arc<AtomicU64>,
    /// Cumulative number of packets received on this interface.
    packets_rx: AtomicU64,
    /// Cumulative number of data bytes received on this interface.
    bytes_rx: AtomicU64,
    /// Cumulative microseconds spent in pacing waits for this interface.
    pacing_wait_us: AtomicU64,
    /// Last computed pacing interval in microseconds.
    last_pacing_interval_us: AtomicU64,

    // --- Ingress burst limiting state ---
    /// When this interface was created, used to distinguish new vs established
    /// interfaces for ingress burst threshold selection.
    ingress_created_at: Instant,
    /// Timestamps of recently received announces for frequency tracking.
    ia_freq_deque: std::sync::Mutex<VecDeque<Instant>>,
    /// Timestamps of recently received path requests for frequency tracking.
    ip_freq_deque: std::sync::Mutex<VecDeque<Instant>>,
    /// Whether announce burst limiting is currently active.
    ingress_burst_active: AtomicBool,
    /// When the current announce burst was activated.
    ingress_burst_activated: std::sync::Mutex<Instant>,
    /// Whether path-request burst limiting is currently active.
    ingress_pr_burst_active: AtomicBool,
    /// When the current PR burst was activated.
    ingress_pr_burst_activated: std::sync::Mutex<Instant>,

    // --- Egress path-request tracking ---
    /// Timestamps of recently sent path requests for frequency tracking.
    op_freq_deque: std::sync::Mutex<VecDeque<Instant>>,

    // --- Inactivity reclamation ---
    /// Whether this interface is permanent (a configured/spawned interface)
    /// and must never be reclaimed by the inactivity sweep.  Transient
    /// per-connection child interfaces (e.g. per-connection TcpClient /
    /// BackboneClient) are `false` and are reclaimed when idle for
    /// `cleanup_inactive`'s grace period.
    permanent: bool,
    /// Timestamp of the last inbound or outbound data activity on this
    /// interface.  Updated on outbound send (`send_flush`) and inbound
    /// receive (`record_interface_activity`).  Used by the inactivity
    /// sweep to decide whether a transient interface is still alive.
    last_activity: Mutex<Instant>,
}

impl LocalInterface {
    /// The bitrate used for data pacing. Reads the live shared source when
    /// the interface exposes one (see `Interface::bitrate_source`), otherwise
    /// falls back to the `bitrate` snapshot taken at registration.
    fn effective_bitrate(&self) -> Option<f64> {
        if let Some(source) = &self.bitrate_source {
            configured_bitrate(f64::from_bits(source.load(Ordering::Relaxed)))
        } else {
            self.bitrate
        }
    }
}

#[derive(Clone)]
struct SaturatedQueueLogger {
    iface: AddressHash,
    state: Arc<tokio::sync::Mutex<SaturatedQueueLogState>>,
}

struct SaturatedQueueLogState {
    next_log_at: Instant,
    suppressed: usize,
}

impl SaturatedQueueLogger {
    fn new(iface: AddressHash) -> Self {
        Self {
            iface,
            state: Arc::new(tokio::sync::Mutex::new(SaturatedQueueLogState {
                next_log_at: Instant::now(),
                suppressed: 0,
            })),
        }
    }

    async fn warn_drop(&self, tx_type: TxMessageType) {
        let mut state = self.state.lock().await;
        let now = Instant::now();
        if now < state.next_log_at {
            state.suppressed += 1;
            return;
        }

        let suppressed = state.suppressed;
        state.suppressed = 0;
        state.next_log_at = now + SATURATED_QUEUE_LOG_INTERVAL;
        drop(state);

        if suppressed > 0 {
            log::warn!(
                "iface: dropping outbound packet for saturated interface queue iface={} tx_type={:?} suppressed_drops={}",
                self.iface,
                tx_type,
                suppressed
            );
        } else {
            log::warn!(
                "iface: dropping outbound packet for saturated interface queue iface={} tx_type={:?}",
                self.iface,
                tx_type
            );
        }
    }
}

#[derive(Clone)]
struct AnnouncePacer {
    bitrate: f64,
    announce_cap: f64,
    channel_load: Option<Arc<Mutex<f64>>>,
    iface: Option<AddressHash>,
    state: Arc<tokio::sync::Mutex<AnnouncePacerState>>,
}

struct AnnouncePacerState {
    announce_allowed_at: Instant,
    /// Hop-prioritized queue of queued announces.  The tuple orders by hop
    /// count first, then by the destination's original enqueue order, so the
    /// lowest-hop announce is selected in O(log n) without scanning the queue.
    announce_queue: BTreeSet<(u8, u64, AddressHash)>,
    /// Queued announce messages alongside the pacing interval computed
    /// at enqueue time, so the dequeue path can read it without re-
    /// acquiring the channel_load mutex inside wait_time().
    announce_data: HashMap<AddressHash, QueuedAnnounce>,
    next_order: u64,
    timer_active: bool,
    next_queue_warn_at: Instant,
    last_queue_warn_len: usize,
}

struct QueuedAnnounce {
    message: TxMessage,
    wait_time: Duration,
    hops: u8,
    /// First-enqueue order, preserved across updates so packets at the same
    /// hop count retain FIFO ordering, matching the previous VecDeque queue.
    order: u64,
}

impl AnnouncePacer {
    fn new(bitrate: f64, announce_cap: f64) -> Self {
        Self {
            bitrate,
            announce_cap,
            channel_load: None,
            iface: None,
            state: Arc::new(tokio::sync::Mutex::new(AnnouncePacerState {
                announce_allowed_at: Instant::now(),
                announce_queue: BTreeSet::new(),
                announce_data: HashMap::new(),
                next_order: 0,
                timer_active: false,
                next_queue_warn_at: Instant::now(),
                last_queue_warn_len: 0,
            })),
        }
    }

    fn set_iface(&mut self, addr: AddressHash) {
        self.iface = Some(addr);
    }

    fn with_channel_load(mut self, load: Arc<Mutex<f64>>) -> Self {
        self.channel_load = Some(load);
        self
    }

    fn effective_announce_cap(&self) -> f64 {
        match &self.channel_load {
            Some(load) => {
                let load = *load.lock().unwrap();
                if load < CHANNEL_LOAD_LOW_THRESHOLD {
                    self.announce_cap
                } else if load < CHANNEL_LOAD_HIGH_THRESHOLD {
                    let factor = 1.0
                        - (0.9 * (load - CHANNEL_LOAD_LOW_THRESHOLD)
                            / (CHANNEL_LOAD_HIGH_THRESHOLD - CHANNEL_LOAD_LOW_THRESHOLD));
                    self.announce_cap * factor
                } else {
                    self.announce_cap * 0.1
                }
            }
            None => self.announce_cap,
        }
    }

    fn wait_time(&self, packet: &Packet) -> Option<Duration> {
        if self.bitrate <= 0.0 || self.announce_cap <= 0.0 {
            return None;
        }

        let transport_len = match packet.header.header_type {
            HeaderType::Type1 => 0,
            HeaderType::Type2 => {
                packet.transport.as_ref()?;
                ADDRESS_HASH_SIZE
            }
        };
        let packet_len = 2 + transport_len + ADDRESS_HASH_SIZE + 1 + packet.data.len();
        let tx_time = (packet_len as f64 * 8.0) / self.bitrate;

        Some(Duration::from_secs_f64(tx_time / self.effective_announce_cap()))
    }

    fn should_pace(message: &TxMessage) -> bool {
        message.packet.header.packet_type == PacketType::Announce && message.packet.header.hops > 0
    }

    async fn queue_len(&self) -> usize {
        self.state.lock().await.announce_data.len()
    }

    async fn send(
        &self,
        tx_send: InterfaceTxSender,
        stop: CancellationToken,
        saturated_queue_logger: SaturatedQueueLogger,
        message: TxMessage,
    ) {
        let Some(wait_time) = self.wait_time(&message.packet) else {
            send_or_drop(&tx_send, message, Some(&saturated_queue_logger)).await;
            return;
        };

        let mut state = self.state.lock().await;
        let now = Instant::now();
        if state.announce_queue.is_empty() && now >= state.announce_allowed_at {
            state.announce_allowed_at = now + wait_time;
            drop(state);

            send_or_drop(&tx_send, message, Some(&saturated_queue_logger)).await;
            return;
        }

        let dest = message.packet.destination;
        let hops = message.packet.header.hops;

        if let Some((old_hops, order)) = state
            .announce_data
            .get(&dest)
            .map(|entry| (entry.hops, entry.order))
        {
            // Update in place.  Keep the original enqueue order to preserve
            // FIFO ordering among packets at the same hop count.  Only touch
            // the priority queue when the hop count actually changes.
            if old_hops != hops {
                state.announce_queue.remove(&(old_hops, order, dest));
                state.announce_queue.insert((hops, order, dest));
            }
            state.announce_data.insert(
                dest,
                QueuedAnnounce {
                    message,
                    wait_time,
                    hops,
                    order,
                },
            );
        } else if state.announce_data.len() < MAX_QUEUED_ANNOUNCES {
            let order = state.next_order;
            state.next_order = state.next_order.wrapping_add(1);
            state.announce_queue.insert((hops, order, dest));
            state.announce_data.insert(
                dest,
                QueuedAnnounce {
                    message,
                    wait_time,
                    hops,
                    order,
                },
            );
        }

        let qlen = state.announce_data.len();
        if qlen >= QUEUE_WARN_THRESHOLD
            && qlen > state.last_queue_warn_len
            && now >= state.next_queue_warn_at
        {
            state.next_queue_warn_at = now + QUEUE_WARN_INTERVAL;
            state.last_queue_warn_len = qlen;
            let iface = self.iface.map(|a| a.to_string()).unwrap_or_default();
            let pkt_time = (44.0_f64 * 8.0) / self.bitrate;
            let drain = self.effective_announce_cap() / pkt_time;
            log::warn!(
                "iface {}: announce backlog {} entries, cap={:.0}% ({:.0}% effective), drain={:.1}/s",
                iface, qlen,
                self.announce_cap * 100.0,
                self.effective_announce_cap() * 100.0,
                drain,
            );
        }

        if !state.timer_active {
            state.timer_active = true;
            task::spawn(process_announce_queue(
                self.clone(),
                tx_send,
                stop,
                saturated_queue_logger,
            ));
        }
    }
}

async fn process_announce_queue(
    pacer: AnnouncePacer,
    tx_send: InterfaceTxSender,
    stop: CancellationToken,
    saturated_queue_logger: SaturatedQueueLogger,
) {
    loop {
        if stop.is_cancelled() {
            let mut state = pacer.state.lock().await;
            state.timer_active = false;
            return;
        }

        let next_message = {
            let mut state = pacer.state.lock().await;
            let now = Instant::now();
            if now < state.announce_allowed_at {
                let wait_time = state.announce_allowed_at - now;
                drop(state);
                time::sleep(wait_time).await;
                continue;
            }

            // Pop the queued announce with the lowest hop count, matching
            // Python's hop-prioritized announce queue.  The BTreeSet orders by
            // (hops, enqueue order), so this is O(log n) instead of scanning
            // every queued destination.
            let next_key = state.announce_queue.pop_first();
            let next = next_key.and_then(|(_, _, dest)| state.announce_data.remove(&dest));

            match next {
                Some(queued) => {
                    state.announce_allowed_at = now + queued.wait_time;
                    Some(queued.message)
                }
                None => {
                    state.timer_active = false;
                    None
                }
            }
        };

        let Some(message) = next_message else {
            return;
        };

        send_or_drop(&tx_send, message, Some(&saturated_queue_logger)).await;
    }
}

/// Enqueue a message on an interface's TX queue, dropping it immediately if
/// the queue is full.  This must never block: the transport main loop and the
/// announce pacer call this from the transport's critical path, and blocking
/// here (even briefly) on a saturated interface would stall the entire
/// transport (head-of-line blocking).  A queue that is full at `try_send`
/// time is not going to free up within a bounded wait, so the packet is
/// dropped immediately and the drop is logged.
async fn send_or_drop(
    tx_send: &InterfaceTxSender,
    message: TxMessage,
    saturated_queue_logger: Option<&SaturatedQueueLogger>,
) {
    match tx_send.try_send(message) {
        Ok(()) => {}
        Err(TrySendError::Full(message)) => {
            let tx_type = message.tx_type;
            if let Some(logger) = saturated_queue_logger {
                logger.warn_drop(tx_type).await;
            } else {
                log::warn!(
                    "iface: dropping outbound packet for saturated interface queue tx_type={:?}",
                    tx_type
                );
            }
        }
        Err(TrySendError::Closed(_)) => {
            log::trace!("iface: dropping outbound packet for closed interface queue");
        }
    }
}

/// Background task that periodically computes a theoretical channel load
/// for interfaces with a known bitrate but no hardware channel-load
/// measurement.  The load is derived from recent TX activity:
///
///   airtime = (bytes_sent * 8) / bitrate
///   load_pct = airtime / sample_interval * 100
///
/// The result is written to the shared `channel_load` mutex so that both
/// the announce pacer and metrics collection see a non-zero value.
async fn theoretical_channel_load_task(
    channel_load: Arc<Mutex<f64>>,
    bytes_tx: Arc<AtomicU64>,
    bitrate: f64,
    stop: CancellationToken,
) {
    const SAMPLE_INTERVAL: Duration = Duration::from_secs(15);
    let mut last_bytes = bytes_tx.load(Ordering::Relaxed);
    let mut timer = time::interval(SAMPLE_INTERVAL);

    // Skip the immediate first tick so we have a real delta.
    timer.tick().await;

    loop {
        tokio::select! {
            biased;
            _ = stop.cancelled() => return,
            _ = timer.tick() => {},
        }

        let current_bytes = bytes_tx.load(Ordering::Relaxed);
        let delta_bytes = current_bytes - last_bytes;
        last_bytes = current_bytes;

        if delta_bytes == 0 {
            *channel_load.lock().unwrap() = 0.0;
        } else {
            let airtime_s = (delta_bytes as f64 * 8.0) / bitrate;
            let load_pct = (airtime_s / SAMPLE_INTERVAL.as_secs_f64()) * 100.0;
            *channel_load.lock().unwrap() = load_pct.clamp(0.0, 100.0);
        }
    }
}

pub struct InterfaceContext<T: Interface> {
    pub inner: Arc<Mutex<T>>,
    pub channel: InterfaceChannel,
    pub cancel: CancellationToken,
}

pub struct InterfaceManager {
    counter: usize,
    rx_recv: Arc<tokio::sync::Mutex<InterfaceRxReceiver>>,
    rx_send: InterfaceRxSender,
    cancel: CancellationToken,
    ifaces: Vec<LocalInterface>,
    /// Maps interface address → index into `ifaces` for O(1) lookups.
    /// Rebuilt after any removal that shifts indices.
    iface_index: HashMap<AddressHash, usize>,
    /// Set of destination hashes that are registered locally on this node.
    /// Used to exempt local destinations from interface-mode filtering.
    local_destinations: HashSet<AddressHash>,
    /// Registered reconnect pacers (keyed by backbone server address).
    reconnect_pacers: Vec<(String, Arc<Mutex<ReconnectPacer>>)>,
}

impl InterfaceManager {
    pub fn new(rx_cap: usize) -> Self {
        let (rx_send, rx_recv) = InterfaceChannel::make_rx_channel(rx_cap);
        let rx_recv = Arc::new(tokio::sync::Mutex::new(rx_recv));

        Self {
            counter: 0,
            rx_recv,
            rx_send,
            cancel: CancellationToken::new(),
            ifaces: Vec::new(),
            iface_index: HashMap::new(),
            local_destinations: HashSet::new(),
            reconnect_pacers: Vec::new(),
        }
    }

    pub fn new_channel(&mut self, tx_cap: usize) -> InterfaceChannel {
        self.new_channel_with_pacer(tx_cap, None, false, None, None, None, None, InterfaceMode::Full, 0, true, false, true, Arc::new(Mutex::new(0.0)), Arc::new(AtomicU64::new(0)), String::new(), String::new())
    }

    fn new_channel_with_pacer(
        &mut self,
        tx_cap: usize,
        announce_pacer: Option<AnnouncePacer>,
        rpc_instance_client: bool,
        hw_mtu: Option<Arc<AtomicUsize>>,
        ifac_config: Option<IfacConfig>,
        bitrate: Option<f64>,
        bitrate_source: Option<Arc<AtomicU64>>,
        mode: InterfaceMode,
        gravity: i64,
        announces_from_internal: bool,
        recursive_prs: bool,
        permanent: bool,
        channel_load: Arc<Mutex<f64>>,
        bytes_tx: Arc<AtomicU64>,
        name: String,
        interface_type: String,
    ) -> InterfaceChannel {
        self.counter += 1;

        let counter_bytes = self.counter.to_le_bytes();
        let address = AddressHash::new_from_hash(&Hash::new_from_slice(&counter_bytes[..]));

        let (tx_send, tx_recv) = InterfaceChannel::make_tx_channel(tx_cap);

        log::debug!(
            "iface: create channel {} hw_mtu={:?}",
            address,
            hw_mtu.as_ref().map(|m| m.load(Ordering::Relaxed))
        );

        let announce_pacer = announce_pacer.map(|mut p| { p.set_iface(address); p });

        let stop = CancellationToken::new();

        // Share the IFAC configuration between the manager-side LocalInterface
        // and the interface task (via InterfaceChannel), so enabling or
        // changing it at runtime affects both the transmit and receive paths.
        let ifac_config = Arc::new(Mutex::new(ifac_config));

        self.ifaces.push(LocalInterface {
            name,
            interface_type,
            error_counter: AtomicU64::new(0),
            address,
            parent_interface: None,
            tx_send,
            stop: stop.clone(),
            announce_pacer,
            saturated_queue_logger: SaturatedQueueLogger::new(address),
            rpc_instance_client,
            hw_mtu,
            ifac_config: ifac_config.clone(),
            bitrate,
            bitrate_source,
            mode,
            gravity,
            announces_from_internal,
            recursive_prs,
            ingress_created_at: Instant::now(),
            last_data_send: std::sync::Mutex::new(Instant::now()),
            packets_tx: AtomicU64::new(0),
            bytes_tx,
            packets_rx: AtomicU64::new(0),
            bytes_rx: AtomicU64::new(0),
            pacing_wait_us: AtomicU64::new(0),
            last_pacing_interval_us: AtomicU64::new(0),
            ia_freq_deque: std::sync::Mutex::new(VecDeque::with_capacity(INGRESS_FREQ_SAMPLES)),
            ip_freq_deque: std::sync::Mutex::new(VecDeque::with_capacity(INGRESS_FREQ_SAMPLES)),
            ingress_burst_active: AtomicBool::new(false),
            ingress_burst_activated: std::sync::Mutex::new(Instant::now()),
            ingress_pr_burst_active: AtomicBool::new(false),
            ingress_pr_burst_activated: std::sync::Mutex::new(Instant::now()),
            op_freq_deque: std::sync::Mutex::new(VecDeque::with_capacity(INGRESS_FREQ_SAMPLES)),
            permanent,
            last_activity: Mutex::new(Instant::now()),
        });

        self.iface_index.insert(address, self.ifaces.len() - 1);

        InterfaceChannel {
            rx_channel: self.rx_send.clone(),
            tx_channel: tx_recv,
            address,
            stop,
            ifac_config,
            channel_load: Some(channel_load),
        }
    }

    pub fn new_context<T: Interface>(&mut self, inner: T) -> InterfaceContext<T> {
        self.new_context_with_options(inner, false, None, true)
    }

    fn new_context_with_options<T: Interface>(
        &mut self,
        inner: T,
        rpc_instance_client: bool,
        ifac_config: Option<IfacConfig>,
        permanent: bool,
    ) -> InterfaceContext<T> {
        let bitrate = inner.bitrate();
        let bitrate_source = inner.bitrate_source();
        let announce_cap = inner.announce_cap();
        let channel_load = Arc::new(Mutex::new(0.0));
        let announce_pacer = bitrate
            .filter(|bitrate| *bitrate > 0.0 && announce_cap > 0.0)
            .map(|bitrate| AnnouncePacer::new(bitrate, announce_cap).with_channel_load(channel_load.clone()));
        let hw_mtu = if inner.autoconfigure_mtu() || inner.fixed_mtu() {
            Some(
                inner
                    .hw_mtu_source()
                    .unwrap_or_else(|| Arc::new(AtomicUsize::new(inner.hw_mtu()))),
            )
        } else {
            None
        };
        let mode = inner.interface_mode();
        let gravity = inner.gravity();
        let announces_from_internal = inner.announces_from_internal();
        let recursive_prs = inner.recursive_prs();
        let bytes_tx = Arc::new(AtomicU64::new(0));
        let iface_name = inner.name().to_string();
        let iface_type = inner.interface_type().to_string();
        let channel = self.new_channel_with_pacer(
            DEFAULT_INTERFACE_TX_QUEUE_CAP,
            announce_pacer,
            rpc_instance_client,
            hw_mtu,
            ifac_config,
            configured_bitrate(bitrate.unwrap_or(0.0)),
            bitrate_source,
            mode,
            gravity,
            announces_from_internal,
            recursive_prs,
            permanent,
            channel_load.clone(),
            bytes_tx.clone(),
            iface_name,
            iface_type,
        );

        // Spawn a background task that periodically calculates theoretical
        // channel load from recent TX activity for interfaces with a known
        // bitrate but no hardware channel-load measurement (e.g. RNode's
        // CCA provides its own).  The result is written to the shared
        // channel_load mutex so that both the announce pacer and metrics
        // collection see a non-zero value.
        if let Some(bitrate) = bitrate.filter(|b| *b > 0.0) {
            if !inner.has_hardware_channel_load() {
                let stop = channel.stop.clone();
                task::spawn(theoretical_channel_load_task(
                    channel_load,
                    bytes_tx,
                    bitrate,
                    stop,
                ));
            }
        }

        let inner = Arc::new(Mutex::new(inner));

        let context = InterfaceContext::<T> {
            inner: inner.clone(),
            channel,
            cancel: self.cancel.clone(),
        };

        context
    }

    pub fn spawn<T: Interface, F, R>(&mut self, inner: T, worker: F) -> AddressHash
    where
        F: FnOnce(InterfaceContext<T>) -> R,
        R: std::future::Future<Output = ()> + Send + 'static,
        R::Output: Send + 'static,
    {
        let context = self.new_context(inner);
        let address = context.channel.address().clone();

        task::spawn(worker(context));

        address
    }

    /// Spawn an interface with an explicit Interface Access Code
    /// configuration. This is used by interfaces that spawn child
    /// interfaces (e.g. `TcpServer` spawning per-connection `TcpClient`s)
    /// so the child inherits the parent's IFAC configuration: `ifac_size` /
    /// `ifac_netname` / `ifac_netkey` are copied to spawned clients.
    pub fn spawn_with_ifac_config<T: Interface, F, R>(
        &mut self,
        inner: T,
        worker: F,
        ifac_config: Option<IfacConfig>,
    ) -> AddressHash
    where
        F: FnOnce(InterfaceContext<T>) -> R,
        R: std::future::Future<Output = ()> + Send + 'static,
        R::Output: Send + 'static,
    {
        let context = self.new_context_with_options(inner, false, ifac_config, false);
        let address = context.channel.address().clone();

        task::spawn(worker(context));

        address
    }

    pub fn spawn_rpc_instance_client<T: Interface, F, R>(
        &mut self,
        inner: T,
        worker: F,
    ) -> AddressHash
    where
        F: FnOnce(InterfaceContext<T>) -> R,
        R: std::future::Future<Output = ()> + Send + 'static,
        R::Output: Send + 'static,
    {
        let context = self.new_context_with_options(inner, true, None, false);
        let address = context.channel.address().clone();

        task::spawn(worker(context));

        address
    }

    pub fn receiver(&self) -> Arc<tokio::sync::Mutex<InterfaceRxReceiver>> {
        self.rx_recv.clone()
    }

    /// Returns current interface queue lengths for metrics collection.
    pub async fn queue_lengths(&self) -> InterfaceQueueLengths {
        let mut interfaces = Vec::with_capacity(self.ifaces.len());

        for iface in &self.ifaces {
            if iface.stop.is_cancelled() {
                continue;
            }

            let channel_load = match &iface.announce_pacer {
                Some(pacer) => pacer.channel_load.as_ref().map(|cl| {
                    (*cl.lock().unwrap() * 1000.0) as u64
                }).unwrap_or(0),
                None => 0,
            };
            interfaces.push(InterfaceQueueLength {
                address: iface.address,
                tx: channel_queue_len(&iface.tx_send),
                announce: match &iface.announce_pacer {
                    Some(pacer) => pacer.queue_len().await,
                    None => 0,
                },
                packets_tx: iface.packets_tx.load(Ordering::Relaxed),
                bytes_tx: iface.bytes_tx.load(Ordering::Relaxed),
                packets_rx: iface.packets_rx.load(Ordering::Relaxed),
                bytes_rx: iface.bytes_rx.load(Ordering::Relaxed),
                pacing_wait_us: iface.pacing_wait_us.load(Ordering::Relaxed),
                last_pacing_interval_us: iface.last_pacing_interval_us.load(Ordering::Relaxed),
                channel_load,
            });
        }

        InterfaceQueueLengths {
            rx: channel_queue_len(&self.rx_send),
            interfaces,
        }
    }

    pub fn cleanup(&mut self) {
        self.ifaces.retain(|iface| !iface.stop.is_cancelled());
        self.iface_index.clear();
        for (idx, iface) in self.ifaces.iter().enumerate() {
            self.iface_index.insert(iface.address, idx);
        }
    }

    /// Record inbound data activity on an interface (called from the transport
    /// main RX loop whenever a packet is received on the interface).  This
    /// keeps the interface's `last_activity` fresh so the inactivity sweep
    /// does not reclaim a transient interface that is still exchanging data.
    pub fn record_interface_activity(&self, address: &AddressHash) {
        let Some(iface) = self.iface_by_address(address) else {
            return;
        };
        *iface.last_activity.lock().unwrap() = Instant::now();
    }

    /// Record a received packet and its on-wire size for an interface.
    ///
    /// This performs the same activity refresh as
    /// [`Self::record_interface_activity`] and additionally increments the
    /// per-interface RX counters exposed via RPC and Prometheus metrics.
    pub fn record_interface_rx(&self, address: &AddressHash, bytes: usize) {
        let Some(iface) = self.iface_by_address(address) else {
            return;
        };
        iface.packets_rx.fetch_add(1, Ordering::Relaxed);
        iface.bytes_rx.fetch_add(bytes as u64, Ordering::Relaxed);
        *iface.last_activity.lock().unwrap() = Instant::now();
    }

    /// Reclaim transient (non-permanent) interfaces that have had no data
    /// activity for at least `grace`, even if their `stop` token was never
    /// cancelled (e.g. a peer that vanished without a clean disconnect).
    ///
    /// - `permanent` interfaces (configured/spawned) are never touched.
    /// - Interfaces whose `stop` is already cancelled are left for `cleanup`.
    /// - Active (recently trafficked) transient interfaces are left alone so
    ///   idle-but-alive peers survive; they are only reclaimed after `grace`
    ///   of genuine inactivity.
    ///
    /// Returns the number of interfaces reclaimed.
    pub fn cleanup_inactive(&mut self, grace: Duration) -> usize {
        let now = Instant::now();
        let before = self.ifaces.len();
        self.ifaces.retain(|iface| {
            if iface.permanent || iface.stop.is_cancelled() {
                return true;
            }
            let idle = now.duration_since(*iface.last_activity.lock().unwrap());
            if idle >= grace {
                iface.stop.cancel();
                false
            } else {
                true
            }
        });
        self.iface_index.clear();
        for (idx, iface) in self.ifaces.iter().enumerate() {
            self.iface_index.insert(iface.address, idx);
        }
        before - self.ifaces.len()
    }

    /// Register a reconnect pacer for a backbone server.
    /// The pacer will be included in transport metrics snapshots.
    pub(crate) fn register_reconnect_pacer(&mut self, name: String, pacer: Arc<Mutex<ReconnectPacer>>) {
        self.reconnect_pacers.push((name, pacer));
    }

    /// Unregister a previously registered reconnect pacer by name.
    pub(crate) fn unregister_reconnect_pacer(&mut self, name: &str) {
        self.reconnect_pacers.retain(|(n, _)| n != name);
    }

    /// Collect reconnect-pacer metrics from all registered backbone servers.
    pub fn reconnect_pacer_metrics(&self) -> Vec<NamedReconnectPacerMetrics> {
        self.reconnect_pacers
            .iter()
            .map(|(name, pacer)| {
                let metrics = pacer.lock().unwrap().metrics();
                NamedReconnectPacerMetrics {
                    name: name.clone(),
                    entries_in_backoff: metrics.entries_in_backoff,
                    total_tracked_ips: metrics.total_tracked_ips,
                    blocked_ips: metrics.blocked_ips,
                    initial_backoff_ms: metrics.initial_backoff_ms,
                    max_backoff_ms: metrics.max_backoff_ms,
                    block_threshold: metrics.block_threshold,
                    block_expiry_secs: metrics.block_expiry_secs,
                }
            })
            .collect()
    }

    /// Record an incoming announce on an interface and return `true` if the
    /// announce should be dropped due to ingress burst limiting.
    /// Only applied to interfaces with a known bitrate (slow links).
    /// Matches Python's aggregated ingress control: if the interface has a
    /// parent, and any sibling (same parent) is in burst state, the burst
    /// is considered active across the group (BackboneInterface.py:165).
    pub fn ingress_record_announce(&self, address: &AddressHash) -> bool {
        let Some(iface) = self.iface_by_address(address) else {
            return false;
        };
        if iface.effective_bitrate().is_none() {
            return false;
        }

        ingress_record_impl(
            &iface.ia_freq_deque,
            &iface.ingress_burst_active,
            &iface.ingress_burst_activated,
            iface.ingress_created_at,
            INGRESS_BURST_FREQ_NEW,
            INGRESS_BURST_FREQ,
        )
    }

    /// Record an incoming path request on an interface and return `true`
    /// if it should be dropped due to ingress burst limiting.
    /// Only applied to interfaces with a known bitrate (slow links).
    /// Uses the same sibling-aggregation pattern as `ingress_record_announce`.
    pub fn ingress_record_pr(&self, address: &AddressHash) -> bool {
        let Some(iface) = self.iface_by_address(address) else {
            return false;
        };
        if iface.effective_bitrate().is_none() {
            return false;
        }

        ingress_record_impl(
            &iface.ip_freq_deque,
            &iface.ingress_pr_burst_active,
            &iface.ingress_pr_burst_activated,
            iface.ingress_created_at,
            INGRESS_PR_BURST_FREQ_NEW,
            INGRESS_PR_BURST_FREQ,
        )
    }

    /// Evaluate and update ingress burst state for all interfaces.
    /// Should be called periodically (e.g. every ~10 seconds).
    pub fn ingress_evaluate_all(&self) {
        for iface in &self.ifaces {
            if iface.stop.is_cancelled() || iface.effective_bitrate().is_none() {
                continue;
            }

            ingress_evaluate_impl(
                &iface.ia_freq_deque,
                &iface.ingress_burst_active,
                &iface.ingress_burst_activated,
                iface.ingress_created_at,
                INGRESS_BURST_FREQ_NEW,
                INGRESS_BURST_FREQ,
            );

            ingress_evaluate_impl(
                &iface.ip_freq_deque,
                &iface.ingress_pr_burst_active,
                &iface.ingress_pr_burst_activated,
                iface.ingress_created_at,
                INGRESS_PR_BURST_FREQ_NEW,
                INGRESS_PR_BURST_FREQ,
            );
        }
    }

    /// Record an outgoing path request on this interface and return
    /// `true` if the egress PR frequency exceeds `EGRESS_PR_FREQ` (5
    /// Hz), indicating excessive outgoing PR activity.
    pub fn egress_record_pr(&self, address: &AddressHash) -> bool {
        let Some(iface) = self.iface_by_address(address) else {
            return false;
        };

        let now = Instant::now();

        // Prune entries older than the decay window
        {
            let mut deque = iface.op_freq_deque.lock().unwrap();
            deque.push_back(now);
            if deque.len() > INGRESS_FREQ_SAMPLES {
                deque.pop_front();
            }
        }

        let freq = {
            let mut deque = iface.op_freq_deque.lock().unwrap();
            ingress_freq(&mut deque, now)
        };

        freq > EGRESS_PR_FREQ
    }

    /// Sweep stale outgoing PR timestamps for all interfaces.
    pub fn egress_evaluate_all(&self) {
        let now = Instant::now();
        for iface in &self.ifaces {
            if iface.stop.is_cancelled() {
                continue;
            }
            let mut deque = iface.op_freq_deque.lock().unwrap();
            // Remove entries older than the decay window (10 seconds).
            while let Some(&t) = deque.front() {
                if now.duration_since(t).as_secs_f64() > 10.0 {
                    deque.pop_front();
                } else {
                    break;
                }
            }
        }
    }

    /// Register a destination hash as locally owned.  Local destinations
    /// are exempt from certain interface-mode announce filtering rules
    /// (matching Python's `local_destination` check in `Transport.outbound()`).
    pub fn add_local_destination(&mut self, hash: AddressHash) {
        self.local_destinations.insert(hash);
    }

    /// Unregister a previously registered local destination hash.
    pub fn remove_local_destination(&mut self, hash: &AddressHash) {
        self.local_destinations.remove(hash);
    }

    /// Returns `true` if the given destination hash is registered as a
    /// local destination on this node.
    pub fn is_local_destination(&self, hash: &AddressHash) -> bool {
        self.local_destinations.contains(hash)
    }

    /// Look up an interface by address without scanning the entire Vec.
    /// Returns `None` if the address is not found or the interface was
    /// cancelled (but not yet removed by `cleanup`).
    fn iface_by_address(&self, address: &AddressHash) -> Option<&LocalInterface> {
        let idx = *self.iface_index.get(address)?;
        let iface = &self.ifaces[idx];
        if iface.stop.is_cancelled() {
            return None;
        }
        Some(iface)
    }

    /// The interfaces a message can be transmitted on.  For a `Direct`
    /// message this is the single target interface, resolved through the
    /// index instead of scanning all interfaces; broadcasts still iterate
    /// the full set.
    fn candidate_ifaces(&self, tx_type: TxMessageType) -> &[LocalInterface] {
        match tx_type {
            TxMessageType::Direct(address) => {
                if let Some(&idx) = self.iface_index.get(&address) {
                    if let Some(iface) = self
                        .ifaces
                        .get(idx)
                        .filter(|iface| iface.address == address)
                    {
                        return std::slice::from_ref(iface);
                    }
                }

                // Defensive fallback: the index should always be in sync, but
                // preserve the old linear-lookup behaviour if it is not.
                self.ifaces
                    .iter()
                    .find(|iface| iface.address == address)
                    .map(std::slice::from_ref)
                    .unwrap_or(&[])
            }
            _ => &self.ifaces,
        }
    }

    /// Return whether the interface at `address` has recursive path
    /// requests enabled.  Returns `false` if the interface is not found
    /// or cancelled.  Matches Python's `Interface.recursive_prs`.
    pub fn recursive_prs_for_iface(&self, address: &AddressHash) -> bool {
        self.iface_by_address(address)
            .map(|i| i.recursive_prs)
            .unwrap_or(false)
    }

    /// Return the interface mode for the given interface address, or
    /// `InterfaceMode::Boundary` if the interface is not found or cancelled,
    /// so that orphaned announce-table entries from disconnected interfaces
    /// are blocked by the Internal-mode filter.
    pub fn interface_mode(&self, address: &AddressHash) -> InterfaceMode {
        self.iface_by_address(address)
            .map(|i| i.mode)
            .unwrap_or(InterfaceMode::Boundary)
    }

    /// The gravity of the interface at `address`, or 0 if unknown.  Used by
    /// path selection to prefer higher-gravity interfaces when the same
    /// destination announce is heard at the same hop count on several
    /// interfaces (matching Python's `Interface.gravity`).
    pub fn interface_gravity(&self, address: &AddressHash) -> i64 {
        self.iface_by_address(address)
            .map(|i| i.gravity)
            .unwrap_or(0)
    }

    /// The effective bitrate of the interface at `address` in bps, if known.
    /// Used as a tie-breaker in path selection when gravity is equal.
    pub fn interface_bitrate(&self, address: &AddressHash) -> Option<f64> {
        self.iface_by_address(address).and_then(|i| i.effective_bitrate())
    }

    /// Return the path expiry duration appropriate for the interface
    /// mode at `address`.  AccessPoint → 1 day, Roaming → 6 hours,
    /// everything else → 7 days. With the `embedded` feature, access-point
    /// and roaming paths expire after 5 minutes so the path table stays
    /// bounded on a busy network within limited RAM.
    pub fn path_expiry_for_iface(&self, address: &AddressHash) -> Duration {
        #[cfg(not(feature = "embedded"))]
        let expiry = match self.interface_mode(address) {
            InterfaceMode::AccessPoint => Duration::from_secs(60 * 60 * 24),
            InterfaceMode::Roaming => Duration::from_secs(60 * 60 * 6),
            _ => Duration::from_secs(60 * 60 * 24 * 7),
        };
        #[cfg(feature = "embedded")]
        let expiry = match self.interface_mode(address) {
            InterfaceMode::AccessPoint => Duration::from_secs(5 * 60),
            InterfaceMode::Roaming => Duration::from_secs(5 * 60),
            _ => Duration::from_secs(60 * 60 * 24 * 7),
        };
        expiry
    }

    /// Returns `true` if the interface at `address` has a mode that
    /// a Transport Node should actively discover paths for (matching
    /// Python's `DISCOVER_PATHS_FOR`).
    pub fn should_discover_paths_for(&self, address: &AddressHash) -> bool {
        InterfaceMode::DISCOVER_PATHS_FOR.contains(&self.interface_mode(address))
    }

    pub fn active_interface_addresses(&self) -> Vec<AddressHash> {
        self.ifaces
            .iter()
            .filter(|iface| !iface.stop.is_cancelled())
            .map(|iface| iface.address)
            .collect()
    }

    pub fn interface_info_list(&self) -> Vec<InterfaceInfo> {
        self.ifaces
            .iter()
            .filter(|iface| !iface.stop.is_cancelled())
            .map(|iface| InterfaceInfo {
                name: iface.name.clone(),
                interface_type: iface.interface_type.clone(),
                address: iface.address,
                error_count: iface.error_counter.load(Ordering::Relaxed),
                mode: iface.mode,
            })
            .collect()
    }

    /// Snapshot of per-interface traffic statistics for the RPC
    /// `get interface_stats` operation.
    ///
    /// This is synchronous (unlike [`InterfaceManager::queue_lengths`]) so it
    /// can be served from the RPC request handler without an async context.
    /// The announce queue depth is read best-effort via `try_lock`; on
    /// contention it is reported as `0`.
    pub fn interface_stats_list(&self) -> Vec<InterfaceStats> {
        self.ifaces
            .iter()
            .filter(|iface| !iface.stop.is_cancelled())
            .map(|iface| {
                let channel_load = match &iface.announce_pacer {
                    Some(pacer) => pacer
                        .channel_load
                        .as_ref()
                        .map(|cl| (*cl.lock().unwrap() * 1000.0) as u64)
                        .unwrap_or(0),
                    None => 0,
                };
                let announce_queue = match &iface.announce_pacer {
                    Some(pacer) => pacer
                        .state
                        .try_lock()
                        .map(|s| s.announce_data.len())
                        .unwrap_or(0),
                    None => 0,
                };
                InterfaceStats {
                    name: iface.name.clone(),
                    interface_type: iface.interface_type.clone(),
                    address: iface.address,
                    error_count: iface.error_counter.load(Ordering::Relaxed),
                    mode: iface.mode,
                    packets_tx: iface.packets_tx.load(Ordering::Relaxed),
                    bytes_tx: iface.bytes_tx.load(Ordering::Relaxed),
                    packets_rx: iface.packets_rx.load(Ordering::Relaxed),
                    bytes_rx: iface.bytes_rx.load(Ordering::Relaxed),
                    tx_queue: channel_queue_len(&iface.tx_send),
                    announce_queue,
                    channel_load,
                    bitrate: iface.bitrate,
                    mtu: iface.hw_mtu.as_ref().map(|m| m.load(Ordering::Relaxed)),
                    gravity: iface.gravity,
                }
            })
            .collect()
    }

    pub fn rpc_instance_clients_except(&self, address: AddressHash) -> Vec<AddressHash> {
        self.ifaces
            .iter()
            .filter(|iface| iface.rpc_instance_client && !iface.stop.is_cancelled())
            .filter(|iface| iface.address != address)
            .map(|iface| iface.address)
            .collect()
    }

    /// Returns `true` if the interface at `address` is an RPC instance
    /// client (Python's "local client interface").  Used to distinguish
    /// plain broadcasts originating from local clients from those heard on
    /// the wider network, which are redistributed differently.
    pub fn is_rpc_instance_client(&self, address: &AddressHash) -> bool {
        self.ifaces.iter().any(|iface| {
            iface.address == *address && iface.rpc_instance_client && !iface.stop.is_cancelled()
        })
    }

    /// Return the hardware MTU registered for the interface at `address`,
    /// or `None` if the interface does not participate in MTU upgrades or
    /// is no longer active.
    pub fn hw_mtu(&self, address: &AddressHash) -> Option<usize> {
        self.iface_by_address(address)
            .and_then(|iface| iface.hw_mtu.as_ref().map(|mtu| mtu.load(Ordering::Relaxed)))
    }

    /// Convenience wrapper: computes pacing delay, sleeps, then flushes.
    /// This is equivalent to calling `send_pacing_delay` + `send_flush`
    /// and is provided for backward compatibility.
    pub async fn send(&self, message: TxMessage) {
        let wait = self.send_pacing_delay(&message).await;
        if wait > Duration::ZERO {
            sleep_pacing(wait).await;
        }
        self.send_flush(message).await;
    }

    /// Compute the pacing delay for this message across all matching
    /// interfaces and update the per-interface `last_data_send` timestamps.
    /// The caller should sleep for the returned duration (if non-zero)
    /// *before* calling `send_flush`, so that the pacing sleep does not
    /// hold the `InterfaceManager` lock and block other interfaces.
    pub async fn send_pacing_delay(&self, message: &TxMessage) -> Duration {
        let mut max_wait = Duration::ZERO;
        for iface in self.candidate_ifaces(message.tx_type) {
            let should_send = match message.tx_type {
                TxMessageType::Broadcast(Some(address)) => address != iface.address,
                TxMessageType::Broadcast(None) | TxMessageType::BroadcastFrom(_) => true,
                TxMessageType::Direct(address) => address == iface.address,
            };

            if !should_send || iface.stop.is_cancelled() {
                continue;
            }

            // Announces have their own dedicated pacer and are never
            // data-paced, including locally-emitted announces (Python:
            // "announces originating locally are always allowed").
            if message.packet.header.packet_type == PacketType::Announce {
                continue;
            }

            let Some(bitrate) = iface.effective_bitrate() else { continue };
            if bitrate <= 0.0 { continue; }

            let packet_len = packet_wire_len(&message.packet);
            let tx_time = (packet_len as f64 * 8.0) / bitrate;
            let min_interval = Duration::from_secs_f64(tx_time * 2.0);

            iface.last_pacing_interval_us
                .store(min_interval.as_micros() as u64, Ordering::Relaxed);

            let wait = {
                let mut last_send = iface.last_data_send.lock().unwrap();
                let now = Instant::now();
                let deadline = *last_send + min_interval;
                if now >= deadline {
                    *last_send = now;
                    Duration::ZERO
                } else {
                    let remaining = deadline - now;
                    *last_send = deadline;
                    remaining
                }
            };

            // Attribute the delay this interface imposed on its own schedule
            // to its metrics counter. The caller sleeps once for the maximum
            // wait across all target interfaces, but each interface's
            // counter records its own pacing delay.
            if wait > Duration::ZERO {
                iface
                    .pacing_wait_us
                    .fetch_add(wait.as_micros() as u64, Ordering::Relaxed);
            }

            if wait > max_wait {
                max_wait = wait;
            }
        }
        max_wait
    }

    /// Send a message without any pacing sleep.  The caller is responsible
    /// for having called `send_pacing_delay` beforehand and slept for the
    /// returned duration so that the `InterfaceManager` lock is not held
    /// during the sleep.  Pacing delay computation is NOT repeated here.
    pub async fn send_flush(&self, message: TxMessage) {
        // Hoist invariant values out of the per-interface loop.
        // source_mode and is_local depend only on the message, not on the
        // destination interface, so computing them once avoids O(n²) behaviour
        // from the linear scan inside self.interface_mode().
        let source_mode = match &message.tx_type {
            TxMessageType::Broadcast(Some(addr)) | TxMessageType::BroadcastFrom(addr) => {
                Some(self.interface_mode(addr))
            }
            _ => None,
        };
        let is_local = self.is_local_destination(&message.packet.destination);

        for iface in self.candidate_ifaces(message.tx_type) {
            let should_send = match message.tx_type {
                TxMessageType::Broadcast(Some(address)) => address != iface.address,
                TxMessageType::Broadcast(None) | TxMessageType::BroadcastFrom(_) => true,
                TxMessageType::Direct(address) => address == iface.address,
            };

            if !should_send || iface.stop.is_cancelled() {
                continue;
            }

            // Interface mode-based announce propagation filtering.
            // Matches Python RNS/Transport.py outbound() lines 1207-1264.
            // Applied to ALL announces regardless of hop count: Python only
            // gates the announce *pacing* on hops > 0, not the mode filters.
            let is_announce = message.packet.header.packet_type == PacketType::Announce;
            let is_paced_announce = AnnouncePacer::should_pace(&message);
            if is_announce {
                // Path responses are solicited replies to client path
                // requests.  They must cross all interface mode boundaries
                // regardless of normal announce propagation rules,
                // otherwise clients cannot resolve paths across modes
                // such as Boundary ↔ Internal.
                if message.packet.context == PacketContext::PathResponse {
                    // fall through — no mode restrictions
                } else {

                    // Python: "elif not local_destination and interface.announces_from_internal == False
                    //          and from_interface.mode == MODE_INTERNAL: block"
                    // This filter applies on ANY outgoing interface (regardless of its own mode)
                    // when the announce originated on an Internal-mode interface.
                    if !is_local
                        && !iface.announces_from_internal
                        && source_mode == Some(InterfaceMode::Internal)
                    {
                        log::trace!(
                            "iface: blocking announce on {} from internal-mode iface",
                            iface.address,
                        );
                        continue;
                    }

                    // Python: "elif interface.mode == MODE_ACCESS_POINT: block"
                    if iface.mode == InterfaceMode::AccessPoint {
                        log::trace!("iface: blocking announce on AP iface {}", iface.address);
                        continue;
                    }

                    // Python: "elif not local_destination and interface.mode == MODE_INTERNAL:"
                    if !is_local && iface.mode == InterfaceMode::Internal {
                        // Python: "if from_interface.mode == MODE_BOUNDARY:
                        //          should_transmit = False"
                        // Python does NOT block MODE_ROAMING from MODE_INTERNAL.
                        if source_mode == Some(InterfaceMode::Boundary) {
                            log::trace!(
                                "iface: blocking announce on internal iface {} from boundary-mode iface",
                                iface.address,
                            );
                            continue;
                        }
                    }

                    // Python: "elif interface.mode == MODE_ROAMING:"
                    if iface.mode == InterfaceMode::Roaming {
                        if is_local {
                            // Python: "if local_destination != None: pass" → allow
                        } else {
                            // Python: block if source is Roaming or Boundary
                            let blocked = matches!(
                                source_mode,
                                Some(InterfaceMode::Roaming) | Some(InterfaceMode::Boundary)
                            );
                            if blocked {
                                log::trace!(
                                    "iface: blocking announce on roaming iface {} from {:?}",
                                    iface.address,
                                    source_mode,
                                );
                                continue;
                            }
                        }
                    }

                    // Python: "elif interface.mode == MODE_BOUNDARY:"
                    if iface.mode == InterfaceMode::Boundary {
                        if is_local {
                            // Python: "if local_destination != None: pass" → allow
                        } else {
                            // Python: block if source is Roaming
                            if source_mode == Some(InterfaceMode::Roaming) {
                                log::trace!(
                                    "iface: blocking announce on boundary iface {} from roaming-mode iface",
                                    iface.address,
                                );
                                continue;
                            }
                        }
                    }

                    // Full / PointToPoint / Gateway fall through to normal
                    // announce pacing and cap-based queuing below.
                    }
            }

            // Path responses are solicited replies to client path requests
            // and must cross all interface mode boundaries freely, even
            // though they technically carry a Broadcast tx_type.
            if message.packet.context != PacketContext::PathResponse {
                // For AccessPoint interfaces, block non-announce broadcasts
                // that originated from other interfaces.  This prevents the
                // AP from relaying unrelated network noise to its clients.
                if iface.mode == InterfaceMode::AccessPoint {
                    let from_other_iface = match &message.tx_type {
                        TxMessageType::Broadcast(Some(addr)) | TxMessageType::BroadcastFrom(addr) => {
                            *addr != iface.address
                        }
                        _ => false,
                    };
                    if from_other_iface {
                        log::trace!(
                            "iface: blocking non-announce broadcast on AP iface {}",
                            iface.address,
                        );
                        continue;
                    }
                }

                // For Internal interfaces, block non-announce broadcasts
                // that originated from a Boundary interface.  This protects
                // the internal (typically low-bandwidth) side from being
                // flooded by traffic from the boundary (typically high-speed)
                // side, matching the intent described in the Reticulum docs.
                if iface.mode == InterfaceMode::Internal {
                    if source_mode == Some(InterfaceMode::Boundary) {
                        log::trace!(
                            "iface: blocking non-announce broadcast on internal iface {} from boundary",
                            iface.address,
                        );
                        continue;
                    }
                }
            }

            let mut message = message.clone();

            if let Some(ifac_config) = iface.ifac_config.lock().unwrap().as_ref() {
                if let Err(err) = ifac_config.attach(&mut message.packet) {
                    log::warn!(
                        "iface: failed to attach IFAC for iface={} err={:?}",
                        iface.address,
                        err,
                    );
                    continue;
                }
            }

            let packet_len = packet_wire_len(&message.packet) as u64;

            if let Some(pacer) = iface
                .announce_pacer
                .as_ref()
                .filter(|_| is_paced_announce)
            {
                pacer
                    .send(
                        iface.tx_send.clone(),
                        iface.stop.clone(),
                        iface.saturated_queue_logger.clone(),
                        message,
                    )
                    .await;
            } else {
                send_or_drop(&iface.tx_send, message, Some(&iface.saturated_queue_logger))
                    .await;
            }

            iface.packets_tx.fetch_add(1, Ordering::Relaxed);
            iface.bytes_tx.fetch_add(packet_len, Ordering::Relaxed);
            *iface.last_activity.lock().unwrap() = Instant::now();
        }
    }

    /// Set or clear the IFAC configuration for a specific interface.
    ///
    /// When set, outbound packets sent through this interface will have an
    /// Ed25519 signature attached as an Interface Access Code, and inbound
    /// packets will be authenticated against it. The change takes effect
    /// immediately on both the transmit and receive paths.
    pub fn set_ifac_config(&mut self, address: &AddressHash, config: Option<IfacConfig>) {
        if let Some(idx) = self.iface_index.get(address).copied() {
            *self.ifaces[idx].ifac_config.lock().unwrap() = config;
        }
    }

    /// Return the IFAC configuration for a specific interface, if set.
    pub fn get_ifac_config(&self, address: &AddressHash) -> Option<IfacConfig> {
        let idx = *self.iface_index.get(address)?;
        self.ifaces[idx].ifac_config.lock().unwrap().clone()
    }

    /// Set the parent interface for an interface.
    /// Matches Python's `Interface.parent_interface` used by
    /// `BackboneInterface` and `I2PInterface` for their spawned children.
    pub fn set_parent_interface(&mut self, address: &AddressHash, parent: &AddressHash) {
        if let Some(idx) = self.iface_index.get(address).copied() {
            self.ifaces[idx].parent_interface = Some(*parent);
        }
    }

    /// Return the parent_interface for a given interface, if any.
    pub fn parent_interface_of(&self, address: &AddressHash) -> Option<AddressHash> {
        let idx = *self.iface_index.get(address)?;
        self.ifaces[idx].parent_interface
    }
}

impl Drop for InterfaceManager {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

fn channel_queue_len<T>(sender: &mpsc::Sender<T>) -> usize {
    sender.max_capacity().saturating_sub(sender.capacity())
}

#[cfg(test)]
mod tests {
    use tokio::sync::mpsc::error::TryRecvError;

    use super::*;
    use crate::packet::{
        ContextFlag, DestinationType, Header, HeaderType, IfacFlag, PacketContext,
        PacketDataBuffer, PropagationType,
    };

    fn announce(destination: u8, hops: u8, data: &[u8]) -> TxMessage {
        TxMessage {
            tx_type: TxMessageType::Broadcast(None),
            packet: Packet {
                header: Header {
                    ifac_flag: IfacFlag::Open,
                    header_type: HeaderType::Type1,
                    context_flag: ContextFlag::Unset,
                    propagation_type: PropagationType::Broadcast,
                    destination_type: DestinationType::Single,
                    packet_type: PacketType::Announce,
                    hops,
                },
                ifac: None,
                destination: AddressHash::new([destination; 16]),
                transport: None,
                context: PacketContext::None,
                data: PacketDataBuffer::new_from_slice(data),
            },
        }
    }

    /// Create a Type2 data packet directed at a specific interface.
    /// The header includes a transport address (as Type2 requires) and
    /// the payload has `data_len` zeroed bytes.
    fn data_tx(iface: AddressHash, data_len: usize) -> TxMessage {
        TxMessage {
            tx_type: TxMessageType::Direct(iface),
            packet: Packet {
                header: Header {
                    ifac_flag: IfacFlag::Open,
                    header_type: HeaderType::Type2,
                    context_flag: ContextFlag::Unset,
                    propagation_type: PropagationType::Broadcast,
                    destination_type: DestinationType::Single,
                    packet_type: PacketType::Data,
                    hops: 0,
                },
                ifac: None,
                destination: AddressHash::new([1; 16]),
                transport: Some(AddressHash::new([2; 16])),
                context: PacketContext::None,
                data: PacketDataBuffer::new_from_slice(&vec![0u8; data_len]),
            },
        }
    }

    /// Helper: expected min_interval for a data packet sent over a link
    /// with the given `bitrate` and `data_len` payload bytes.
    fn expected_data_interval(bitrate: f64, data_len: usize) -> Duration {
        let packet_len = 2 + ADDRESS_HASH_SIZE + ADDRESS_HASH_SIZE + 1 + data_len;
        let tx_time = (packet_len as f64 * 8.0) / bitrate;
        Duration::from_secs_f64(tx_time * 2.0)
    }

    #[tokio::test(start_paused = true)]
    async fn data_pacing_delays_packets_on_low_bandwidth_link() {
        let mut manager = InterfaceManager::new(4);
        // 1 kbps link – realistic for LoRa at SF11/BW250
        let bitrate = 1_000.0;
        let channel = manager.new_channel_with_pacer(
            4, None, false, None, None, Some(bitrate), None, InterfaceMode::Full, 0, true, false, true, Arc::new(Mutex::new(0.0)), Arc::new(AtomicU64::new(0)), String::new(), String::new(),
        );
        let iface = channel.address;
        let mut receiver = channel.tx_channel;

        let data_len = 100;
        let interval = expected_data_interval(bitrate, data_len);

        // Advance well past the initial last_data_send so the first
        // packet is not mistakenly delayed.
        time::advance(Duration::from_secs(10)).await;
        task::yield_now().await;

        // --- first packet: should go through immediately ---
        let msg1 = data_tx(iface, data_len);
        let wait1 = manager.send_pacing_delay(&msg1).await;
        assert_eq!(wait1, Duration::ZERO);
        manager.send_flush(msg1).await;
        assert!(receiver.try_recv().is_ok(), "first packet should arrive immediately");

        // --- second packet sent right away: must be paced ---
        let msg2 = data_tx(iface, data_len);
        let wait2 = manager.send_pacing_delay(&msg2).await;
        let tolerance = Duration::from_millis(50);
        assert!(
            wait2 >= interval.saturating_sub(tolerance) && wait2 <= interval + tolerance,
            "expected wait ≈ {interval:?}, got {wait2:?}",
        );
        // Without advancing time the tx channel stays empty.
        assert!(
            receiver.try_recv().is_err(),
            "second packet should be delayed by pacing",
        );

        // Advance by the computed wait and flush.
        time::advance(wait2).await;
        task::yield_now().await;
        manager.send_flush(msg2).await;
        assert!(receiver.try_recv().is_ok(), "second packet should arrive after the pacing delay");
    }

    #[tokio::test(start_paused = true)]
    async fn data_pacing_does_not_delay_on_high_bandwidth_link() {
        let mut manager = InterfaceManager::new(4);
        // 10 Mbps – typical fast link, no meaningful pacing needed.
        let bitrate = 10_000_000.0;
        let channel = manager.new_channel_with_pacer(
            4, None, false, None, None, Some(bitrate), None, InterfaceMode::Full, 0, true, false, true, Arc::new(Mutex::new(0.0)), Arc::new(AtomicU64::new(0)), String::new(), String::new(),
        );
        let iface = channel.address;
        let mut receiver = channel.tx_channel;

        time::advance(Duration::from_secs(10)).await;
        task::yield_now().await;

        for i in 0..5 {
            let msg = data_tx(iface, 100);
            let wait = manager.send_pacing_delay(&msg).await;
            // For 10 Mbps, the computed interval is ~200 µs – well below
            // any meaningful threshold.  We accept anything < 1 ms.
            assert!(
                wait < Duration::from_millis(1),
                "high-bandwidth link should produce negligible pacing delay, got {wait:?} for packet {i}",
            );
            manager.send_flush(msg).await;
            assert!(receiver.try_recv().is_ok(), "packet {i} should arrive immediately on fast link");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn data_pacing_interval_scales_with_packet_size() {
        let mut manager = InterfaceManager::new(4);
        let bitrate = 1_000.0;
        let channel = manager.new_channel_with_pacer(
            4, None, false, None, None, Some(bitrate), None, InterfaceMode::Full, 0, true, false, true, Arc::new(Mutex::new(0.0)), Arc::new(AtomicU64::new(0)), String::new(), String::new(),
        );
        let iface = channel.address;

        time::advance(Duration::from_secs(10)).await;
        task::yield_now().await;

        // First packet (small) after advancing time: no delay.
        let msg_small = data_tx(iface, 10);
        let wait_small = manager.send_pacing_delay(&msg_small).await;
        assert_eq!(wait_small, Duration::ZERO, "first packet after idle should not be delayed");

        // Flush the small packet, then immediately send a large one.
        manager.send_flush(msg_small).await;

        let msg_large = data_tx(iface, 500);
        let wait_large = manager.send_pacing_delay(&msg_large).await;
        let interval_large = expected_data_interval(bitrate, 500);
        let tolerance = Duration::from_millis(50);
        assert!(
            wait_large >= interval_large.saturating_sub(tolerance)
                && wait_large <= interval_large + tolerance,
            "large packet wait {wait_large:?} should be ≈ {interval_large:?}",
        );
        assert!(
            wait_large > wait_small,
            "larger payload should produce a longer pacing interval ({} > {})",
            wait_large.as_micros(),
            wait_small.as_micros(),
        );
    }

    #[tokio::test(start_paused = true)]
    async fn pacing_wait_metric_accumulates_delays() {
        let mut manager = InterfaceManager::new(4);
        let bitrate = 1_000.0;
        let channel = manager.new_channel_with_pacer(
            4, None, false, None, None, Some(bitrate), None, InterfaceMode::Full, 0, true, false, true, Arc::new(Mutex::new(0.0)), Arc::new(AtomicU64::new(0)), String::new(), String::new(),
        );
        let iface = channel.address;
        let mut receiver = channel.tx_channel;

        time::advance(Duration::from_secs(10)).await;
        task::yield_now().await;

        // First packet after the idle gap is not paced, so it must not move
        // the counter.
        let msg1 = data_tx(iface, 100);
        let wait1 = manager.send_pacing_delay(&msg1).await;
        assert_eq!(wait1, Duration::ZERO);
        assert_eq!(
            manager.queue_lengths().await.interfaces[0].pacing_wait_us,
            0,
            "an unpaced packet must not be counted"
        );
        manager.send_flush(msg1).await;
        assert!(receiver.try_recv().is_ok());

        // Second packet is paced. The computed wait must be visible in the
        // per-interface counter that feeds the Prometheus metrics.
        let msg2 = data_tx(iface, 100);
        let wait2 = manager.send_pacing_delay(&msg2).await;
        assert!(wait2 > Duration::ZERO);
        assert_eq!(
            manager.queue_lengths().await.interfaces[0].pacing_wait_us,
            wait2.as_micros() as u64,
            "pacing delay must be added to pacing_wait_us"
        );
        time::advance(wait2).await;
        manager.send_flush(msg2).await;
        assert!(receiver.try_recv().is_ok());

        // A third immediate packet accumulates on top of the previous delay.
        let msg3 = data_tx(iface, 100);
        let wait3 = manager.send_pacing_delay(&msg3).await;
        assert!(wait3 > Duration::ZERO);
        assert_eq!(
            manager.queue_lengths().await.interfaces[0].pacing_wait_us,
            wait2.as_micros() as u64 + wait3.as_micros() as u64,
            "pacing_wait_us must accumulate across paced packets"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn data_pacing_skipped_when_bitrate_is_not_set() {
        let mut manager = InterfaceManager::new(4);
        // No bitrate → no data pacing.
        let channel = manager.new_channel(4);
        let iface = channel.address;
        let mut receiver = channel.tx_channel;

        time::advance(Duration::from_secs(10)).await;
        task::yield_now().await;

        for i in 0..5 {
            let msg = data_tx(iface, 100);
            let wait = manager.send_pacing_delay(&msg).await;
            assert_eq!(
                wait,
                Duration::ZERO,
                "no pacing when bitrate is absent (packet {i})",
            );
            manager.send_flush(msg).await;
            assert!(receiver.try_recv().is_ok());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn local_announces_bypass_announce_pacer() {
        let mut manager = InterfaceManager::new(1);
        let pacer = AnnouncePacer::new(10_000.0, DEFAULT_ANNOUNCE_CAP);
        let channel = manager.new_channel_with_pacer(4, Some(pacer), false, None, None, None, None, InterfaceMode::Full, 0, true, false, true, Arc::new(Mutex::new(0.0)), Arc::new(AtomicU64::new(0)), String::new(), String::new());
        let mut receiver = channel.tx_channel;

        manager.send(announce(1, 0, &[1])).await;
        manager.send(announce(2, 0, &[2])).await;

        assert_eq!(
            receiver.try_recv().unwrap().packet.destination,
            AddressHash::new([1; 16])
        );
        assert_eq!(
            receiver.try_recv().unwrap().packet.destination,
            AddressHash::new([2; 16])
        );
    }

    #[tokio::test]
    async fn saturated_interface_queue_drops_instead_of_blocking() {
        let mut manager = InterfaceManager::new(1);
        let channel = manager.new_channel(1);
        let iface = channel.address;
        let _receiver = channel.tx_channel;

        manager
            .send(TxMessage {
                tx_type: TxMessageType::Direct(iface),
                packet: Packet::default(),
            })
            .await;

        time::timeout(
            Duration::from_millis(500),
            manager.send(TxMessage {
                tx_type: TxMessageType::Direct(iface),
                packet: Packet::default(),
            }),
        )
        .await
        .expect("send blocked behind a saturated interface queue");
    }

    /// Regression test for transport head-of-line blocking: a broadcast
    /// fanned out to many saturated interfaces must not block the transport
    /// loop.  Previously `send_or_drop` waited up to 100ms per saturated
    /// interface (N×100ms per broadcast), which stalled the entire transport.
    /// The flush must now return immediately even when every target queue is
    /// full.
    #[tokio::test]
    async fn send_flush_does_not_block_on_saturated_queues() {
        const SATURATED: usize = 5;
        let mut manager = InterfaceManager::new(1);

        let mut addresses = Vec::new();
        let mut _receivers = Vec::new();
        for _ in 0..SATURATED {
            let channel = manager.new_channel(1);
            addresses.push(channel.address);
            // Keep the receiver alive but never drain it so each TX queue
            // becomes full (not closed) — simulating a peer that is
            // connected but not reading.
            _receivers.push(channel.tx_channel);
        }

        // Fill every interface's TX queue so the broadcast below is dropped.
        for addr in &addresses {
            manager.send(data_tx(*addr, 100)).await;
        }

        // Broadcast that must be delivered to every interface.
        let broadcast = TxMessage {
            tx_type: TxMessageType::Broadcast(None),
            packet: Packet {
                header: Header {
                    ifac_flag: IfacFlag::Open,
                    header_type: HeaderType::Type1,
                    context_flag: ContextFlag::Unset,
                    propagation_type: PropagationType::Broadcast,
                    destination_type: DestinationType::Single,
                    packet_type: PacketType::Data,
                    hops: 0,
                },
                ifac: None,
                destination: AddressHash::new([9; 16]),
                transport: None,
                context: PacketContext::None,
                data: PacketDataBuffer::new_from_slice(&[0u8; 100]),
            },
        };

        // With the old 100ms-per-saturated-interface timeout this takes
        // 5×100ms; the non-blocking path must complete far sooner.
        let started = Instant::now();
        time::timeout(Duration::from_millis(100), manager.send(broadcast))
            .await
            .expect("send_flush must not block on saturated interface queues");
        assert!(
            started.elapsed() < Duration::from_millis(50),
            "send_flush took {:?} with all target queues saturated",
            started.elapsed(),
        );
    }

    /// A writer whose `poll_write` never makes progress, simulating a peer
    /// that is connected but not reading (kernel socket buffer full).
    struct StalledWriter;

    impl tokio::io::AsyncWrite for StalledWriter {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            _buf: &[u8],
        ) -> std::task::Poll<Result<usize, std::io::Error>> {
            std::task::Poll::Pending
        }
        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), std::io::Error>> {
            std::task::Poll::Ready(Ok(()))
        }
        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), std::io::Error>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    /// A writer that always accepts the full buffer, simulating a healthy
    /// peer that is reading normally.
    struct HealthyWriter;

    impl tokio::io::AsyncWrite for HealthyWriter {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<Result<usize, std::io::Error>> {
            std::task::Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), std::io::Error>> {
            std::task::Poll::Ready(Ok(()))
        }
        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), std::io::Error>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    #[tokio::test(start_paused = true)]
    async fn write_frame_with_deadline_tears_down_stalled_peer() {
        let stop = CancellationToken::new();
        let cancel = CancellationToken::new();

        let mut stream = StalledWriter;
        let teardown = tokio::spawn(async move {
            super::write_frame_with_deadline(&mut stream, &[0u8; 10], "test", &stop, &cancel).await
        });

        // The stalled peer's write never progresses; once the deadline passes
        // the helper must signal teardown so the interface is reclaimed.
        time::advance(TX_WRITE_DEADLINE + Duration::from_millis(1)).await;
        assert!(
            teardown.await.unwrap(),
            "stalled peer write must time out and tear down the interface",
        );
    }

    #[tokio::test(start_paused = true)]
    async fn write_frame_with_deadline_succeeds_on_healthy_stream() {
        let stop = CancellationToken::new();
        let cancel = CancellationToken::new();

        let mut stream = HealthyWriter;
        let teardown =
            super::write_frame_with_deadline(&mut stream, &[0u8; 10], "test", &stop, &cancel).await;
        assert!(
            !teardown,
            "healthy peer write must complete without tearing down the interface",
        );
    }

    #[tokio::test(start_paused = true)]
    async fn write_frame_with_deadline_aborts_on_cancel() {
        let stop = CancellationToken::new();
        let cancel = CancellationToken::new();
        let cancel_in_task = cancel.clone();

        let mut stream = StalledWriter;
        let teardown = tokio::spawn(async move {
            super::write_frame_with_deadline(
                &mut stream,
                &[0u8; 10],
                "test",
                &stop,
                &cancel_in_task,
            )
            .await
        });

        cancel.cancel();
        task::yield_now().await;
        assert!(
            teardown.await.unwrap(),
            "cancelled write must tear down the interface",
        );
    }

    #[test]
    fn tx_frame_buffer_sizes_scale_with_mtu_and_cover_hdlc_escaping() {
        // Small interface (e.g. TCP client @ 2 KiB): buffers are modest and
        // driven by the actual MTU rather than a fixed 512 KiB allocation.
        let (serialized, hdlc) = tx_frame_buffer_sizes(DEFAULT_HW_MTU);
        assert_eq!(serialized, DEFAULT_HW_MTU + MAX_PACKET_FRAME_RESERVE);
        assert_eq!(
            hdlc,
            (DEFAULT_HW_MTU + MAX_PACKET_FRAME_RESERVE) * 2 + HDLC_FLAG_OVERHEAD
        );

        // Worst-case HDLC escaping of a full serialized packet must fit.
        let worst_hdlc = serialized * 2 + HDLC_FLAG_OVERHEAD;
        assert!(
            hdlc >= worst_hdlc,
            "hdlc buffer {hdlc} must hold worst-case escaped frame {worst_hdlc}",
        );

        // Large interface (e.g. backbone @ 1 MiB): buffers must grow to cover
        // the full MTU so a maximum-sized packet is never truncated.
        let backbone_mtu = 1_048_576usize;
        let (serialized_big, hdlc_big) = tx_frame_buffer_sizes(backbone_mtu);
        assert!(serialized_big > backbone_mtu, "tx buffer must exceed the MTU");
        assert!(
            hdlc_big >= (backbone_mtu + MAX_PACKET_FRAME_RESERVE) * 2 + HDLC_FLAG_OVERHEAD,
            "hdlc buffer must cover worst-case escaping at large MTU",
        );
    }

    #[test]
    fn rx_frame_capacity_covers_worst_case_hdlc_frame() {
        // An incoming frame is HDLC-encoded, so in the worst case every byte
        // is escaped (doubled) plus two flag bytes.
        let mtu = 1_048_576usize;
        let cap = rx_frame_capacity(mtu);
        assert_eq!(cap, mtu * 2 + HDLC_FLAG_OVERHEAD);
        assert!(
            cap >= mtu * 2 + HDLC_FLAG_OVERHEAD,
            "rx capacity must hold worst-case escaped incoming frame",
        );
    }

    #[tokio::test]
    async fn queue_lengths_report_rx_and_per_interface_tx_depths() {
        let mut manager = InterfaceManager::new(4);
        let channel = manager.new_channel(4);
        let iface = channel.address;
        let rx_channel = channel.rx_channel.clone();
        let _receiver = channel.tx_channel;

        manager
            .send(TxMessage {
                tx_type: TxMessageType::Direct(iface),
                packet: Packet::default(),
            })
            .await;
        manager
            .send(TxMessage {
                tx_type: TxMessageType::Direct(iface),
                packet: Packet::default(),
            })
            .await;
        manager.record_interface_rx(&iface, 120);
        manager.record_interface_rx(&iface, 80);
        rx_channel
            .send(RxMessage {
                address: iface,
                snr: None,
                rssi: None,
                packet: Packet::default(),
            })
            .await
            .expect("queued rx message");

        let lengths = manager.queue_lengths().await;

        assert_eq!(lengths.rx, 1);
        assert_eq!(lengths.interfaces.len(), 1);
        assert_eq!(lengths.interfaces[0].address, iface);
        assert_eq!(lengths.interfaces[0].tx, 2);
        assert_eq!(lengths.interfaces[0].announce, 0);
        assert_eq!(lengths.interfaces[0].packets_rx, 2);
        assert_eq!(lengths.interfaces[0].bytes_rx, 200);

        let stats = manager.interface_stats_list();
        assert_eq!(stats.len(), 1);
        assert_eq!(stats[0].packets_rx, 2);
        assert_eq!(stats[0].bytes_rx, 200);
    }

    #[tokio::test]
    async fn spawned_interface_tx_queue_handles_short_bursts() {
        struct TestInterface;

        impl Interface for TestInterface {
            fn hw_mtu(&self) -> usize {
                DEFAULT_HW_MTU
            }
        }

        let mut manager = InterfaceManager::new(1);
        let context = manager.new_context(TestInterface);
        let mut receiver = context.channel.tx_channel;

        for _ in 0..DEFAULT_INTERFACE_TX_QUEUE_CAP {
            manager
                .send(TxMessage {
                    tx_type: TxMessageType::Broadcast(None),
                    packet: Packet::default(),
                })
                .await;
        }

        for _ in 0..DEFAULT_INTERFACE_TX_QUEUE_CAP {
            assert!(receiver.try_recv().is_ok());
        }
    }

    /// `spawn_with_ifac_config` must hand the IFAC configuration to the
    /// spawned interface's channel, so the child interface (e.g. a
    /// per-connection `TcpClient` spawned by a `TcpServer`) applies the
    /// parent's Interface Access Code on both TX and RX.
    #[tokio::test]
    async fn spawn_with_ifac_config_propagates_config_to_channel() {
        struct TestInterface;

        impl Interface for TestInterface {
            fn hw_mtu(&self) -> usize {
                DEFAULT_HW_MTU
            }
        }

        let mut manager = InterfaceManager::new(1);
        let cfg = IfacConfig::derive(Some("test"), None, 16);
        let (result_tx, result_rx) = tokio::sync::oneshot::channel();

        let addr = manager.spawn_with_ifac_config(
            TestInterface,
            |context| async move {
                let _ = result_tx.send(context.channel.ifac_config());
            },
            Some(cfg.clone()),
        );

        let channel_cfg = result_rx.await.expect("worker ran");
        let channel_cfg = channel_cfg.expect("channel must receive the IFAC config");
        assert_eq!(channel_cfg.ifac_len(), cfg.ifac_len());

        // The manager-side LocalInterface must reference the same config so
        // that `send_flush` attaches the IFAC with the same key the
        // interface uses for masking.
        let mgr_cfg = manager
            .get_ifac_config(&addr)
            .expect("manager-side config must be set");
        assert_eq!(mgr_cfg.ifac_len(), cfg.ifac_len());
    }

    /// A runtime `set_ifac_config` on the manager must be visible to an
    /// already-spawned interface's channel (both sides share the same
    /// configuration), so enabling IFAC applies to both the transmit and
    /// receive paths of the running interface.
    #[tokio::test]
    async fn set_ifac_config_reaches_spawned_channel_at_runtime() {
        struct TestInterface;

        impl Interface for TestInterface {
            fn hw_mtu(&self) -> usize {
                DEFAULT_HW_MTU
            }
        }

        let mut manager = InterfaceManager::new(1);
        let cfg = IfacConfig::derive(Some("runtime"), None, 16);
        let (proceed_tx, proceed_rx) = tokio::sync::oneshot::channel::<()>();
        let (result_tx, result_rx) = tokio::sync::oneshot::channel();

        let addr = manager.spawn(
            TestInterface,
            |context| async move {
                // Wait until the test has configured IFAC at runtime.
                let _ = proceed_rx.await;
                let _ = result_tx.send(context.channel.ifac_config());
            },
        );

        // Enable IFAC on the manager after the interface has spawned.
        manager.set_ifac_config(&addr, Some(cfg.clone()));
        proceed_tx.send(()).expect("signal worker");

        let channel_cfg = result_rx.await.expect("worker ran");
        let channel_cfg = channel_cfg.expect("channel must observe the runtime IFAC config");
        assert_eq!(channel_cfg.ifac_len(), cfg.ifac_len());
    }

    #[tokio::test(start_paused = true)]
    async fn forwarded_announces_are_paced_on_bitrate_limited_interfaces() {
        let mut manager = InterfaceManager::new(1);
        let pacer = AnnouncePacer::new(10_000.0, DEFAULT_ANNOUNCE_CAP);
        let channel = manager.new_channel_with_pacer(4, Some(pacer), false, None, None, None, None, InterfaceMode::Full, 0, true, false, true, Arc::new(Mutex::new(0.0)), Arc::new(AtomicU64::new(0)), String::new(), String::new());
        let mut receiver = channel.tx_channel;

        manager.send(announce(1, 1, &[1])).await;
        assert_eq!(
            receiver.try_recv().unwrap().packet.destination,
            AddressHash::new([1; 16])
        );

        manager.send(announce(2, 1, &[2])).await;
        assert!(matches!(receiver.try_recv(), Err(TryRecvError::Empty)));

        time::advance(Duration::from_secs(1)).await;
        task::yield_now().await;

        assert_eq!(
            receiver.try_recv().unwrap().packet.destination,
            AddressHash::new([2; 16])
        );
    }

    #[tokio::test(start_paused = true)]
    async fn queued_announces_keep_only_latest_packet_for_destination() {
        let mut manager = InterfaceManager::new(1);
        let pacer = AnnouncePacer::new(10_000.0, DEFAULT_ANNOUNCE_CAP);
        let channel = manager.new_channel_with_pacer(4, Some(pacer), false, None, None, None, None, InterfaceMode::Full, 0, true, false, true, Arc::new(Mutex::new(0.0)), Arc::new(AtomicU64::new(0)), String::new(), String::new());
        let mut receiver = channel.tx_channel;

        manager.send(announce(1, 1, &[0])).await;
        assert_eq!(receiver.try_recv().unwrap().packet.data.as_slice(), &[0]);

        manager.send(announce(2, 1, &[1])).await;
        manager.send(announce(2, 1, &[2])).await;

        let lengths = manager.queue_lengths().await;
        assert_eq!(lengths.interfaces[0].announce, 1);

        time::advance(Duration::from_secs(1)).await;
        task::yield_now().await;

        assert_eq!(receiver.try_recv().unwrap().packet.data.as_slice(), &[2]);
        assert!(matches!(receiver.try_recv(), Err(TryRecvError::Empty)));
    }

    #[tokio::test(start_paused = true)]
    async fn announce_queue_dequeues_lowest_hops_first() {
        let mut manager = InterfaceManager::new(1);
        let pacer = AnnouncePacer::new(10_000.0, DEFAULT_ANNOUNCE_CAP);
        let channel = manager.new_channel_with_pacer(4, Some(pacer), false, None, None, None, None, InterfaceMode::Full, 0, true, false, true, Arc::new(Mutex::new(0.0)), Arc::new(AtomicU64::new(0)), String::new(), String::new());
        let mut receiver = channel.tx_channel;

        // First announce is sent immediately and opens a pacing window.
        manager.send(announce(1, 1, &[0])).await;
        assert_eq!(receiver.try_recv().unwrap().packet.data.as_slice(), &[0]);

        // Queue one announce per hop count, deliberately out of hop order.
        manager.send(announce(2, 5, &[2])).await;
        manager.send(announce(3, 1, &[3])).await;
        manager.send(announce(4, 3, &[4])).await;
        assert_eq!(manager.queue_lengths().await.interfaces[0].announce, 3);

        // Lowest hop count drains first, then next-lowest, then highest.
        for expected in [3u8, 4, 2] {
            time::advance(Duration::from_secs(1)).await;
            task::yield_now().await;
            assert_eq!(
                receiver.try_recv().unwrap().packet.data.as_slice(),
                &[expected]
            );
        }
        assert!(matches!(receiver.try_recv(), Err(TryRecvError::Empty)));
    }

    #[tokio::test(start_paused = true)]
    async fn announce_queue_rebuckets_updated_destination_by_hop() {
        let mut manager = InterfaceManager::new(1);
        let pacer = AnnouncePacer::new(10_000.0, DEFAULT_ANNOUNCE_CAP);
        let channel = manager.new_channel_with_pacer(4, Some(pacer), false, None, None, None, None, InterfaceMode::Full, 0, true, false, true, Arc::new(Mutex::new(0.0)), Arc::new(AtomicU64::new(0)), String::new(), String::new());
        let mut receiver = channel.tx_channel;

        manager.send(announce(1, 1, &[0])).await;
        assert_eq!(receiver.try_recv().unwrap().packet.data.as_slice(), &[0]);

        manager.send(announce(2, 5, &[0x20])).await;
        manager.send(announce(3, 3, &[3])).await;

        // Destination 2 is updated with a lower hop count: it must move to
        // the front of the hop ordering with its latest payload.
        manager.send(announce(2, 1, &[0x22])).await;
        assert_eq!(manager.queue_lengths().await.interfaces[0].announce, 2);

        time::advance(Duration::from_secs(1)).await;
        task::yield_now().await;
        assert_eq!(
            receiver.try_recv().unwrap().packet.data.as_slice(),
            &[0x22]
        );

        time::advance(Duration::from_secs(1)).await;
        task::yield_now().await;
        assert_eq!(receiver.try_recv().unwrap().packet.data.as_slice(), &[3]);
    }

    // ------------------------------------------------------------------
    // Interface mode broadcast filter tests
    // ------------------------------------------------------------------

    /// Create a non-announce (Data) broadcast message, optionally
    /// specifying the source interface address.
    fn data_broadcast(source: Option<AddressHash>, data: &[u8]) -> TxMessage {
        TxMessage {
            tx_type: match source {
                Some(addr) => TxMessageType::Broadcast(Some(addr)),
                None => TxMessageType::Broadcast(None),
            },
            packet: Packet {
                header: Header {
                    ifac_flag: IfacFlag::Open,
                    header_type: HeaderType::Type1,
                    context_flag: ContextFlag::Unset,
                    propagation_type: PropagationType::Broadcast,
                    destination_type: DestinationType::Plain,
                    packet_type: PacketType::Data,
                    hops: 0,
                },
                ifac: None,
                destination: AddressHash::new([0xdd; 16]),
                transport: None,
                context: PacketContext::None,
                data: PacketDataBuffer::new_from_slice(data),
            },
        }
    }

    /// Create a forwarded (hops > 0) announce message.
    fn forwarded_announce(destination: u8) -> TxMessage {
        TxMessage {
            tx_type: TxMessageType::Broadcast(None),
            packet: Packet {
                header: Header {
                    ifac_flag: IfacFlag::Open,
                    header_type: HeaderType::Type1,
                    context_flag: ContextFlag::Unset,
                    propagation_type: PropagationType::Broadcast,
                    destination_type: DestinationType::Single,
                    packet_type: PacketType::Announce,
                    hops: 1, // forwarded
                },
                ifac: None,
                destination: AddressHash::new([destination; 16]),
                transport: None,
                context: PacketContext::None,
                data: PacketDataBuffer::new_from_slice(&[]),
            },
        }
    }

    /// Create a four-interface harness (Full, Boundary, Internal, AP)
    /// with a high dummy bitrate so pacing never interferes.
    struct ModeTestHarness {
        mgr: InterfaceManager,
        ifaces: Vec<(&'static str, AddressHash, mpsc::Receiver<TxMessage>)>,
    }

    impl ModeTestHarness {
        fn new() -> Self {
            let mut mgr = InterfaceManager::new(4);
            let mut ifaces = Vec::new();

            for (label, mode) in &[
                ("full", InterfaceMode::Full),
                ("boundary", InterfaceMode::Boundary),
                ("internal", InterfaceMode::Internal),
                ("ap", InterfaceMode::AccessPoint),
            ] {
                let ch = mgr.new_channel_with_pacer(
                    4, None, false, None, None, Some(1_000_000.0),
                    None, *mode, 0, true, false, true, Arc::new(Mutex::new(0.0)), Arc::new(AtomicU64::new(0)),
                    String::new(), String::new(),
                );
                ifaces.push((*label, ch.address, ch.tx_channel));
            }

            Self { mgr, ifaces }
        }
    }

    #[tokio::test]
    async fn non_announce_broadcast_from_full_reaches_boundary_and_internal() {
        let mut h = ModeTestHarness::new();
        let full_addr = h.ifaces.iter().find(|(l, _, _)| *l == "full").unwrap().1;

        h.mgr
            .send_flush(data_broadcast(Some(full_addr), &[1]))
            .await;

        // Full (source) excluded by should_send.
        // AP blocked by AccessPoint non-announce filter.
        // Boundary and Internal are not filtered → receive.
        for (lbl, _addr, rx) in &mut h.ifaces {
            let should = *lbl == "boundary" || *lbl == "internal";
            assert_eq!(
                rx.try_recv().is_ok(),
                should,
                "{lbl}",
            );
        }
    }

    #[tokio::test]
    async fn non_announce_broadcast_from_boundary_blocked_on_internal_and_ap() {
        let mut h = ModeTestHarness::new();
        let boundary_addr = h.ifaces.iter().find(|(l, _, _)| *l == "boundary").unwrap().1;

        h.mgr
            .send_flush(data_broadcast(Some(boundary_addr), &[1]))
            .await;

        // Boundary (source) excluded by should_send.
        // Internal blocked by Internal filter (broadcast from Boundary).
        // AP blocked by AP filter (broadcast from other interface).
        // Full receives (no filter).
        for (lbl, _addr, rx) in &mut h.ifaces {
            let should = *lbl == "full";
            assert_eq!(
                rx.try_recv().is_ok(),
                should,
                "{lbl}",
            );
        }
    }

    #[tokio::test]
    async fn non_announce_broadcast_from_internal_blocked_on_ap() {
        let mut h = ModeTestHarness::new();
        let internal_addr = h.ifaces.iter().find(|(l, _, _)| *l == "internal").unwrap().1;

        h.mgr
            .send_flush(data_broadcast(Some(internal_addr), &[1]))
            .await;

        // Internal (source) excluded by should_send.
        // AP blocked by AP filter (broadcast from other interface).
        // Full and Boundary receive (no filter).
        for (lbl, _addr, rx) in &mut h.ifaces {
            let should = *lbl == "full" || *lbl == "boundary";
            assert_eq!(
                rx.try_recv().is_ok(),
                should,
                "{lbl}",
            );
        }
    }

    #[tokio::test]
    async fn non_announce_broadcast_from_ap_excluded_by_should_send() {
        let mut h = ModeTestHarness::new();
        let ap_addr = h.ifaces.iter().find(|(l, _, _)| *l == "ap").unwrap().1;

        h.mgr
            .send_flush(data_broadcast(Some(ap_addr), &[1]))
            .await;

        // AP (source) excluded by should_send.
        // AP filter doesn't matter (message never reaches it).
        // All other interfaces receive it.
        for (lbl, _addr, rx) in &mut h.ifaces {
            let should = *lbl != "ap";
            assert_eq!(
                rx.try_recv().is_ok(),
                should,
                "{lbl}",
            );
        }
    }

    /// A forwarded announce rebroadcast (`BroadcastFrom`) must reach ALL
    /// interfaces, INCLUDING the ingress interface it was received on.
    /// Excluding the ingress interface breaks multi-hop propagation on
    /// single-interface nodes.
    #[tokio::test]
    async fn forwarded_announce_rebroadcast_reaches_ingress_interface() {
        let mut h = ModeTestHarness::new();
        let full_addr = h.ifaces.iter().find(|(l, _, _)| *l == "full").unwrap().1;

        let mut msg = forwarded_announce(0xaa);
        msg.tx_type = TxMessageType::BroadcastFrom(full_addr);
        h.mgr.send_flush(msg).await;

        // Full (the ingress interface), Boundary and Internal all receive
        // the announce rebroadcast. The AP interface blocks all announces
        // by its own mode filter (unrelated to the ingress-interface bug).
        for (lbl, _addr, rx) in &mut h.ifaces {
            let should = *lbl != "ap";
            assert_eq!(
                rx.try_recv().is_ok(),
                should,
                "{lbl} must receive the forwarded announce",
            );
        }
    }

    /// `BroadcastFrom` still applies interface-mode announce filtering based
    /// on the origin interface: an announce received on an Internal-mode
    /// interface must not be rebroadcast onto an AP interface, but IS sent
    /// back out the Internal ingress interface.
    #[tokio::test]
    async fn forwarded_announce_rebroadcast_still_applies_mode_filter() {
        let mut h = ModeTestHarness::new();
        let internal_addr = h
            .ifaces
            .iter()
            .find(|(l, _, _)| *l == "internal")
            .unwrap()
            .1;

        let mut msg = forwarded_announce(0xbb);
        msg.tx_type = TxMessageType::BroadcastFrom(internal_addr);
        h.mgr.send_flush(msg).await;

        for (lbl, _addr, rx) in &mut h.ifaces {
            // Internal (source) must receive it back; AP must be blocked by
            // the mode filter; Full and Boundary are unaffected.
            let should = *lbl == "internal" || *lbl == "full" || *lbl == "boundary";
            assert_eq!(
                rx.try_recv().is_ok(),
                should,
                "{lbl}",
            );
        }
    }

    /// Locally-originated announces (hops == 0) must still pass through the
    /// interface-mode filters.  Python's `Transport.outbound()` blocks all
    /// announces on AccessPoint interfaces regardless of hop count; the
    /// filter must not be skipped just because the announce is local.
    #[tokio::test]
    async fn local_announce_still_blocked_on_access_point() {
        let mut h = ModeTestHarness::new();

        let mut msg = announce(0xcc, 0, &[]);
        msg.tx_type = TxMessageType::Broadcast(None);
        h.mgr.send_flush(msg).await;

        for (lbl, _addr, rx) in &mut h.ifaces {
            // AP blocks announces; Full, Boundary and Internal receive the
            // locally-originated announce.
            let should = *lbl != "ap";
            assert_eq!(
                rx.try_recv().is_ok(),
                should,
                "{lbl}",
            );
        }
    }

    #[test]
    fn encode_tx_refuses_packets_at_hop_limit() {
        fn packet(hops: u8) -> Packet {
            Packet {
                header: Header {
                    hops,
                    ..Default::default()
                },
                ifac: None,
                destination: crate::hash::AddressHash::new([0x02; 16]),
                transport: None,
                context: PacketContext::None,
                data: PacketDataBuffer::new_from_slice(b"hop limit"),
            }
        }

        let mut frame = [0u8; 1024];
        assert!(
            encode_tx(None, &packet(crate::packet::HOP_LIMIT - 1), &mut frame).is_ok(),
            "packet just below the hop limit must be encodable"
        );
        assert!(
            encode_tx(None, &packet(crate::packet::HOP_LIMIT), &mut frame).is_err(),
            "packet at the hop limit must not be transmitted, matching Python Packet.send()"
        );
    }

    /// The interface TX/RX helpers must be mutually inverting, and must
    /// reject frames that were masked with a different access code.
    #[tokio::test]
    async fn encode_tx_decode_rx_roundtrip_with_ifac() {
        let config = IfacConfig::derive(Some("test"), None, 8);

        let mut packet = Packet {
            header: Header {
                ifac_flag: IfacFlag::Open,
                header_type: HeaderType::Type1,
                context_flag: ContextFlag::Unset,
                propagation_type: PropagationType::Broadcast,
                destination_type: DestinationType::Single,
                packet_type: PacketType::Data,
                hops: 3,
                ..Default::default()
            },
            ifac: None,
            destination: AddressHash::new([0x01; 16]),
            transport: None,
            context: PacketContext::None,
            data: PacketDataBuffer::new_from_slice(b"interface ifac roundtrip"),
        };

        // In the real flow the manager attaches the IFAC before the packet
        // reaches the interface (see `send_flush`).
        config.attach(&mut packet).expect("attach ifac");

        let mut frame = [0u8; 1024];
        let len = encode_tx(Some(&config), &packet, &mut frame).expect("encode with ifac");

        // The masked frame carries the IFAC flag in byte 0.
        assert_eq!(frame[0] & 0x80, 0x80, "IFAC flag set on the wire");

        let decoded = decode_rx(Some(&config), &frame[..len]).expect("decode with ifac");
        assert_eq!(decoded.destination, packet.destination);
        assert_eq!(decoded.data.as_slice(), packet.data.as_slice());
        assert_eq!(decoded.header.hops, packet.header.hops);

        // A different access code must not verify.
        let wrong = IfacConfig::derive(Some("wrong"), None, 8);
        assert!(decode_rx(Some(&wrong), &frame[..len]).is_err());

        // Without IFAC configured, a frame carrying the IFAC flag is dropped.
        assert!(decode_rx(None, &frame[..len]).is_err());
    }

    #[test]
    fn candidate_ifaces_resolves_direct_messages_through_index() {
        let h = ModeTestHarness::new();
        let full = h.ifaces[0].1;
        let ap = h.ifaces[3].1;

        let direct = h.mgr.candidate_ifaces(TxMessageType::Direct(full));
        assert_eq!(direct.len(), 1, "a direct message has one candidate");
        assert_eq!(direct[0].address, full);

        let direct = h.mgr.candidate_ifaces(TxMessageType::Direct(ap));
        assert_eq!(direct.len(), 1);
        assert_eq!(direct[0].address, ap);

        let unknown = AddressHash::new([0xff; 16]);
        assert!(
            h.mgr
                .candidate_ifaces(TxMessageType::Direct(unknown))
                .is_empty(),
            "an unknown direct target has no candidates"
        );

        assert_eq!(
            h.mgr.candidate_ifaces(TxMessageType::Broadcast(None)).len(),
            4,
            "broadcasts still consider every interface"
        );
    }

    #[tokio::test]
    async fn direct_message_always_reaches_target_interface() {
        let mut h = ModeTestHarness::new();
        let ap_addr = h.ifaces.iter().find(|(l, _, _)| *l == "ap").unwrap().1;

        h.mgr
            .send_flush(TxMessage {
                tx_type: TxMessageType::Direct(ap_addr),
                packet: Packet {
                    header: Header {
                        ifac_flag: IfacFlag::Open,
                        header_type: HeaderType::Type1,
                        context_flag: ContextFlag::Unset,
                        propagation_type: PropagationType::Broadcast,
                        destination_type: DestinationType::Plain,
                        packet_type: PacketType::Data,
                        hops: 0,
                    },
                    ifac: None,
                    destination: AddressHash::new([0xdd; 16]),
                    transport: None,
                    context: PacketContext::None,
                    data: PacketDataBuffer::new_from_slice(&[1]),
                },
            })
            .await;

        // Only the AP interface should receive a Direct message
        for (lbl, _addr, rx) in &mut h.ifaces {
            assert_eq!(
                rx.try_recv().is_ok(),
                *lbl == "ap",
                "{lbl}",
            );
        }
    }

    #[tokio::test]
    async fn forwarded_announce_blocked_on_ap() {
        let mut h = ModeTestHarness::new();
        let full_addr = h.ifaces.iter().find(|(l, _, _)| *l == "full").unwrap().1;

        let mut msg = forwarded_announce(0xaa);
        msg.tx_type = TxMessageType::Broadcast(Some(full_addr));
        h.mgr.send_flush(msg).await;

        // Full (source) excluded by should_send.
        // AP blocked by announce filter (AP blocks all announces).
        // Boundary and Internal receive (no restriction on Full→* announces).
        for (lbl, _addr, rx) in &mut h.ifaces {
            let should = *lbl == "boundary" || *lbl == "internal";
            assert_eq!(
                rx.try_recv().is_ok(),
                should,
                "{lbl}",
            );
        }
    }

    #[tokio::test]
    async fn forwarded_announce_from_boundary_blocked_on_internal_and_ap() {
        let mut h = ModeTestHarness::new();
        let boundary_addr = h.ifaces.iter().find(|(l, _, _)| *l == "boundary").unwrap().1;

        let mut msg = forwarded_announce(0xbb);
        msg.tx_type = TxMessageType::Broadcast(Some(boundary_addr));
        h.mgr.send_flush(msg).await;

        // Boundary (source) excluded by should_send.
        // Internal blocked by announce filter: Internal blocks announces from Boundary.
        // AP blocked by announce filter: AP blocks all announces.
        // Full receives (no restriction).
        for (lbl, _addr, rx) in &mut h.ifaces {
            let should = *lbl == "full";
            assert_eq!(
                rx.try_recv().is_ok(),
                should,
                "{lbl}",
            );
        }
    }

    #[tokio::test]
    async fn forwarded_announce_from_internal_blocked_on_ap() {
        let mut h = ModeTestHarness::new();
        let internal_addr = h.ifaces.iter().find(|(l, _, _)| *l == "internal").unwrap().1;

        let mut msg = forwarded_announce(0xcc);
        msg.tx_type = TxMessageType::Broadcast(Some(internal_addr));
        h.mgr.send_flush(msg).await;

        // Internal (source) excluded by should_send.
        // AP blocked by announce filter (AP blocks all announces).
        // Full and Boundary receive (no restriction on Internal→* announces).
        for (lbl, _addr, rx) in &mut h.ifaces {
            let should = *lbl == "full" || *lbl == "boundary";
            assert_eq!(
                rx.try_recv().is_ok(),
                should,
                "{lbl}",
            );
        }
    }

    #[tokio::test]
    async fn forwarded_announce_from_roaming_blocked_on_boundary_and_ap() {
        let mut h = ModeTestHarness::new();
        let roaming_ch = h.mgr.new_channel_with_pacer(
            4, None, false, None, None, Some(1_000_000.0),
            None, InterfaceMode::Roaming, 0, true, false, true, Arc::new(Mutex::new(0.0)), Arc::new(AtomicU64::new(0)),
            String::new(), String::new(),
        );

        let mut msg = forwarded_announce(0xee);
        msg.tx_type = TxMessageType::Broadcast(Some(roaming_ch.address));
        h.mgr.send_flush(msg).await;

        // Roaming (source) excluded by should_send.
        // Boundary blocked by announce filter: Boundary blocks announces from Roaming.
        // AP blocked by announce filter: AP blocks all announces.
        // Internal receives (no restriction: Python does NOT block Roaming → Internal).
        // Full receives (no restriction).
        for (lbl, _addr, rx) in &mut h.ifaces {
            let should = *lbl == "full" || *lbl == "internal";
            assert_eq!(
                rx.try_recv().is_ok(),
                should,
                "{lbl}",
            );
        }
    }

    #[tokio::test]
    async fn path_response_crosses_boundary_to_internal() {
        let mut h = ModeTestHarness::new();
        let boundary_addr = h.ifaces.iter().find(|(l, _, _)| *l == "boundary").unwrap().1;

        // Create a PathResponse packet from Boundary source.
        let mut msg = forwarded_announce(0xab);
        msg.packet.context = PacketContext::PathResponse;
        msg.tx_type = TxMessageType::Broadcast(Some(boundary_addr));

        h.mgr.send_flush(msg).await;

        // PathResponse must be delivered to Internal even though it
        // originated from Boundary — it is a solicited reply.
        for (lbl, _addr, rx) in &mut h.ifaces {
            let should = *lbl != "boundary"; // source excluded; all others receive
            assert_eq!(
                rx.try_recv().is_ok(),
                should,
                "{lbl}",
            );
        }
    }

    #[test]
    fn reconnect_backoff_escalates_on_short_lived_drop() {
        let mut backoff = INITIAL_RECONNECT_BACKOFF;

        for expected in [
            Duration::from_secs(2),
            Duration::from_secs(4),
            Duration::from_secs(8),
        ] {
            let delay = reconnect_backoff_after_drop(
                Instant::now(),
                &mut backoff,
                INITIAL_RECONNECT_BACKOFF,
                MAX_RECONNECT_BACKOFF,
            );
            assert_eq!(delay, expected);
            assert_eq!(backoff, expected);
        }
    }

    #[test]
    fn reconnect_backoff_caps_at_max() {
        let mut backoff = Duration::from_secs(20);

        let delay = reconnect_backoff_after_drop(
            Instant::now(),
            &mut backoff,
            INITIAL_RECONNECT_BACKOFF,
            MAX_RECONNECT_BACKOFF,
        );
        assert_eq!(delay, MAX_RECONNECT_BACKOFF);
        assert_eq!(backoff, MAX_RECONNECT_BACKOFF);
    }

    #[test]
    fn reconnect_backoff_resets_after_stable_connection() {
        let mut backoff = MAX_RECONNECT_BACKOFF;

        // A connection that stayed up longer than the max backoff is
        // considered stable and resets the backoff to the initial value.
        let connected_at = Instant::now() - MAX_RECONNECT_BACKOFF - Duration::from_secs(1);
        let delay = reconnect_backoff_after_drop(
            connected_at,
            &mut backoff,
            INITIAL_RECONNECT_BACKOFF,
            MAX_RECONNECT_BACKOFF,
        );
        assert_eq!(delay, INITIAL_RECONNECT_BACKOFF);
        assert_eq!(backoff, INITIAL_RECONNECT_BACKOFF);
    }

    #[test]
    fn reconnect_delay_jitter_stays_within_bounds() {
        let base = Duration::from_secs(30);
        for _ in 0..1000 {
            let jittered = jitter_reconnect_delay(base);
            assert!(jittered >= base);
            assert!(jittered <= base * 2);
        }

        // Zero delay stays zero.
        assert_eq!(jitter_reconnect_delay(Duration::ZERO), Duration::ZERO);
        // A sub-second base also stays in [base, 2*base].
        let short = Duration::from_millis(1);
        for _ in 0..100 {
            let jittered = jitter_reconnect_delay(short);
            assert!(jittered >= short);
            assert!(jittered <= short * 2);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn inactive_transient_interfaces_are_reclaimed_but_permanent_and_active_are_not() {
        let mut manager = InterfaceManager::new(4);

        // Permanent interface: configured/spawned, must never be swept.
        let permanent_addr = manager
            .new_channel_with_pacer(
                4, None, false, None, None, None, None, InterfaceMode::Full, 0, true, false, true, Arc::new(Mutex::new(0.0)), Arc::new(AtomicU64::new(0)), String::new(), String::new(),
            )
            .address;

        // Transient interface (per-connection child): sweep-eligible.
        let transient_addr = manager
            .new_channel_with_pacer(
                4, None, false, None, None, None, None, InterfaceMode::Full, 0, true, false, false, Arc::new(Mutex::new(0.0)), Arc::new(AtomicU64::new(0)), String::new(), String::new(),
            )
            .address;

        // Another transient interface that stays active (data flowing).
        let active_transient_addr = manager
            .new_channel_with_pacer(
                4, None, false, None, None, None, None, InterfaceMode::Full, 0, true, false, false, Arc::new(Mutex::new(0.0)), Arc::new(AtomicU64::new(0)), String::new(), String::new(),
            )
            .address;

        assert_eq!(manager.ifaces.len(), 3);

        // Wait past the grace period so the inactive transient interface is idle.
        let grace = Duration::from_secs(600);
        time::advance(grace + Duration::from_secs(1)).await;
        task::yield_now().await;

        // Keep `active_transient_addr` alive with inbound activity.
        manager.record_interface_activity(&active_transient_addr);

        let reclaimed = manager.cleanup_inactive(grace);
        assert_eq!(reclaimed, 1, "only the idle transient interface should be reclaimed");

        // The idle transient interface is gone and its stop was cancelled.
        assert!(
            manager.iface_by_address(&transient_addr).is_none(),
            "idle transient interface should have been removed"
        );

        // Permanent and active transient interfaces survive.
        assert!(manager.iface_by_address(&permanent_addr).is_some());
        assert!(manager.iface_by_address(&active_transient_addr).is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn active_transient_interface_survives_inactivity_sweep() {
        let mut manager = InterfaceManager::new(4);

        let addr = manager
            .new_channel_with_pacer(
                4, None, false, None, None, None, None, InterfaceMode::Full, 0, true, false, false, Arc::new(Mutex::new(0.0)), Arc::new(AtomicU64::new(0)), String::new(), String::new(),
            )
            .address;

        let grace = Duration::from_secs(600);

        // Activity within the grace period keeps the interface alive.
        manager.record_interface_activity(&addr);
        time::advance(grace - Duration::from_secs(1)).await;
        task::yield_now().await;
        manager.record_interface_activity(&addr);
        time::advance(grace - Duration::from_secs(1)).await;
        task::yield_now().await;

        assert_eq!(manager.cleanup_inactive(grace), 0);
        assert!(manager.iface_by_address(&addr).is_some());

        // Once activity stops for >= grace, the interface is reclaimed.
        time::advance(grace + Duration::from_secs(1)).await;
        task::yield_now().await;

        assert_eq!(manager.cleanup_inactive(grace), 1);
        assert!(manager.iface_by_address(&addr).is_none());
    }
}

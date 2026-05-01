//! Reliable delivery layer – sequence tracking, ACK generation,
//! retransmission, and reorder buffering.

use std::collections::{BTreeMap, VecDeque};
use std::time::{Duration, Instant};

use crate::codec::{AcknowledgePayload, AgentMessage, MessageType, PayloadType};

/// Default retransmit timeout.
const DEFAULT_RTO: Duration = Duration::from_secs(3);

/// Maximum retransmit timeout (cap for exponential backoff).
const MAX_RTO: Duration = Duration::from_secs(30);

/// SRTT smoothing factor (α = 1/8).
const SRTT_ALPHA: f64 = 0.125;

/// RTT variance factor (β = 1/4).
const RTTVAR_BETA: f64 = 0.25;

// ── Outbound tracking ────────────────────────────────────────────────

struct InFlightMessage {
    message: AgentMessage,
    sent_at: Instant,
    rto: Duration,
    retransmit_count: u32,
}

// ── Reliable layer ───────────────────────────────────────────────────

/// Manages reliable delivery on top of an unreliable message channel.
pub struct ReliableLayer {
    // Inbound
    next_expected_seq: i64,
    reorder_buffer: BTreeMap<i64, AgentMessage>,
    pending_acks: VecDeque<AgentMessage>,

    // Outbound
    next_send_seq: i64,
    in_flight: BTreeMap<i64, InFlightMessage>,

    // RTT estimation (Jacobson/Karels)
    srtt: Option<f64>,
    rttvar: f64,
    rto: Duration,
}

impl Default for ReliableLayer {
    fn default() -> Self {
        Self::new()
    }
}

impl ReliableLayer {
    pub fn new() -> Self {
        Self {
            next_expected_seq: 0,
            reorder_buffer: BTreeMap::new(),
            pending_acks: VecDeque::new(),

            next_send_seq: 0,
            in_flight: BTreeMap::new(),

            srtt: None,
            rttvar: 0.0,
            rto: DEFAULT_RTO,
        }
    }

    /// Create a new layer with custom starting sequence numbers. Use this
    /// after a handshake that already consumed some sequence numbers.
    pub fn new_continuing(next_expected_seq: i64, next_send_seq: i64) -> Self {
        Self {
            next_expected_seq,
            next_send_seq,
            ..Self::new()
        }
    }

    /// Current retransmit timeout (visible for tests).
    pub fn rto(&self) -> Duration {
        self.rto
    }

    /// Next sequence number that will be assigned to an outbound message.
    pub fn next_send_seq(&self) -> i64 {
        self.next_send_seq
    }

    // ── Inbound ──────────────────────────────────────────────────────

    /// Process an incoming data message. Returns in-order messages ready for
    /// delivery (may be zero or more if reorder buffer drains).
    pub fn on_receive(&mut self, msg: AgentMessage) -> Vec<AgentMessage> {
        // Generate ACK (must mirror the original message's flags).
        let ack_payload = AcknowledgePayload::for_message(&msg);
        let ack_bytes = serde_json::to_vec(&ack_payload).unwrap_or_default();
        let mut ack = AgentMessage::new(
            MessageType::Acknowledge,
            PayloadType::Undefined,
            msg.sequence_number,
            ack_bytes,
        );
        ack.flags = msg.flags;
        self.pending_acks.push_back(ack);

        let seq = msg.sequence_number;

        if seq < self.next_expected_seq {
            // Duplicate; already delivered.
            return vec![];
        }

        if seq == self.next_expected_seq {
            // In order – deliver it and drain any buffered followers.
            let mut delivered = vec![msg];
            self.next_expected_seq = seq + 1;

            while let Some(entry) = self.reorder_buffer.remove(&self.next_expected_seq) {
                delivered.push(entry);
                self.next_expected_seq += 1;
            }

            delivered
        } else {
            // Out of order – buffer.
            self.reorder_buffer.entry(seq).or_insert(msg);
            vec![]
        }
    }

    /// Drain pending ACK messages that should be sent.
    pub fn drain_acks(&mut self) -> Vec<AgentMessage> {
        self.pending_acks.drain(..).collect()
    }

    // ── Outbound ─────────────────────────────────────────────────────

    /// Wrap payload in a sequenced `InputStreamData` message and record it for
    /// retransmission tracking. Returns the message to send.
    pub fn send(&mut self, payload: Vec<u8>, now: Instant) -> AgentMessage {
        let seq = self.next_send_seq;
        self.next_send_seq += 1;

        let msg = AgentMessage::new(
            MessageType::InputStreamData,
            PayloadType::Output,
            seq,
            payload,
        );

        self.in_flight.insert(
            seq,
            InFlightMessage {
                message: msg.clone(),
                sent_at: now,
                rto: self.rto,
                retransmit_count: 0,
            },
        );

        msg
    }

    /// Process an incoming ACK. Updates RTT estimation and removes the message
    /// from the in-flight set.
    pub fn on_ack(&mut self, seq: i64, now: Instant) {
        if let Some(inflight) = self.in_flight.remove(&seq) {
            // Only update RTT for non-retransmitted segments (Karn's algorithm).
            if inflight.retransmit_count == 0 {
                let rtt = now.duration_since(inflight.sent_at).as_secs_f64();
                self.update_rtt(rtt);
            }
        }
    }

    /// Returns messages that need retransmission (their RTO has elapsed).
    /// Updates the retransmit timer with exponential backoff.
    pub fn retransmissions(&mut self, now: Instant) -> Vec<AgentMessage> {
        let mut retransmits = Vec::new();

        for inflight in self.in_flight.values_mut() {
            let deadline = inflight.sent_at + inflight.rto;
            if now >= deadline {
                retransmits.push(inflight.message.clone());
                inflight.sent_at = now;
                inflight.retransmit_count += 1;
                inflight.rto = (inflight.rto * 2).min(MAX_RTO);
            }
        }

        retransmits
    }

    /// Returns the time until the next retransmission is due, or `None` if
    /// there are no in-flight messages.
    pub fn next_retransmit_deadline(&self, now: Instant) -> Option<Duration> {
        self.in_flight
            .values()
            .map(|inf| {
                let deadline = inf.sent_at + inf.rto;
                deadline.saturating_duration_since(now)
            })
            .min()
    }

    // ── RTT estimation (Jacobson/Karels) ─────────────────────────────

    fn update_rtt(&mut self, rtt: f64) {
        match self.srtt {
            None => {
                self.srtt = Some(rtt);
                self.rttvar = rtt / 2.0;
            }
            Some(srtt) => {
                self.rttvar = (1.0 - RTTVAR_BETA) * self.rttvar + RTTVAR_BETA * (srtt - rtt).abs();
                self.srtt = Some((1.0 - SRTT_ALPHA) * srtt + SRTT_ALPHA * rtt);
            }
        }
        let srtt = self.srtt.unwrap();
        let rto_secs = srtt + 4.0 * self.rttvar;
        self.rto = Duration::from_secs_f64(rto_secs.max(0.5)).min(MAX_RTO);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_output(seq: i64, payload: &[u8]) -> AgentMessage {
        AgentMessage::new(
            MessageType::OutputStreamData,
            PayloadType::Output,
            seq,
            payload.to_vec(),
        )
    }

    #[test]
    fn in_order_delivery() {
        let mut rl = ReliableLayer::new();

        let delivered = rl.on_receive(make_output(0, b"first"));
        assert_eq!(delivered.len(), 1);
        assert_eq!(delivered[0].payload, b"first");

        let delivered = rl.on_receive(make_output(1, b"second"));
        assert_eq!(delivered.len(), 1);
        assert_eq!(delivered[0].payload, b"second");
    }

    #[test]
    fn reorder_buffer_drains() {
        let mut rl = ReliableLayer::new();

        // Receive seq 1 first (out of order).
        let delivered = rl.on_receive(make_output(1, b"second"));
        assert!(delivered.is_empty());

        // Receive seq 2 (still missing 0).
        let delivered = rl.on_receive(make_output(2, b"third"));
        assert!(delivered.is_empty());

        // Receive seq 0 → should deliver 0, 1, 2.
        let delivered = rl.on_receive(make_output(0, b"first"));
        assert_eq!(delivered.len(), 3);
        assert_eq!(delivered[0].payload, b"first");
        assert_eq!(delivered[1].payload, b"second");
        assert_eq!(delivered[2].payload, b"third");
    }

    #[test]
    fn duplicate_ignored() {
        let mut rl = ReliableLayer::new();

        rl.on_receive(make_output(0, b"data"));
        let delivered = rl.on_receive(make_output(0, b"data"));
        assert!(delivered.is_empty());
    }

    #[test]
    fn ack_generated_for_each_receive() {
        let mut rl = ReliableLayer::new();

        rl.on_receive(make_output(0, b"a"));
        rl.on_receive(make_output(1, b"b"));

        let acks = rl.drain_acks();
        assert_eq!(acks.len(), 2);
        assert_eq!(acks[0].message_type, MessageType::Acknowledge);
        assert_eq!(acks[1].message_type, MessageType::Acknowledge);
    }

    #[test]
    fn send_assigns_sequence_numbers() {
        let mut rl = ReliableLayer::new();
        let now = Instant::now();

        let m1 = rl.send(b"a".to_vec(), now);
        let m2 = rl.send(b"b".to_vec(), now);

        assert_eq!(m1.sequence_number, 0);
        assert_eq!(m2.sequence_number, 1);
        assert_eq!(rl.next_send_seq(), 2);
    }

    #[test]
    fn retransmission_after_rto() {
        let mut rl = ReliableLayer::new();
        let now = Instant::now();

        rl.send(b"data".to_vec(), now);

        // Before RTO: no retransmissions.
        let retx = rl.retransmissions(now + Duration::from_secs(1));
        assert!(retx.is_empty());

        // After default RTO (3s): should retransmit.
        let retx = rl.retransmissions(now + Duration::from_secs(4));
        assert_eq!(retx.len(), 1);
        assert_eq!(retx[0].payload, b"data");
    }

    #[test]
    fn ack_removes_from_in_flight() {
        let mut rl = ReliableLayer::new();
        let now = Instant::now();

        rl.send(b"data".to_vec(), now);
        rl.on_ack(0, now + Duration::from_millis(100));

        // After ACK, no retransmissions even past RTO.
        let retx = rl.retransmissions(now + Duration::from_secs(10));
        assert!(retx.is_empty());
    }

    #[test]
    fn rto_adapts_to_rtt() {
        let mut rl = ReliableLayer::new();
        let now = Instant::now();

        // Send and ACK quickly → RTO should decrease.
        for i in 0..5 {
            let t = now + Duration::from_millis(i * 200);
            rl.send(vec![i as u8], t);
            rl.on_ack(i as i64, t + Duration::from_millis(50));
        }

        // RTO should be well below the default 3s.
        assert!(rl.rto() < Duration::from_secs(1));
    }

    #[test]
    fn next_retransmit_deadline_none_when_empty() {
        let rl = ReliableLayer::new();
        assert!(rl.next_retransmit_deadline(Instant::now()).is_none());
    }

    #[test]
    fn retransmit_backoff() {
        let mut rl = ReliableLayer::new();
        let now = Instant::now();

        rl.send(b"data".to_vec(), now);

        // First retransmit at ~3s.
        let retx = rl.retransmissions(now + Duration::from_secs(4));
        assert_eq!(retx.len(), 1);

        // Should NOT retransmit again at 5s (backoff doubles to 6s).
        let retx = rl.retransmissions(now + Duration::from_secs(5));
        assert!(retx.is_empty());

        // Should retransmit at ~10s (4s first retransmit + 6s backoff).
        let retx = rl.retransmissions(now + Duration::from_secs(11));
        assert_eq!(retx.len(), 1);
    }
}

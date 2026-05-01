//! Binary message codec for the SSM agent protocol.
//!
//! Each message has a 116-byte fixed header followed by a variable-length payload.
//! The first 4 bytes encode the header length itself (always 116).
//!
//! Layout (all multi-byte integers are big-endian):
//! ```text
//! Offset  Len  Field
//! ------  ---  -----
//!   0      4   HeaderLength      (u32, always 116)
//!   4     32   MessageType       (UTF-8, zero-padded)
//!  36      4   SchemaVersion     (u32, always 1)
//!  40      8   CreatedDate       (u64, epoch millis)
//!  48      8   SequenceNumber    (i64)
//!  56      8   Flags             (u64)
//!  64     16   MessageId         (UUID raw bytes)
//!  80     32   PayloadDigest     (SHA-256 of payload)
//! 112      4   PayloadType       (u32)
//! 116      4   PayloadLength     (u32)
//! 120     ..   Payload
//! ```

use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::error::{Result, SsmTunnelError};

/// Fixed header length (bytes before PayloadLength).
pub const HEADER_LEN: u32 = 116;

/// Total fixed portion including the PayloadLength field itself.
const FIXED_SIZE: usize = 120;

// ── Message types ────────────────────────────────────────────────────

/// Well-known message type strings (max 32 bytes, zero-padded).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageType {
    InputStreamData,
    OutputStreamData,
    Acknowledge,
    ChannelClosed,
    StartPublication,
    PausePublication,
}

impl MessageType {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::InputStreamData => "input_stream_data",
            Self::OutputStreamData => "output_stream_data",
            Self::Acknowledge => "acknowledge",
            Self::ChannelClosed => "channel_closed",
            Self::StartPublication => "start_publication",
            Self::PausePublication => "pause_publication",
        }
    }

    fn from_bytes(buf: &[u8; 32]) -> Result<Self> {
        let s = std::str::from_utf8(buf)
            .map_err(|e| SsmTunnelError::Codec(format!("invalid message type UTF-8: {e}")))?
            .trim_end_matches(|c: char| c == '\0' || c == ' ');
        match s {
            "input_stream_data" => Ok(Self::InputStreamData),
            "output_stream_data" => Ok(Self::OutputStreamData),
            "acknowledge" => Ok(Self::Acknowledge),
            "channel_closed" => Ok(Self::ChannelClosed),
            "start_publication" => Ok(Self::StartPublication),
            "pause_publication" => Ok(Self::PausePublication),
            other => Err(SsmTunnelError::Codec(format!(
                "unknown message type: {other:?}"
            ))),
        }
    }

    fn as_bytes(self) -> [u8; 32] {
        let mut buf = [0u8; 32];
        let s = self.as_str().as_bytes();
        buf[..s.len()].copy_from_slice(s);
        buf
    }
}

// ── Payload types ────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum PayloadType {
    Undefined = 0,
    Output = 1,
    Error = 2,
    Size = 3,
    Parameter = 4,
    HandshakeRequest = 5,
    HandshakeResponse = 6,
    HandshakeComplete = 7,
    EncChallengeRequest = 8,
    EncChallengeResponse = 9,
    Flag = 10,
    StdErr = 11,
    ExitCode = 12,
}

impl PayloadType {
    fn from_u32(v: u32) -> Result<Self> {
        match v {
            0 => Ok(Self::Undefined),
            1 => Ok(Self::Output),
            2 => Ok(Self::Error),
            3 => Ok(Self::Size),
            4 => Ok(Self::Parameter),
            5 => Ok(Self::HandshakeRequest),
            6 => Ok(Self::HandshakeResponse),
            7 => Ok(Self::HandshakeComplete),
            8 => Ok(Self::EncChallengeRequest),
            9 => Ok(Self::EncChallengeResponse),
            10 => Ok(Self::Flag),
            11 => Ok(Self::StdErr),
            12 => Ok(Self::ExitCode),
            other => Err(SsmTunnelError::Codec(format!(
                "unknown payload type: {other}"
            ))),
        }
    }
}

// ── Agent message ────────────────────────────────────────────────────

/// A fully decoded SSM agent-protocol message.
#[derive(Debug, Clone)]
pub struct AgentMessage {
    pub message_type: MessageType,
    pub schema_version: u32,
    pub created_date: u64,
    pub sequence_number: i64,
    pub flags: u64,
    pub message_id: Uuid,
    pub payload_type: PayloadType,
    pub payload: Vec<u8>,
}

impl AgentMessage {
    /// Create a new message with sensible defaults.
    pub fn new(
        message_type: MessageType,
        payload_type: PayloadType,
        sequence_number: i64,
        payload: Vec<u8>,
    ) -> Self {
        Self {
            message_type,
            schema_version: 1,
            created_date: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as u64,
            sequence_number,
            flags: 0,
            message_id: Uuid::new_v4(),
            payload_type,
            payload,
        }
    }

    /// Encode to the binary wire format.
    pub fn encode(&self) -> Vec<u8> {
        let digest = Sha256::digest(&self.payload);
        let payload_len = self.payload.len() as u32;

        let mut buf = Vec::with_capacity(FIXED_SIZE + self.payload.len());

        buf.extend_from_slice(&HEADER_LEN.to_be_bytes());
        buf.extend_from_slice(&self.message_type.as_bytes());
        buf.extend_from_slice(&self.schema_version.to_be_bytes());
        buf.extend_from_slice(&self.created_date.to_be_bytes());
        buf.extend_from_slice(&self.sequence_number.to_be_bytes());
        buf.extend_from_slice(&self.flags.to_be_bytes());
        buf.extend_from_slice(self.message_id.as_bytes());
        buf.extend_from_slice(&digest);
        buf.extend_from_slice(&(self.payload_type as u32).to_be_bytes());
        buf.extend_from_slice(&payload_len.to_be_bytes());
        buf.extend_from_slice(&self.payload);

        buf
    }

    /// Decode from the binary wire format.
    pub fn decode(data: &[u8]) -> Result<Self> {
        if data.len() < FIXED_SIZE {
            return Err(SsmTunnelError::Codec(format!(
                "message too short: {} bytes (need at least {FIXED_SIZE})",
                data.len()
            )));
        }

        let header_len = u32::from_be_bytes(data[0..4].try_into().unwrap());
        if header_len != HEADER_LEN {
            return Err(SsmTunnelError::Codec(format!(
                "unexpected header length: {header_len} (expected {HEADER_LEN})"
            )));
        }

        let message_type = MessageType::from_bytes(data[4..36].try_into().unwrap())?;
        let schema_version = u32::from_be_bytes(data[36..40].try_into().unwrap());
        let created_date = u64::from_be_bytes(data[40..48].try_into().unwrap());
        let sequence_number = i64::from_be_bytes(data[48..56].try_into().unwrap());
        let flags = u64::from_be_bytes(data[56..64].try_into().unwrap());
        let message_id = Uuid::from_bytes(data[64..80].try_into().unwrap());
        let wire_digest: [u8; 32] = data[80..112].try_into().unwrap();
        let payload_type_raw = u32::from_be_bytes(data[112..116].try_into().unwrap());
        let payload_len = u32::from_be_bytes(data[116..120].try_into().unwrap()) as usize;

        if data.len() < FIXED_SIZE + payload_len {
            return Err(SsmTunnelError::Codec(format!(
                "truncated payload: have {} bytes, header says {}",
                data.len() - FIXED_SIZE,
                payload_len
            )));
        }

        let payload = data[FIXED_SIZE..FIXED_SIZE + payload_len].to_vec();

        // Verify digest.
        let computed = Sha256::digest(&payload);
        if computed.as_slice() != wire_digest {
            return Err(SsmTunnelError::Codec(
                "payload SHA-256 digest mismatch".into(),
            ));
        }

        let payload_type = PayloadType::from_u32(payload_type_raw)?;

        Ok(Self {
            message_type,
            schema_version,
            created_date,
            sequence_number,
            flags,
            message_id,
            payload_type,
            payload,
        })
    }
}

// ── Acknowledge payload ──────────────────────────────────────────────

/// The JSON body inside an `acknowledge` message.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AcknowledgePayload {
    pub acknowledged_message_type: String,
    pub acknowledged_message_id: String,
    pub acknowledged_message_sequence_number: i64,
    pub is_sequential_message: bool,
}

impl AcknowledgePayload {
    pub fn for_message(msg: &AgentMessage) -> Self {
        Self {
            acknowledged_message_type: msg.message_type.as_str().to_string(),
            acknowledged_message_id: msg.message_id.to_string(),
            acknowledged_message_sequence_number: msg.sequence_number,
            is_sequential_message: true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_encode_decode() {
        let msg = AgentMessage::new(
            MessageType::OutputStreamData,
            PayloadType::Output,
            42,
            b"hello world".to_vec(),
        );
        let encoded = msg.encode();
        let decoded = AgentMessage::decode(&encoded).unwrap();

        assert_eq!(decoded.message_type, MessageType::OutputStreamData);
        assert_eq!(decoded.payload_type, PayloadType::Output);
        assert_eq!(decoded.sequence_number, 42);
        assert_eq!(decoded.payload, b"hello world");
        assert_eq!(decoded.schema_version, 1);
        assert_eq!(decoded.message_id, msg.message_id);
    }

    #[test]
    fn encode_has_correct_size() {
        let msg = AgentMessage::new(
            MessageType::InputStreamData,
            PayloadType::Output,
            0,
            vec![1, 2, 3],
        );
        let encoded = msg.encode();
        assert_eq!(encoded.len(), FIXED_SIZE + 3);
    }

    #[test]
    fn decode_rejects_short_input() {
        let result = AgentMessage::decode(&[0u8; 10]);
        assert!(result.is_err());
    }

    #[test]
    fn decode_rejects_bad_digest() {
        let msg = AgentMessage::new(
            MessageType::OutputStreamData,
            PayloadType::Output,
            0,
            b"data".to_vec(),
        );
        let mut encoded = msg.encode();
        // Corrupt a digest byte.
        encoded[80] ^= 0xFF;
        let result = AgentMessage::decode(&encoded);
        assert!(result.is_err());
    }

    #[test]
    fn decode_rejects_bad_header_length() {
        let msg = AgentMessage::new(
            MessageType::OutputStreamData,
            PayloadType::Output,
            0,
            vec![],
        );
        let mut encoded = msg.encode();
        // Set header length to something wrong.
        encoded[0..4].copy_from_slice(&999u32.to_be_bytes());
        let result = AgentMessage::decode(&encoded);
        assert!(result.is_err());
    }

    #[test]
    fn acknowledge_payload_serializes() {
        let msg = AgentMessage::new(
            MessageType::OutputStreamData,
            PayloadType::Output,
            7,
            vec![],
        );
        let ack = AcknowledgePayload::for_message(&msg);
        let json = serde_json::to_string(&ack).unwrap();
        assert!(json.contains("output_stream_data"));
        assert!(json.contains(&msg.message_id.to_string()));
    }

    #[test]
    fn all_message_types_round_trip() {
        let types = [
            MessageType::InputStreamData,
            MessageType::OutputStreamData,
            MessageType::Acknowledge,
            MessageType::ChannelClosed,
            MessageType::StartPublication,
            MessageType::PausePublication,
        ];
        for mt in types {
            let bytes = mt.as_bytes();
            let decoded = MessageType::from_bytes(&bytes).unwrap();
            assert_eq!(decoded, mt);
        }
    }

    #[test]
    fn all_payload_types_round_trip() {
        let types = [
            PayloadType::Output,
            PayloadType::Error,
            PayloadType::Flag,
            PayloadType::HandshakeRequest,
            PayloadType::HandshakeResponse,
            PayloadType::HandshakeComplete,
        ];
        for pt in types {
            let decoded = PayloadType::from_u32(pt as u32).unwrap();
            assert_eq!(decoded, pt);
        }
    }
}

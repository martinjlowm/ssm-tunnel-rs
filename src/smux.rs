//! Minimal smux v1 (xtaci/smux) implementation for SSM port forwarding.
//!
//! The SSM agent uses smux to multiplex streams over the SSM data channel
//! when using `AWS-StartPortForwardingSessionToRemoteHost`.
//!
//! Frame format (v1):
//! ```text
//! Byte 0:    version (1)
//! Byte 1:    cmd (SYN=0, FIN=1, PSH=2, NOP=3)
//! Bytes 2-3: data length (u16 LE)
//! Bytes 4-7: stream ID (u32 LE)
//! Bytes 8+:  data (length bytes)
//! ```

use bytes::{Buf, BytesMut};

/// smux protocol version.
const VERSION: u8 = 1;

/// Frame header size in bytes.
const HEADER_SIZE: usize = 8;

/// smux commands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Cmd {
    /// Open a new stream.
    Syn = 0,
    /// Close a stream.
    Fin = 1,
    /// Push data.
    Psh = 2,
    /// No operation / keepalive.
    Nop = 3,
}

impl Cmd {
    fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Syn),
            1 => Some(Self::Fin),
            2 => Some(Self::Psh),
            3 => Some(Self::Nop),
            _ => None,
        }
    }
}

/// A decoded smux frame.
#[derive(Debug, Clone)]
pub struct Frame {
    pub cmd: Cmd,
    pub stream_id: u32,
    pub data: Vec<u8>,
}

impl Frame {
    /// Encode the frame into bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(HEADER_SIZE + self.data.len());
        buf.push(VERSION);
        buf.push(self.cmd as u8);
        buf.extend_from_slice(&(self.data.len() as u16).to_le_bytes());
        buf.extend_from_slice(&self.stream_id.to_le_bytes());
        buf.extend_from_slice(&self.data);
        buf
    }

    /// Create a SYN frame to open a stream.
    pub fn syn(stream_id: u32) -> Self {
        Self {
            cmd: Cmd::Syn,
            stream_id,
            data: Vec::new(),
        }
    }

    /// Create a PSH frame to push data.
    pub fn psh(stream_id: u32, data: Vec<u8>) -> Self {
        Self {
            cmd: Cmd::Psh,
            stream_id,
            data,
        }
    }

    /// Create a FIN frame to close a stream.
    pub fn fin(stream_id: u32) -> Self {
        Self {
            cmd: Cmd::Fin,
            stream_id,
            data: Vec::new(),
        }
    }

    /// Create a NOP frame (keepalive).
    pub fn nop() -> Self {
        Self {
            cmd: Cmd::Nop,
            stream_id: 0,
            data: Vec::new(),
        }
    }
}

/// Codec that reassembles smux frames from a byte stream.
///
/// SSM message payloads form a byte stream; smux frames can span multiple
/// SSM messages or multiple frames can be packed into one message.
pub struct SmuxCodec {
    buf: BytesMut,
}

impl Default for SmuxCodec {
    fn default() -> Self {
        Self::new()
    }
}

impl SmuxCodec {
    pub fn new() -> Self {
        Self {
            buf: BytesMut::new(),
        }
    }

    /// Feed incoming bytes and return any complete frames.
    pub fn decode(&mut self, data: &[u8]) -> Vec<Frame> {
        self.buf.extend_from_slice(data);
        let mut frames = Vec::new();

        loop {
            if self.buf.len() < HEADER_SIZE {
                break;
            }

            let version = self.buf[0];
            if version != VERSION {
                tracing::warn!(version, "unexpected smux version, clearing buffer");
                self.buf.clear();
                break;
            }

            let cmd_byte = self.buf[1];
            let length = u16::from_le_bytes([self.buf[2], self.buf[3]]) as usize;
            let stream_id =
                u32::from_le_bytes([self.buf[4], self.buf[5], self.buf[6], self.buf[7]]);

            if self.buf.len() < HEADER_SIZE + length {
                break; // Need more data.
            }

            let cmd = match Cmd::from_u8(cmd_byte) {
                Some(c) => c,
                None => {
                    tracing::warn!(cmd_byte, "unknown smux command, skipping frame");
                    self.buf.advance(HEADER_SIZE + length);
                    continue;
                }
            };

            self.buf.advance(HEADER_SIZE);
            let data = self.buf.split_to(length).to_vec();

            frames.push(Frame {
                cmd,
                stream_id,
                data,
            });
        }

        frames
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_decode_psh() {
        let frame = Frame::psh(42, b"hello".to_vec());
        let encoded = frame.encode();

        assert_eq!(encoded.len(), HEADER_SIZE + 5);
        assert_eq!(encoded[0], VERSION);
        assert_eq!(encoded[1], Cmd::Psh as u8);

        let mut codec = SmuxCodec::new();
        let frames = codec.decode(&encoded);
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].cmd, Cmd::Psh);
        assert_eq!(frames[0].stream_id, 42);
        assert_eq!(frames[0].data, b"hello");
    }

    #[test]
    fn encode_decode_syn() {
        let frame = Frame::syn(1);
        let encoded = frame.encode();

        let mut codec = SmuxCodec::new();
        let frames = codec.decode(&encoded);
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].cmd, Cmd::Syn);
        assert_eq!(frames[0].stream_id, 1);
        assert!(frames[0].data.is_empty());
    }

    #[test]
    fn multiple_frames_in_one_chunk() {
        let f1 = Frame::syn(1).encode();
        let f2 = Frame::psh(1, b"data".to_vec()).encode();

        let mut combined = Vec::new();
        combined.extend_from_slice(&f1);
        combined.extend_from_slice(&f2);

        let mut codec = SmuxCodec::new();
        let frames = codec.decode(&combined);
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0].cmd, Cmd::Syn);
        assert_eq!(frames[1].cmd, Cmd::Psh);
        assert_eq!(frames[1].data, b"data");
    }

    #[test]
    fn partial_frame_across_chunks() {
        let frame = Frame::psh(1, b"hello world".to_vec());
        let encoded = frame.encode();

        let mut codec = SmuxCodec::new();

        // Feed partial header.
        let frames = codec.decode(&encoded[..4]);
        assert!(frames.is_empty());

        // Feed rest.
        let frames = codec.decode(&encoded[4..]);
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].data, b"hello world");
    }

    #[test]
    fn nop_round_trip() {
        let frame = Frame::nop();
        let encoded = frame.encode();

        let mut codec = SmuxCodec::new();
        let frames = codec.decode(&encoded);
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].cmd, Cmd::Nop);
        assert_eq!(frames[0].stream_id, 0);
    }
}

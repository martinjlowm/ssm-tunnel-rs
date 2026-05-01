//! # ssm-tunnel
//!
//! A Rust implementation of the AWS SSM Session Manager port-forwarding protocol,
//! providing functionality similar to the official
//! [session-manager-plugin](https://github.com/aws/session-manager-plugin).
//!
//! ## Architecture
//!
//! The crate is organized as a layered protocol stack:
//!
//! ```text
//! TCP Listener
//!     └─ Relay (PortForwarder)
//!         └─ Smux v1 multiplexing
//!             └─ Session (message loop)
//!                 └─ ReliableLayer (ACKs, retransmission, RTT estimation)
//!                     └─ Handshake (three-way)
//!                         └─ Codec (116-byte agent message framing)
//!                             └─ WebSocket Transport
//! ```
//!
//! ## Feature flags
//!
//! - `mock` — Enables mock transport and SSM client implementations for testing
//!   without AWS credentials.

pub mod codec;
pub mod error;
pub mod handshake;
pub mod relay;
pub mod reliable;
pub mod session;
pub mod smux;
pub mod ssm_client;
pub mod transport;

// Re-export primary public API.
pub use error::SsmTunnelError;
pub use relay::{ForwarderHandle, PortForwardConfig, PortForwarder};
pub use session::Session;
pub use ssm_client::{AwsSsmClient, SsmClient, StartSessionInput, StartSessionOutput};
pub use transport::{TungsteniteTransport, WebSocketTransport, WsFrame};

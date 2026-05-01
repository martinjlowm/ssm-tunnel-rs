use thiserror::Error;

#[derive(Debug, Error)]
#[non_exhaustive]
pub enum SsmTunnelError {
    #[error("codec error: {0}")]
    Codec(String),

    #[error("handshake failed: {0}")]
    Handshake(String),

    #[error("session error: {0}")]
    Session(String),

    #[error("transport error: {0}")]
    Transport(String),

    #[error("SSM API error: {0}")]
    SsmApi(String),

    #[error("relay error: {0}")]
    Relay(String),

    #[error("timeout: {0}")]
    Timeout(String),

    #[error("connection closed")]
    ConnectionClosed,
}

pub type Result<T> = std::result::Result<T, SsmTunnelError>;

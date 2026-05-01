//! WebSocket transport abstraction.
//!
//! The [`WebSocketTransport`] trait decouples session logic from the actual
//! WebSocket implementation, enabling mock-based testing.

use std::future::Future;

use crate::error::{Result, SsmTunnelError};

/// A frame exchanged over the WebSocket.
#[derive(Debug, Clone)]
pub enum WsFrame {
    Binary(Vec<u8>),
    Text(String),
    Close,
}

/// Abstraction over a WebSocket connection.
pub trait WebSocketTransport: Send {
    /// Send a frame.
    fn send(&mut self, frame: WsFrame) -> impl Future<Output = Result<()>> + Send;

    /// Receive the next frame, or `None` if the connection is closed.
    fn receive(&mut self) -> impl Future<Output = Result<Option<WsFrame>>> + Send;

    /// Initiate a graceful close.
    fn close(&mut self) -> impl Future<Output = Result<()>> + Send;
}

// ── Real implementation: tokio-tungstenite ───────────────────────────

use futures_util::{SinkExt, StreamExt};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};

/// A WebSocket transport backed by `tokio-tungstenite`.
pub struct TungsteniteTransport {
    ws: WebSocketStream<MaybeTlsStream<TcpStream>>,
}

impl TungsteniteTransport {
    /// Connect to the given WebSocket URL.
    pub async fn connect(url: &str) -> Result<Self> {
        let (ws, _response) = tokio_tungstenite::connect_async(url)
            .await
            .map_err(|e| SsmTunnelError::Transport(format!("WebSocket connect failed: {e}")))?;
        Ok(Self { ws })
    }
}

impl WebSocketTransport for TungsteniteTransport {
    async fn send(&mut self, frame: WsFrame) -> Result<()> {
        let msg = match frame {
            WsFrame::Binary(data) => Message::Binary(data.into()),
            WsFrame::Text(text) => Message::Text(text.into()),
            WsFrame::Close => Message::Close(None),
        };
        self.ws
            .send(msg)
            .await
            .map_err(|e| SsmTunnelError::Transport(format!("send failed: {e}")))
    }

    async fn receive(&mut self) -> Result<Option<WsFrame>> {
        loop {
            match self.ws.next().await {
                Some(Ok(Message::Binary(data))) => return Ok(Some(WsFrame::Binary(data.into()))),
                Some(Ok(Message::Close(_))) | None => return Ok(None),
                Some(Ok(Message::Ping(_) | Message::Pong(_) | Message::Frame(_))) => {
                    // Skip control frames and loop.
                    continue;
                }
                Some(Ok(Message::Text(t))) => {
                    return Ok(Some(WsFrame::Binary(t.as_bytes().to_vec())));
                }
                Some(Err(e)) => {
                    return Err(SsmTunnelError::Transport(format!("receive failed: {e}")));
                }
            }
        }
    }

    async fn close(&mut self) -> Result<()> {
        self.ws
            .close(None)
            .await
            .map_err(|e| SsmTunnelError::Transport(format!("close failed: {e}")))
    }
}

// ── Mock transport for testing ───────────────────────────────────────

#[cfg(any(test, feature = "mock"))]
pub mod mock {
    use super::*;
    use tokio::sync::mpsc;

    /// A mock WebSocket transport backed by mpsc channels.
    pub struct MockWebSocketTransport {
        tx: mpsc::Sender<WsFrame>,
        rx: mpsc::Receiver<WsFrame>,
    }

    /// Create a pair of connected mock transports.
    pub fn mock_transport_pair() -> (MockWebSocketTransport, MockWebSocketTransport) {
        let (tx_a, rx_b) = mpsc::channel(64);
        let (tx_b, rx_a) = mpsc::channel(64);
        (
            MockWebSocketTransport { tx: tx_a, rx: rx_a },
            MockWebSocketTransport { tx: tx_b, rx: rx_b },
        )
    }

    impl WebSocketTransport for MockWebSocketTransport {
        async fn send(&mut self, frame: WsFrame) -> Result<()> {
            self.tx
                .send(frame)
                .await
                .map_err(|_| SsmTunnelError::Transport("mock channel closed".into()))
        }

        async fn receive(&mut self) -> Result<Option<WsFrame>> {
            Ok(self.rx.recv().await)
        }

        async fn close(&mut self) -> Result<()> {
            let _ = self.tx.send(WsFrame::Close).await;
            Ok(())
        }
    }
}

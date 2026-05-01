//! Session orchestration – connects the transport, handshake, and reliable
//! delivery layers into a usable bidirectional data channel.

use std::time::Instant;

use tokio::sync::mpsc;
use tracing::{debug, warn};

use crate::codec::{AgentMessage, MessageType, PayloadType};
use crate::error::{Result, SsmTunnelError};
use crate::handshake::{Handshake, HandshakeState};
use crate::reliable::ReliableLayer;
use crate::transport::{WebSocketTransport, WsFrame};

/// A fully established SSM data session.
///
/// After construction, call [`Session::run`] to drive the message loop. Data is
/// exchanged via the provided mpsc channels.
pub struct Session<T: WebSocketTransport> {
    transport: T,
    reliable: ReliableLayer,
}

impl<T: WebSocketTransport> Session<T> {
    /// Perform the WebSocket connect + handshake sequence and return a ready
    /// session.
    pub async fn establish(mut transport: T, token: &str) -> Result<Self> {
        // Send the session token as the first text frame.
        // The SSM service expects a JSON object with TokenValue.
        let open_data = serde_json::json!({
            "MessageSchemaVersion": "1.0",
            "RequestId": uuid::Uuid::new_v4().to_string(),
            "TokenValue": token,
        });
        let payload = serde_json::to_string(&open_data).unwrap();
        debug!("sending session token ({} bytes)", payload.len());
        transport.send(WsFrame::Text(payload)).await?;

        // Run the three-way handshake.
        let mut handshake = Handshake::new();
        let mut next_inbound_seq: i64 = 0;
        let mut next_outbound_seq: i64 = 0;

        while handshake.state() != HandshakeState::Done {
            debug!(
                "handshake state: {:?}, waiting for frame...",
                handshake.state()
            );
            let frame = transport.receive().await?.ok_or_else(|| {
                warn!(
                    "connection closed during handshake (state={:?})",
                    handshake.state()
                );
                SsmTunnelError::ConnectionClosed
            })?;

            let data = match frame {
                WsFrame::Binary(d) => {
                    debug!("received binary frame ({} bytes)", d.len());
                    d
                }
                WsFrame::Text(t) => {
                    debug!("received text frame ({} bytes)", t.len());
                    t.into_bytes()
                }
                WsFrame::Close => {
                    warn!("received close frame during handshake");
                    return Err(SsmTunnelError::ConnectionClosed);
                }
            };

            let msg = AgentMessage::decode(&data).map_err(|e| {
                warn!(
                    "failed to decode agent message ({} bytes): {e}. First 40 bytes: {:02x?}",
                    data.len(),
                    &data[..data.len().min(40)]
                );
                e
            })?;

            debug!(
                "decoded message: type={:?}, payload_type={:?}, seq={}, payload_len={}",
                msg.message_type,
                msg.payload_type,
                msg.sequence_number,
                msg.payload.len()
            );

            // Skip Acknowledge messages during handshake — the agent ACKs our
            // responses but we don't need to act on them.
            if msg.message_type == MessageType::Acknowledge {
                debug!(
                    "skipping Acknowledge during handshake: {}",
                    String::from_utf8_lossy(&msg.payload)
                );
                continue;
            }

            // If we already processed the HandshakeRequest, skip duplicates
            // (the agent retransmits until it gets our response).
            if msg.payload_type == PayloadType::HandshakeRequest
                && handshake.state() == HandshakeState::WaitingForComplete
            {
                debug!("skipping duplicate HandshakeRequest (already responded)");
                continue;
            }

            // ACK the incoming message before processing.
            let mut ack = AgentMessage::new(
                MessageType::Acknowledge,
                PayloadType::Undefined,
                msg.sequence_number,
                serde_json::to_vec(&crate::codec::AcknowledgePayload::for_message(&msg)).unwrap(),
            );
            ack.flags = msg.flags;
            transport.send(WsFrame::Binary(ack.encode())).await?;

            // Track the highest sequence number consumed during handshake
            // so the reliable layer knows where to start.
            if msg.sequence_number >= next_inbound_seq {
                next_inbound_seq = msg.sequence_number + 1;
            }

            if let Some(mut reply) = handshake.process(&msg)? {
                reply.sequence_number = next_outbound_seq;
                next_outbound_seq += 1;
                debug!(
                    "sending handshake reply: payload_type={:?}, seq={}, payload={}",
                    reply.payload_type,
                    reply.sequence_number,
                    String::from_utf8_lossy(&reply.payload)
                );
                transport.send(WsFrame::Binary(reply.encode())).await?;
            }
        }

        debug!(
            "SSM session handshake complete, next_inbound_seq={next_inbound_seq}, next_outbound_seq={next_outbound_seq}"
        );

        Ok(Self {
            transport,
            reliable: ReliableLayer::new_continuing(next_inbound_seq, next_outbound_seq),
        })
    }

    /// Drive the session message loop.
    ///
    /// - `app_rx`: data the application wants to send to the remote side.
    /// - `app_tx`: data received from the remote side, delivered to the application.
    ///
    /// The loop runs until the transport closes or `app_rx` is dropped.
    pub async fn run(
        mut self,
        mut app_rx: mpsc::Receiver<Vec<u8>>,
        app_tx: mpsc::Sender<Vec<u8>>,
    ) -> Result<()> {
        loop {
            let now = Instant::now();

            // Determine next retransmit deadline for timeout.
            let retransmit_sleep = self
                .reliable
                .next_retransmit_deadline(now)
                .unwrap_or(std::time::Duration::from_secs(60));

            tokio::select! {
                // Incoming from WebSocket.
                frame = self.transport.receive() => {
                    match frame? {
                        Some(WsFrame::Binary(data)) => {
                            self.handle_incoming(&data, &app_tx).await?;
                        }
                        Some(WsFrame::Text(data)) => {
                            self.handle_incoming(data.as_bytes(), &app_tx).await?;
                        }
                        Some(WsFrame::Close) | None => {
                            debug!("transport closed");
                            return Ok(());
                        }
                    }
                }

                // Outgoing from application.
                data = app_rx.recv() => {
                    match data {
                        Some(payload) => {
                            debug!(
                                "app→SSM: sending {} bytes, seq={}, first={:02x?}",
                                payload.len(), self.reliable.next_send_seq(),
                                &payload[..payload.len().min(32)]
                            );
                            let msg = self.reliable.send(payload, Instant::now());
                            self.transport.send(WsFrame::Binary(msg.encode())).await?;
                        }
                        None => {
                            // Application dropped its sender; shut down.
                            debug!("application channel closed, shutting down session");
                            self.transport.close().await?;
                            return Ok(());
                        }
                    }
                }

                // Retransmission timer.
                _ = tokio::time::sleep(retransmit_sleep) => {
                    let retransmits = self.reliable.retransmissions(Instant::now());
                    for msg in retransmits {
                        debug!(seq = msg.sequence_number, "retransmitting");
                        self.transport.send(WsFrame::Binary(msg.encode())).await?;
                    }
                }
            }

            // Flush any pending ACKs.
            for ack in self.reliable.drain_acks() {
                self.transport.send(WsFrame::Binary(ack.encode())).await?;
            }
        }
    }

    async fn handle_incoming(&mut self, data: &[u8], app_tx: &mpsc::Sender<Vec<u8>>) -> Result<()> {
        let msg = AgentMessage::decode(data)?;

        debug!(
            "handle_incoming: type={:?}, payload_type={:?}, seq={}, flags={:#x}, payload_len={}",
            msg.message_type,
            msg.payload_type,
            msg.sequence_number,
            msg.flags,
            msg.payload.len()
        );

        match msg.message_type {
            MessageType::OutputStreamData => {
                let delivered = self.reliable.on_receive(msg);
                for m in delivered {
                    debug!(
                        "delivered message: payload_type={:?}, seq={}, payload_len={}, first_bytes={:02x?}",
                        m.payload_type, m.sequence_number, m.payload.len(),
                        &m.payload[..m.payload.len().min(32)]
                    );
                    if m.payload_type == PayloadType::Output
                        && !m.payload.is_empty()
                        && app_tx.send(m.payload).await.is_err()
                    {
                        debug!("application receiver dropped");
                        return Ok(());
                    }
                }
            }
            MessageType::Acknowledge => {
                // Parse ACK and inform reliable layer.
                if let Ok(ack) =
                    serde_json::from_slice::<crate::codec::AcknowledgePayload>(&msg.payload)
                {
                    self.reliable
                        .on_ack(ack.acknowledged_message_sequence_number, Instant::now());
                }
            }
            MessageType::ChannelClosed => {
                debug!("received channel_closed");
                return Err(SsmTunnelError::ConnectionClosed);
            }
            MessageType::StartPublication | MessageType::PausePublication => {
                debug!(mt = ?msg.message_type, "control message (ignored)");
            }
            _ => {
                warn!(mt = ?msg.message_type, "unexpected message type");
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::PayloadType;
    use crate::handshake::{HandshakeComplete, HandshakeRequest, RequestedAction};
    use crate::transport::mock::mock_transport_pair;

    /// Simulate the agent side of a handshake.
    async fn agent_handshake(transport: &mut impl WebSocketTransport) {
        // Receive token.
        let _token = transport.receive().await.unwrap().unwrap();

        // Send HandshakeRequest.
        let request = HandshakeRequest {
            agent_version: "3.1.0.0".to_string(),
            requested_client_actions: vec![RequestedAction {
                action_type: "SessionType".to_string(),
                action_parameters: serde_json::json!({
                    "SessionType": "Port",
                    "Properties": { "portNumber": "5432" }
                }),
            }],
        };
        let request_msg = AgentMessage::new(
            MessageType::OutputStreamData,
            PayloadType::HandshakeRequest,
            0,
            serde_json::to_vec(&request).unwrap(),
        );
        transport
            .send(WsFrame::Binary(request_msg.encode()))
            .await
            .unwrap();

        // Receive ACK + HandshakeResponse (skip ACKs).
        let resp = loop {
            let frame = transport.receive().await.unwrap().unwrap();
            let WsFrame::Binary(data) = frame else {
                panic!("expected binary frame");
            };
            let msg = AgentMessage::decode(&data).unwrap();
            if msg.message_type != MessageType::Acknowledge {
                break msg;
            }
        };
        assert_eq!(resp.payload_type, PayloadType::HandshakeResponse);

        // Send HandshakeComplete (seq=1).
        let complete = HandshakeComplete {
            handshake_time_to_complete: 50,
            customer_message: String::new(),
        };
        let complete_msg = AgentMessage::new(
            MessageType::OutputStreamData,
            PayloadType::HandshakeComplete,
            1,
            serde_json::to_vec(&complete).unwrap(),
        );
        transport
            .send(WsFrame::Binary(complete_msg.encode()))
            .await
            .unwrap();

        // Consume ACK for HandshakeComplete.
        let _ack = transport.receive().await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn session_establish_and_exchange_data() {
        let (client_transport, mut agent_transport) = mock_transport_pair();

        // Run agent handshake in background.
        let agent_handle = tokio::spawn(async move {
            agent_handshake(&mut agent_transport).await;

            // After handshake, agent sends some data (seq=2 follows handshake).
            let data_msg = AgentMessage::new(
                MessageType::OutputStreamData,
                PayloadType::Output,
                2,
                b"hello from agent".to_vec(),
            );
            agent_transport
                .send(WsFrame::Binary(data_msg.encode()))
                .await
                .unwrap();

            // Receive ACK.
            let _ack_frame = agent_transport.receive().await.unwrap();

            // Receive data from client.
            let frame = agent_transport.receive().await.unwrap().unwrap();
            let WsFrame::Binary(data) = frame else {
                panic!("expected binary frame");
            };
            let msg = AgentMessage::decode(&data).unwrap();
            assert_eq!(msg.payload, b"hello from client");

            // Close.
            agent_transport.close().await.unwrap();
        });

        // Establish session.
        let session = Session::establish(client_transport, "test-token")
            .await
            .unwrap();

        let (app_tx_to_session, app_rx_from_app) = mpsc::channel(16);
        let (session_tx_to_app, mut app_rx_from_session) = mpsc::channel(16);

        // Run session in background.
        let session_handle = tokio::spawn(async move {
            let _ = session.run(app_rx_from_app, session_tx_to_app).await;
        });

        // Receive data from agent via session.
        let received = app_rx_from_session.recv().await.unwrap();
        assert_eq!(received, b"hello from agent");

        // Send data to agent via session.
        app_tx_to_session
            .send(b"hello from client".to_vec())
            .await
            .unwrap();

        // Wait for everything to finish.
        agent_handle.await.unwrap();
        // Drop sender to trigger session shutdown.
        drop(app_tx_to_session);
        let _ = session_handle.await;
    }
}

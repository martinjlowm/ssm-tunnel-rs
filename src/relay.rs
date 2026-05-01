//! TCP ↔ SSM session bidirectional relay.
//!
//! [`PortForwarder`] listens on a local TCP port and relays traffic through an
//! SSM session to the remote host.

use std::collections::HashMap;
use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, Mutex};
use tracing::{debug, info, warn};

use crate::error::{Result, SsmTunnelError};
use crate::session::Session;
use crate::ssm_client::{SsmClient, StartSessionInput, StartSessionOutput};
use crate::transport::{TungsteniteTransport, WebSocketTransport};

/// Handle to a running port forwarder. Dropping it signals shutdown.
pub struct ForwarderHandle {
    _shutdown_tx: mpsc::Sender<()>,
    pub local_port: u16,
}

impl ForwarderHandle {
    /// Check if the forwarder task is still alive (channel not closed).
    pub fn is_alive(&self) -> bool {
        !self._shutdown_tx.is_closed()
    }
}

/// Configuration for a port-forwarding session.
pub struct PortForwardConfig {
    /// EC2 instance ID to connect through.
    pub target_instance_id: String,
    /// Remote host to forward to (e.g. an RDS endpoint).
    pub remote_host: String,
    /// Remote port.
    pub remote_port: u16,
}

/// Creates and manages an SSM port-forwarding tunnel.
pub struct PortForwarder;

impl PortForwarder {
    /// Start a port-forwarding tunnel using the real AWS SSM client and
    /// tungstenite WebSocket transport.
    pub async fn start(
        ssm_client: &(impl SsmClient + Sync),
        config: PortForwardConfig,
        local_port: u16,
    ) -> Result<ForwarderHandle> {
        let mut parameters = HashMap::new();
        parameters.insert("host".to_string(), vec![config.remote_host]);
        parameters.insert(
            "portNumber".to_string(),
            vec![config.remote_port.to_string()],
        );
        parameters.insert("localPortNumber".to_string(), vec![local_port.to_string()]);

        let input = StartSessionInput {
            target: config.target_instance_id,
            document_name: "AWS-StartPortForwardingSessionToRemoteHost".to_string(),
            parameters,
        };

        let StartSessionOutput {
            streaming_url,
            token_value,
            session_id,
        } = ssm_client.start_session(input).await?;

        info!(session_id = %session_id, "SSM session started");

        let transport = TungsteniteTransport::connect(&streaming_url).await?;
        let session = Session::establish(transport, &token_value).await?;

        Self::start_relay(session, local_port).await
    }

    /// Start the relay loop for an already-established session.
    /// This is the internal entry point also used by tests with mock transports.
    pub(crate) async fn start_relay<T: WebSocketTransport + 'static>(
        session: Session<T>,
        local_port: u16,
    ) -> Result<ForwarderHandle> {
        let listener = TcpListener::bind(format!("127.0.0.1:{local_port}"))
            .await
            .map_err(|e| SsmTunnelError::Relay(format!("failed to bind port {local_port}: {e}")))?;

        let actual_port = listener
            .local_addr()
            .map_err(|e| SsmTunnelError::Relay(format!("failed to get local addr: {e}")))?
            .port();

        let (shutdown_tx, shutdown_rx) = mpsc::channel::<()>(1);

        tokio::spawn(async move {
            relay_loop(session, listener, shutdown_rx).await;
        });

        info!(port = actual_port, "port forwarder ready");

        Ok(ForwarderHandle {
            _shutdown_tx: shutdown_tx,
            local_port: actual_port,
        })
    }
}

/// Stream ID counter for smux streams (server-side uses even IDs starting at 0,
/// but the official plugin uses odd IDs starting at 1 — we follow that convention).
static NEXT_STREAM_ID: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(1);

async fn relay_loop<T: WebSocketTransport + 'static>(
    session: Session<T>,
    listener: TcpListener,
    mut shutdown_rx: mpsc::Receiver<()>,
) {
    let (to_session_tx, to_session_rx) = mpsc::channel::<Vec<u8>>(256);
    let (from_session_tx, from_session_rx) = mpsc::channel::<Vec<u8>>(256);

    // Run the session message loop in its own task.
    let session_handle = tokio::spawn(async move {
        if let Err(e) = session.run(to_session_rx, from_session_tx).await {
            warn!(error = %e, "session ended with error");
        }
    });

    // Per-stream writers: stream_id → sender that feeds the corresponding TCP writer.
    let stream_writers: Arc<Mutex<HashMap<u32, mpsc::Sender<Vec<u8>>>>> =
        Arc::new(Mutex::new(HashMap::new()));

    // Spawn the demux task: reads from the session, decodes smux frames,
    // and routes PSH data to the correct stream's TCP writer.
    let demux_writers = Arc::clone(&stream_writers);
    let demux_handle = tokio::spawn(async move {
        let mut from_session_rx = from_session_rx;
        let mut codec = crate::smux::SmuxCodec::new();
        while let Some(data) = from_session_rx.recv().await {
            let frames = codec.decode(&data);
            for frame in frames {
                debug!(
                    "SSM→TCP: smux {:?} stream={} data_len={}",
                    frame.cmd,
                    frame.stream_id,
                    frame.data.len()
                );
                match frame.cmd {
                    crate::smux::Cmd::Psh => {
                        if !frame.data.is_empty() {
                            let writers = demux_writers.lock().await;
                            if let Some(tx) = writers.get(&frame.stream_id) {
                                let _ = tx.send(frame.data).await;
                            } else {
                                debug!("SSM→TCP: no writer for stream {}", frame.stream_id);
                            }
                        }
                    }
                    crate::smux::Cmd::Fin => {
                        debug!("SSM→TCP: received FIN for stream {}", frame.stream_id);
                        let mut writers = demux_writers.lock().await;
                        writers.remove(&frame.stream_id);
                    }
                    crate::smux::Cmd::Syn => {
                        debug!("SSM→TCP: received SYN (stream {})", frame.stream_id);
                    }
                    crate::smux::Cmd::Nop => {}
                }
            }
        }
        debug!("demux: session channel closed");
    });

    loop {
        tokio::select! {
            accept_result = listener.accept() => {
                match accept_result {
                    Ok((tcp_stream, addr)) => {
                        debug!(peer = %addr, "accepted TCP connection");
                        let to_session = to_session_tx.clone();
                        let writers = Arc::clone(&stream_writers);

                        // Allocate a stream ID for this connection.
                        let stream_id = NEXT_STREAM_ID.fetch_add(2, std::sync::atomic::Ordering::Relaxed);
                        debug!(stream_id, "opening smux stream");

                        // Register the stream writer channel.
                        let (data_tx, mut data_rx) = mpsc::channel::<Vec<u8>>(256);
                        {
                            let mut w = writers.lock().await;
                            w.insert(stream_id, data_tx);
                        }

                        // Send SYN to open the stream.
                        let syn = crate::smux::Frame::syn(stream_id);
                        if to_session.send(syn.encode()).await.is_err() {
                            warn!("failed to send SYN, session closed");
                            break;
                        }

                        let (mut tcp_read, mut tcp_write) = tcp_stream.into_split();

                        // TCP → session (wrap in smux PSH frames).
                        let to_session_clone = to_session.clone();
                        tokio::spawn(async move {
                            let mut buf = vec![0u8; 4096];
                            loop {
                                match tcp_read.read(&mut buf).await {
                                    Ok(0) => {
                                        debug!("TCP read: EOF (stream {})", stream_id);
                                        let fin = crate::smux::Frame::fin(stream_id);
                                        let _ = to_session_clone.send(fin.encode()).await;
                                        break;
                                    }
                                    Ok(n) => {
                                        debug!(
                                            "TCP→SSM: {} bytes via smux PSH (stream {})",
                                            n, stream_id
                                        );
                                        let psh = crate::smux::Frame::psh(stream_id, buf[..n].to_vec());
                                        if to_session_clone.send(psh.encode()).await.is_err() {
                                            debug!("TCP→SSM: session channel closed (stream {})", stream_id);
                                            break;
                                        }
                                    }
                                    Err(e) => {
                                        warn!(error = %e, "TCP read error (stream {})", stream_id);
                                        break;
                                    }
                                }
                            }
                            // Clean up stream writer on TCP close.
                            let mut w = writers.lock().await;
                            w.remove(&stream_id);
                        });

                        // Session → TCP (receive routed data from demux task).
                        tokio::spawn(async move {
                            while let Some(data) = data_rx.recv().await {
                                if tcp_write.write_all(&data).await.is_err() {
                                    debug!("SSM→TCP: TCP write failed (stream {})", stream_id);
                                    return;
                                }
                            }
                            debug!("SSM→TCP: stream {} data channel closed", stream_id);
                        });
                    }
                    Err(e) => {
                        warn!(error = %e, "TCP accept error");
                    }
                }
            }

            _ = shutdown_rx.recv() => {
                debug!("shutdown signal received");
                break;
            }
        }
    }

    drop(to_session_tx);
    let _ = demux_handle.await;
    let _ = session_handle.await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::{AgentMessage, MessageType, PayloadType};
    use crate::handshake::{HandshakeComplete, HandshakeRequest, RequestedAction};
    use crate::transport::mock::{mock_transport_pair, MockWebSocketTransport};
    use crate::transport::WsFrame;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    /// Simulate the agent side: handshake + smux echo.
    async fn mock_agent(mut transport: MockWebSocketTransport) {
        use crate::smux::{Cmd, Frame, SmuxCodec};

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
        loop {
            let frame = transport.receive().await.unwrap().unwrap();
            let WsFrame::Binary(data) = frame else {
                panic!("expected binary frame");
            };
            let msg = AgentMessage::decode(&data).unwrap();
            if msg.message_type != MessageType::Acknowledge {
                assert_eq!(msg.payload_type, PayloadType::HandshakeResponse);
                break;
            }
        }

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

        // smux echo loop: receive smux frames, echo PSH data back.
        let mut seq = 2i64;
        let mut codec = SmuxCodec::new();
        loop {
            let frame = match transport.receive().await {
                Ok(Some(f)) => f,
                _ => break,
            };
            let WsFrame::Binary(data) = frame else {
                break;
            };

            if let Ok(msg) = AgentMessage::decode(&data) {
                if msg.message_type == MessageType::Acknowledge {
                    continue;
                }
                if msg.message_type == MessageType::InputStreamData {
                    // Parse smux frames from the SSM payload.
                    let smux_frames = codec.decode(&msg.payload);
                    for smux_frame in smux_frames {
                        match smux_frame.cmd {
                            Cmd::Syn => {
                                // Echo SYN back to acknowledge stream open.
                                let syn_reply = Frame::syn(smux_frame.stream_id);
                                let reply = AgentMessage::new(
                                    MessageType::OutputStreamData,
                                    PayloadType::Output,
                                    seq,
                                    syn_reply.encode(),
                                );
                                seq += 1;
                                let _ = transport.send(WsFrame::Binary(reply.encode())).await;
                            }
                            Cmd::Psh => {
                                // Echo PSH data back.
                                let psh_reply = Frame::psh(smux_frame.stream_id, smux_frame.data);
                                let reply = AgentMessage::new(
                                    MessageType::OutputStreamData,
                                    PayloadType::Output,
                                    seq,
                                    psh_reply.encode(),
                                );
                                seq += 1;
                                if transport
                                    .send(WsFrame::Binary(reply.encode()))
                                    .await
                                    .is_err()
                                {
                                    return;
                                }
                            }
                            Cmd::Fin => break,
                            Cmd::Nop => {}
                        }
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn end_to_end_relay() {
        let (client_transport, agent_transport) = mock_transport_pair();

        // Start mock agent.
        let agent_handle = tokio::spawn(mock_agent(agent_transport));

        // Establish session.
        let session = Session::establish(client_transport, "test-token")
            .await
            .unwrap();

        // Bind TCP listener.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let (_shutdown_tx, shutdown_rx) = mpsc::channel::<()>(1);

        let relay_handle = tokio::spawn(async move {
            relay_loop(session, listener, shutdown_rx).await;
        });

        // Connect TCP client.
        let mut tcp = TcpStream::connect(format!("127.0.0.1:{port}"))
            .await
            .unwrap();

        // Send data.
        tcp.write_all(b"ping").await.unwrap();

        // Read echoed data.
        let mut buf = vec![0u8; 1024];
        let n = tokio::time::timeout(std::time::Duration::from_secs(5), tcp.read(&mut buf))
            .await
            .expect("read timed out")
            .unwrap();
        assert_eq!(&buf[..n], b"ping");

        // Shutdown.
        drop(tcp);
        drop(_shutdown_tx);
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), relay_handle).await;
        let _ = agent_handle.await;
    }
}

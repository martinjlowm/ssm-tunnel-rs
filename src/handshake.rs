//! SSM session handshake state machine.
//!
//! After the WebSocket connection is established the agent sends a
//! `HandshakeRequest` (payload type 7). The client must reply with a
//! `HandshakeResponse` (payload type 8). The agent then sends
//! `HandshakeComplete` (payload type 9) to confirm.

use serde::{Deserialize, Serialize};

use crate::codec::{AgentMessage, MessageType, PayloadType};
use crate::error::{Result, SsmTunnelError};

// ── JSON structures ──────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct HandshakeRequest {
    pub agent_version: String,
    pub requested_client_actions: Vec<RequestedAction>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct RequestedAction {
    pub action_type: String,
    pub action_parameters: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct HandshakeResponse {
    pub client_version: String,
    pub processed_client_actions: Vec<ProcessedAction>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct ProcessedAction {
    pub action_type: String,
    pub action_status: u32,
    pub action_result: serde_json::Value,
    pub error: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct HandshakeComplete {
    pub handshake_time_to_complete: i64,
    pub customer_message: String,
}

// ── State machine ────────────────────────────────────────────────────

/// Client version string to report in the handshake response.
/// This mimics the version reported by the official AWS session-manager-plugin.
const CLIENT_VERSION: &str = "1.2.707.0";

/// Action status indicating success.
const ACTION_STATUS_SUCCESS: u32 = 1;
/// Action status indicating failure.
const ACTION_STATUS_FAILED: u32 = 2;

/// Handshake state machine states.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandshakeState {
    /// Waiting for the agent's `HandshakeRequest`.
    WaitingForRequest,
    /// We have sent our `HandshakeResponse`; waiting for `HandshakeComplete`.
    WaitingForComplete,
    /// Handshake finished successfully.
    Done,
    /// Handshake failed.
    Failed,
}

/// Drives the three-way handshake.
pub struct Handshake {
    state: HandshakeState,
}

impl Default for Handshake {
    fn default() -> Self {
        Self::new()
    }
}

impl Handshake {
    pub fn new() -> Self {
        Self {
            state: HandshakeState::WaitingForRequest,
        }
    }

    pub fn state(&self) -> HandshakeState {
        self.state
    }

    /// Feed an incoming `AgentMessage` to the state machine.
    ///
    /// Returns `Some(response_message)` when the client needs to send a reply,
    /// or `None` when no outgoing message is needed.
    pub fn process(&mut self, msg: &AgentMessage) -> Result<Option<AgentMessage>> {
        match self.state {
            HandshakeState::WaitingForRequest => {
                if msg.payload_type != PayloadType::HandshakeRequest {
                    return Err(SsmTunnelError::Handshake(format!(
                        "expected HandshakeRequest, got {:?}",
                        msg.payload_type
                    )));
                }

                let request: HandshakeRequest =
                    serde_json::from_slice(&msg.payload).map_err(|e| {
                        SsmTunnelError::Handshake(format!("bad HandshakeRequest JSON: {e}"))
                    })?;

                tracing::debug!(
                    agent_version = %request.agent_version,
                    actions = request.requested_client_actions.len(),
                    "received handshake request"
                );

                let response = build_response(&request);
                let response_bytes = serde_json::to_vec(&response).map_err(|e| {
                    SsmTunnelError::Handshake(format!("failed to serialize response: {e}"))
                })?;

                let reply = AgentMessage::new(
                    MessageType::InputStreamData,
                    PayloadType::HandshakeResponse,
                    0,
                    response_bytes,
                );

                self.state = HandshakeState::WaitingForComplete;
                Ok(Some(reply))
            }

            HandshakeState::WaitingForComplete => {
                if msg.payload_type != PayloadType::HandshakeComplete {
                    return Err(SsmTunnelError::Handshake(format!(
                        "expected HandshakeComplete, got {:?}",
                        msg.payload_type
                    )));
                }

                let complete: HandshakeComplete =
                    serde_json::from_slice(&msg.payload).map_err(|e| {
                        SsmTunnelError::Handshake(format!("bad HandshakeComplete JSON: {e}"))
                    })?;

                tracing::info!(
                    time_ms = complete.handshake_time_to_complete,
                    customer_message = %complete.customer_message,
                    "handshake complete"
                );

                self.state = HandshakeState::Done;
                Ok(None)
            }

            HandshakeState::Done => Err(SsmTunnelError::Handshake(
                "handshake already complete".into(),
            )),

            HandshakeState::Failed => Err(SsmTunnelError::Handshake(
                "handshake already failed".into(),
            )),
        }
    }
}

fn build_response(request: &HandshakeRequest) -> HandshakeResponse {
    let processed = request
        .requested_client_actions
        .iter()
        .map(|action| {
            let (status, result) = match action.action_type.as_str() {
                "SessionType" => {
                    // Echo only the SessionType, not the full Properties
                    let result = if let Some(st) = action.action_parameters.get("SessionType") {
                        serde_json::json!({"SessionType": st})
                    } else {
                        action.action_parameters.clone()
                    };
                    (ACTION_STATUS_SUCCESS, result)
                }
                _ => (
                    ACTION_STATUS_FAILED,
                    serde_json::json!({"message": "unsupported action type"}),
                ),
            };
            ProcessedAction {
                action_type: action.action_type.clone(),
                action_status: status,
                action_result: result,
                error: String::new(),
            }
        })
        .collect();

    HandshakeResponse {
        client_version: CLIENT_VERSION.to_string(),
        processed_client_actions: processed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::{AgentMessage, MessageType, PayloadType};

    fn make_handshake_request() -> AgentMessage {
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
        let payload = serde_json::to_vec(&request).unwrap();
        AgentMessage::new(
            MessageType::OutputStreamData,
            PayloadType::HandshakeRequest,
            0,
            payload,
        )
    }

    fn make_handshake_complete() -> AgentMessage {
        let complete = HandshakeComplete {
            handshake_time_to_complete: 123,
            customer_message: String::new(),
        };
        let payload = serde_json::to_vec(&complete).unwrap();
        AgentMessage::new(
            MessageType::OutputStreamData,
            PayloadType::HandshakeComplete,
            0,
            payload,
        )
    }

    #[test]
    fn full_handshake_flow() {
        let mut hs = Handshake::new();
        assert_eq!(hs.state(), HandshakeState::WaitingForRequest);

        // Process handshake request → should produce a response.
        let request_msg = make_handshake_request();
        let reply = hs.process(&request_msg).unwrap();
        assert!(reply.is_some());
        let reply = reply.unwrap();
        assert_eq!(reply.payload_type, PayloadType::HandshakeResponse);
        assert_eq!(hs.state(), HandshakeState::WaitingForComplete);

        // Verify response JSON.
        let response: HandshakeResponse = serde_json::from_slice(&reply.payload).unwrap();
        assert_eq!(response.client_version, "1.2.707.0");
        assert_eq!(response.processed_client_actions.len(), 1);
        assert_eq!(
            response.processed_client_actions[0].action_status,
            ACTION_STATUS_SUCCESS
        );

        // Process handshake complete → no reply needed.
        let complete_msg = make_handshake_complete();
        let reply = hs.process(&complete_msg).unwrap();
        assert!(reply.is_none());
        assert_eq!(hs.state(), HandshakeState::Done);
    }

    #[test]
    fn wrong_payload_type_in_waiting_for_request() {
        let mut hs = Handshake::new();
        let bad_msg = AgentMessage::new(
            MessageType::OutputStreamData,
            PayloadType::Output,
            0,
            vec![],
        );
        assert!(hs.process(&bad_msg).is_err());
    }

    #[test]
    fn wrong_payload_type_in_waiting_for_complete() {
        let mut hs = Handshake::new();
        let request_msg = make_handshake_request();
        hs.process(&request_msg).unwrap();

        let bad_msg = AgentMessage::new(
            MessageType::OutputStreamData,
            PayloadType::Output,
            0,
            vec![],
        );
        assert!(hs.process(&bad_msg).is_err());
    }

    #[test]
    fn process_after_done_errors() {
        let mut hs = Handshake::new();
        hs.process(&make_handshake_request()).unwrap();
        hs.process(&make_handshake_complete()).unwrap();
        assert!(hs.process(&make_handshake_request()).is_err());
    }
}

//! Abstraction over the SSM `StartSession` API call.

use std::future::Future;

use crate::error::{Result, SsmTunnelError};

/// Output from a successful `StartSession` call.
#[derive(Debug, Clone)]
pub struct StartSessionOutput {
    /// The WebSocket URL to connect to.
    pub streaming_url: String,
    /// The session token to include (sent as the first text frame).
    pub token_value: String,
    /// The session ID.
    pub session_id: String,
}

/// Parameters for a `StartSession` call.
#[derive(Debug, Clone)]
pub struct StartSessionInput {
    /// EC2 instance ID (the target).
    pub target: String,
    /// SSM document name (e.g. `AWS-StartPortForwardingSessionToRemoteHost`).
    pub document_name: String,
    /// Session parameters as JSON key→value-list pairs.
    pub parameters: std::collections::HashMap<String, Vec<String>>,
}

/// Trait abstracting the SSM StartSession API.
pub trait SsmClient: Send {
    fn start_session(
        &self,
        input: StartSessionInput,
    ) -> impl Future<Output = Result<StartSessionOutput>> + Send;
}

// ── Real implementation ──────────────────────────────────────────────

/// AWS SDK-backed SSM client.
pub struct AwsSsmClient {
    inner: aws_sdk_ssm::Client,
}

impl AwsSsmClient {
    pub fn new(inner: aws_sdk_ssm::Client) -> Self {
        Self { inner }
    }

    pub fn from_config(config: &aws_config::SdkConfig) -> Self {
        Self {
            inner: aws_sdk_ssm::Client::new(config),
        }
    }
}

impl SsmClient for AwsSsmClient {
    async fn start_session(&self, input: StartSessionInput) -> Result<StartSessionOutput> {
        let mut req = self
            .inner
            .start_session()
            .target(&input.target)
            .document_name(&input.document_name);

        for (key, values) in &input.parameters {
            req = req.parameters(key.clone(), values.clone());
        }

        let resp = req
            .send()
            .await
            .map_err(|e| SsmTunnelError::SsmApi(format!("StartSession failed: {e}")))?;

        let streaming_url = resp
            .stream_url()
            .ok_or_else(|| SsmTunnelError::SsmApi("no stream_url in response".into()))?
            .to_string();

        let token_value = resp
            .token_value()
            .ok_or_else(|| SsmTunnelError::SsmApi("no token_value in response".into()))?
            .to_string();

        let session_id = resp
            .session_id()
            .ok_or_else(|| SsmTunnelError::SsmApi("no session_id in response".into()))?
            .to_string();

        Ok(StartSessionOutput {
            streaming_url,
            token_value,
            session_id,
        })
    }
}

// ── Mock implementation ──────────────────────────────────────────────

#[cfg(any(test, feature = "mock"))]
pub mod mock {
    use super::*;

    /// A mock SSM client that returns a canned response.
    pub struct MockSsmClient {
        pub output: StartSessionOutput,
    }

    impl MockSsmClient {
        pub fn new(streaming_url: &str, token: &str, session_id: &str) -> Self {
            Self {
                output: StartSessionOutput {
                    streaming_url: streaming_url.to_string(),
                    token_value: token.to_string(),
                    session_id: session_id.to_string(),
                },
            }
        }
    }

    impl SsmClient for MockSsmClient {
        async fn start_session(&self, _input: StartSessionInput) -> Result<StartSessionOutput> {
            Ok(self.output.clone())
        }
    }
}

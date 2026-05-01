//! Example: implementing the `SsmClient` trait for custom use cases.
//!
//! This shows how to create a custom SSM client that wraps additional
//! logic (e.g. assuming a role, logging, or using a different API).

use ssm_tunnel::{SsmClient, StartSessionInput, StartSessionOutput};

struct LoggingSsmClient {
    inner: ssm_tunnel::AwsSsmClient,
}

impl SsmClient for LoggingSsmClient {
    async fn start_session(
        &self,
        input: StartSessionInput,
    ) -> ssm_tunnel::error::Result<StartSessionOutput> {
        println!(
            "Starting session: target={}, document={}",
            input.target, input.document_name
        );
        let output = self.inner.start_session(input).await?;
        println!("Session started: id={}", output.session_id);
        Ok(output)
    }
}

#[tokio::main]
async fn main() {
    let config = aws_config::load_defaults(aws_config::BehaviorVersion::latest()).await;
    let client = LoggingSsmClient {
        inner: ssm_tunnel::AwsSsmClient::from_config(&config),
    };

    // Use `client` with PortForwarder::start() just like AwsSsmClient.
    println!("Custom SsmClient implementation ready.");
    println!("Pass it to PortForwarder::start() to use.");
    drop(client);
}

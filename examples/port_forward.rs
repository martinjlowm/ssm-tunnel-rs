//! Basic port forwarding example.
//!
//! Forwards a local TCP port to a remote host through an SSM session.
//!
//! Usage:
//!   cargo run --example port_forward -- <instance-id> <remote-host> <remote-port> [local-port]

use ssm_tunnel::{AwsSsmClient, PortForwardConfig, PortForwarder};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt::init();

    let args: Vec<String> = std::env::args().collect();
    if args.len() < 4 {
        eprintln!(
            "Usage: {} <instance-id> <remote-host> <remote-port> [local-port]",
            args[0]
        );
        std::process::exit(1);
    }

    let instance_id = &args[1];
    let remote_host = &args[2];
    let remote_port: u16 = args[3].parse()?;
    let local_port: u16 = args.get(4).map(|s| s.parse()).transpose()?.unwrap_or(0);

    let config = aws_config::load_defaults(aws_config::BehaviorVersion::latest()).await;
    let ssm = AwsSsmClient::from_config(&config);

    let handle = PortForwarder::start(
        &ssm,
        PortForwardConfig {
            target_instance_id: instance_id.clone(),
            remote_host: remote_host.clone(),
            remote_port,
        },
        local_port,
    )
    .await?;

    println!("Tunnel open on 127.0.0.1:{}", handle.local_port);
    println!("Press Ctrl+C to close.");

    tokio::signal::ctrl_c().await?;
    println!("Shutting down...");

    Ok(())
}

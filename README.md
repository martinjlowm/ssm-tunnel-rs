# ssm-tunnel

A Rust implementation of the AWS SSM Session Manager port-forwarding protocol.

This project mimics the behavior of the official [session-manager-plugin](https://github.com/aws/session-manager-plugin), reimplemented as an embeddable Rust library rather than a standalone CLI tool.

## Features

- Full SSM agent binary protocol codec (116-byte header framing)
- Three-way handshake state machine
- Reliable delivery with Jacobson/Karels RTT estimation, reorder buffering, and retransmission
- [smux v1](https://github.com/xtaci/smux) stream multiplexing for concurrent TCP connections
- Trait-based `SsmClient` and `WebSocketTransport` abstractions for testability
- Mock implementations via the `mock` feature flag

## Architecture

```text
TCP Listener
    └─ Relay (PortForwarder)
        └─ Smux v1 multiplexing
            └─ Session (message loop)
                └─ ReliableLayer (ACKs, retransmission, RTT estimation)
                    └─ Handshake (three-way)
                        └─ Codec (116-byte agent message framing)
                            └─ WebSocket Transport
```

## Usage

```rust
use ssm_tunnel::{AwsSsmClient, PortForwardConfig, PortForwarder};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = aws_config::load_defaults(aws_config::BehaviorVersion::latest()).await;
    let ssm = AwsSsmClient::from_config(&config);

    let handle = PortForwarder::start(
        &ssm,
        PortForwardConfig {
            target_instance_id: "i-0123456789abcdef0".into(),
            remote_host: "mydb.cluster-xyz.us-east-1.rds.amazonaws.com".into(),
            remote_port: 5432,
        },
        5432,
    ).await?;

    println!("Tunnel open on 127.0.0.1:{}", handle.local_port);

    // Keep the handle alive to maintain the tunnel.
    // Dropping it signals shutdown.
    tokio::signal::ctrl_c().await?;
    Ok(())
}
```

## Feature flags

- **`mock`** -- Enables `MockWebSocketTransport` and `MockSsmClient` for testing without AWS credentials.

## Known limitations

- No automatic reconnection on WebSocket disconnect
- Timeouts (`DEFAULT_RTO`, `MAX_RTO`) are not yet configurable
- Stream ID allocation uses a global counter shared across all forwarder instances

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or <http://www.apache.org/licenses/LICENSE-2.0>)
- MIT license ([LICENSE-MIT](LICENSE-MIT) or <http://opensource.org/licenses/MIT>)

at your option.

// SPDX-License-Identifier: MIT
// Copyright (c) Microsoft Corporation.

//! The Siguldry bridge.
mod metrics_utils;

use std::{fmt::Debug, net::SocketAddr, pin::Pin, str::FromStr, time::Duration};

use anyhow::{Context, anyhow};
use openssl::ssl::Ssl;
use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{mpsc, oneshot},
};
use tokio_openssl::SslStream;
use tokio_util::{
    sync::CancellationToken,
    task::{AbortOnDropHandle, TaskTracker},
};
use tracing::{Instrument, instrument};
use uuid::Uuid;
use zerocopy::{IntoBytes, TryFromBytes};

use crate::{
    config::Credentials,
    protocol::{self, BridgeStatus, ProtocolAck, Role, peer_common_name},
};

#[cfg(feature = "cli")]
pub use metrics_utils::init as init_metrics;

type Connection = (SslStream<TcpStream>, SocketAddr);

/// A connection from the client or server which hasn't been bridged.
///
/// A task will poll the connection until the user calls [`PendingConnection::take`] which
/// will return None if the connection is no longer alive.
struct PendingConnection {
    remote_addr: SocketAddr,
    take_tx: oneshot::Sender<()>,
    connection_watcher: AbortOnDropHandle<Option<Connection>>,
}

impl PendingConnection {
    fn new(connection: Connection, role: Role) -> Self {
        let (mut stream, remote_addr) = connection;
        let (take_tx, take_rx) = oneshot::channel();
        let idle_guard =
            matches!(role, Role::Server).then(metrics_utils::GaugeGuard::idle_server_connection);

        let connection_watcher = AbortOnDropHandle::new(tokio::spawn(async move {
            let _idle_guard = idle_guard;
            // At this point we haven't sent the ProtocolAck, so the connection should never receive anything.
            // If it does, or if they disconnect before the connection is claimed, we'll drop the connection.
            let mut unexpected_data = [0_u8; 1];
            tokio::select! {
                result = stream.read(&mut unexpected_data) => {
                    match result {
                        Ok(0) => tracing::info!(?remote_addr, ?role, "Pending connection closed"),
                        Ok(_) => tracing::error!(?remote_addr, ?role, "Pending connection sent data before it was bridged"),
                        Err(error) => tracing::info!(reason=?error, ?remote_addr, ?role, "Pending connection disconnected"),
                    }
                    None
                }
                result = take_rx => {
                    result.ok().map(|_| (stream, remote_addr))
                }
            }
        }));

        Self {
            remote_addr,
            take_tx,
            connection_watcher,
        }
    }

    /// Take the pending connection.
    ///
    /// Returns None if the connection has been dropped, closed, or the tokio task watching the connection
    /// failed to join.
    async fn take(self) -> Option<Connection> {
        self.take_tx.send(()).ok()?;
        tokio::time::timeout(Duration::from_secs(1), self.connection_watcher)
            .await
            .map(Result::ok)
            .ok()??
    }

    async fn shutdown(self) {
        if let Some((mut conn, remote_addr)) = self.take().await {
            tracing::trace!(?remote_addr, "Cancelling pending connection");
            let _ = tokio::time::timeout(Duration::from_secs(3), conn.shutdown()).await;
        }
    }
}

/// Configuration for the siguldry bridge.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// The socket address to listen on for incoming connections from Siguldry servers.
    ///
    /// The default is to listen on all interfaces on port 44333.
    pub server_listening_address: SocketAddr,
    /// The socket address to listen on for incoming connections from Siguldry clients.
    ///
    /// The default is to listen on all interfaces on port 44334.
    pub client_listening_address: SocketAddr,
    /// The TLS credentials for the server and client listeners.
    pub credentials: Credentials,
    /// Expose Prometheus metrics over HTTP.
    /// Metrics are disabled unless this is set.
    pub metrics: Option<Metrics>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Metrics {
    pub http_listener: SocketAddr,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            server_listening_address: SocketAddr::from_str("[::]:44333")
                .expect("the default should be valid"),
            client_listening_address: SocketAddr::from_str("[::]:44334")
                .expect("the default should be valid"),
            credentials: Credentials {
                private_key: "siguldry.bridge.private_key.pem".into(),
                certificate: "siguldry.bridge.certificate.pem".into(),
                ca_certificate: "siguldry.ca_certificate.pem".into(),
            },
            metrics: None,
        }
    }
}

#[cfg(feature = "cli")]
impl std::fmt::Display for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}",
            toml::ser::to_string_pretty(&self).unwrap_or_default()
        )
    }
}

async fn accept_conn(
    tcp_listener: &TcpListener,
    ssl: Ssl,
    role: Role,
) -> anyhow::Result<(SslStream<TcpStream>, SocketAddr)> {
    let (tcp_stream, client_addr) = tcp_listener.accept().await?;
    tracing::debug!(listener=?tcp_listener.local_addr()?, ?client_addr, "New TCP connection established");

    let mut stream = tokio_openssl::SslStream::new(ssl, tcp_stream)?;
    Pin::new(&mut stream).accept().await?;
    tracing::debug!(listener=?tcp_listener.local_addr()?, ?client_addr, "TLS session established");

    let mut header_buf = [0_u8; std::mem::size_of::<protocol::ProtocolHeader>()];
    stream.read_exact(&mut header_buf).await?;
    let header = protocol::ProtocolHeader::try_ref_from_bytes(&header_buf)
        .map_err(|err| anyhow!("Failed to parse protocol header: {err}"))?;

    match header.check(role) {
        BridgeStatus::Ok => {
            tracing::trace!(header=?header, "Protocol header passed validation");
        }
        error => {
            let ack = ProtocolAck::new(error);
            stream.write_all(ack.as_bytes()).await?;
            return Err(anyhow::anyhow!(
                "Incoming connection sent an invalid header; dropping connection"
            ));
        }
    }

    let peer_name = peer_common_name(&stream);
    match &peer_name {
        Ok(user) => {
            // We defer acking good connections until we have both sides so that they can share a session id
            tracing::info!(user, ?role, "Connection established");
        }
        Err(protocol::Error::MissingCommonName) => {
            tracing::warn!(
                "Incoming connection presented a client certificate without a common name; dropping connection"
            );
            let ack = protocol::ProtocolAck::new(protocol::BridgeStatus::MissingCommonName);
            stream.write_all(ack.as_bytes()).await?;
        }
        Err(error) => {
            tracing::warn!(?error, "Failed to parse the client certificate");
        }
    };
    peer_name?;

    Ok((stream, client_addr))
}

async fn inner_listen(
    config: Config,
    halt_token: CancellationToken,
    client_listener: TcpListener,
    server_listener: TcpListener,
) -> anyhow::Result<()> {
    let tls_config = config
        .credentials
        .ssl_acceptor()
        .context("failed to create TLS configuration from configured credentials")?;
    let request_tracker = TaskTracker::new();

    let (server_conns_tx, mut server_conns_rx) = mpsc::channel::<PendingConnection>(128);
    let (client_conns_tx, mut client_conns_rx) = mpsc::channel::<PendingConnection>(128);

    let server_acceptor_halt = halt_token.clone();
    let server_tls_config = tls_config.clone();
    let server_acceptor = tokio::spawn(async move {
        let tls_config = server_tls_config;
        loop {
            // `accept_conn` is not cancel safe, but we will never resume it if it is canceled, so
            // that's okay. However, we can't plop all these into a single select without
            // refactoring significantly to make accept_conn safe, so leave it like this for now
            tokio::select! {
                _ = server_acceptor_halt.cancelled() => {
                    tracing::info!("Shutdown requested, no new requests will be accepted");
                    break;
                },
                maybe_conn = accept_conn(&server_listener, Ssl::new(tls_config.context())?, Role::Server) => {
                    match maybe_conn {
                        Ok(conn) => server_conns_tx.send(PendingConnection::new(conn, Role::Server)).await?,
                        Err(error) => tracing::warn!(?error, "Failed to accept new server connection"),
                    }
                }
            }
        }
        Ok::<_, anyhow::Error>(())
    });
    let client_acceptor_halt = halt_token.clone();
    let client_acceptor = tokio::spawn(async move {
        loop {
            // `accept_conn` is not cancel safe, but we will never resume it if it is canceled, so
            // that's okay. However, we can't plop all these into a single select without
            // refactoring significantly to make accept_conn safe, so leave it like this for now
            tokio::select! {
                _ = client_acceptor_halt.cancelled() => {
                    tracing::info!("Shutdown requested, no new requests will be accepted");
                    break;
                },
                maybe_conn = accept_conn(&client_listener, Ssl::new(tls_config.context())?, Role::Client) => {
                    match maybe_conn {
                        Ok(conn) => client_conns_tx.send(PendingConnection::new(conn, Role::Client)).await?,
                        Err(error) => tracing::warn!(?error, "Failed to accept new client connection"),
                    }
                }
            }
        }
        Ok::<_, anyhow::Error>(())
    });

    let mut pending_client = None;
    let mut pending_server = None;
    'accept: loop {
        tokio::select! {
            _ = halt_token.cancelled() => {
                tracing::info!("Shutdown requested, no new requests will be bridged");
                break 'accept;
            },
            connection = client_conns_rx.recv(), if pending_client.is_none() => {
                if let Some(connection) = connection {
                    pending_client = Some(connection);
                } else {
                    tracing::info!("Channels for incoming connections closed; beginning shutdown");
                    break 'accept;
                }
            }
            connection = server_conns_rx.recv(), if pending_server.is_none() => {
                if let Some(connection) = connection {
                    pending_server = Some(connection);
                } else {
                    tracing::info!("Channels for incoming connections closed; beginning shutdown");
                    break 'accept;
                }
            }
        }

        if let Some(client_conn) = pending_client.take()
            && let Some(server_conn) = pending_server.take()
        {
            let Some(server_conn) = server_conn.take().await else {
                pending_client = Some(client_conn);
                continue;
            };
            let Some(client_conn) = client_conn.take().await else {
                pending_server = Some(PendingConnection::new(server_conn, Role::Server));
                continue;
            };

            let ack = protocol::ProtocolAck::new(protocol::BridgeStatus::Ok);
            request_tracker
                .spawn(bridge(ack, client_conn, server_conn).instrument(tracing::Span::current()));
        }
    }

    drop(pending_client);
    drop(pending_server);
    while let Some(connection) = client_conns_rx.recv().await {
        tracing::info!(?connection.remote_addr, "Cancelling client connection that was pending as the service is shutting down");
        request_tracker.spawn(connection.shutdown());
    }
    while let Some(connection) = server_conns_rx.recv().await {
        request_tracker.spawn(connection.shutdown());
    }

    request_tracker.close();
    request_tracker.wait().await;
    server_acceptor.await??;
    client_acceptor.await??;

    Ok(())
}

pub struct Listener {
    /// The socket address client connections are expected to arrive on. This is primarily
    /// useful for tests when binding to port 0.
    client_addr: SocketAddr,
    /// The socket address server connections are expected to arrive on. This is primarily
    /// useful for tests when binding to port 0.
    server_addr: SocketAddr,
    /// A task that is accepting incoming connections. Once the [`CancellationToken`] provided
    /// to the [`listen`] function has been cancelled, this task will complete once all existing
    /// connections complete.
    task: tokio::task::JoinHandle<Result<(), anyhow::Error>>,
    halt_token: CancellationToken,
}

impl Listener {
    /// Get the port number the bridge is listening on for client connections.
    pub fn client_port(&self) -> u16 {
        self.client_addr.port()
    }

    /// Get the port number the bridge is listening on for server connections.
    pub fn server_port(&self) -> u16 {
        self.server_addr.port()
    }

    /// Get a cancellation token which can be used to start the graceful shutdown of this
    /// listener.
    pub fn halt_token(&self) -> CancellationToken {
        self.halt_token.clone()
    }

    pub async fn wait_to_finish(self) -> anyhow::Result<()> {
        self.task.await?
    }

    /// Stop accepting new connections and wait for existing connections to complete.
    ///
    /// Existing connections can run for an arbitrarily long time, so users should wrap
    /// this call in a timeout if they don't have an arbitrarily long time to wait.
    pub async fn halt(self) -> anyhow::Result<()> {
        self.halt_token.cancel();
        self.task.await??;

        Ok(())
    }
}

/// Act as a Siguldry bridge on the provided socket addresses.
///
/// This function returns once the server and client TCP listeners have been established.
#[instrument(skip_all, err)]
pub async fn listen(config: Config) -> anyhow::Result<Listener> {
    let client_listener = TcpListener::bind(config.client_listening_address)
        .await
        .context("Failed to bind to client port")?;
    let server_listener = TcpListener::bind(config.server_listening_address)
        .await
        .context("Failed to bind to server port")?;
    let client_addr = client_listener.local_addr()?;
    let server_addr = server_listener.local_addr()?;
    let halt_token = CancellationToken::new();

    let task = tokio::spawn(
        inner_listen(config, halt_token.clone(), client_listener, server_listener)
            .instrument(tracing::Span::current()),
    );
    Ok(Listener {
        client_addr,
        server_addr,
        task,
        halt_token,
    })
}

#[instrument(
    skip_all,
    err,
    fields(
        client_addr = ?client.1,
        server_addr = ?server.1,
        session_id = %Uuid::from_u128(ack.session_id.get())
    )
)]
async fn bridge(
    ack: ProtocolAck,
    client: (SslStream<TcpStream>, SocketAddr),
    server: (SslStream<TcpStream>, SocketAddr),
) -> anyhow::Result<()> {
    let (mut client_conn, _) = client;
    let (mut server_conn, _) = server;
    tokio::try_join!(
        client_conn.write_all(ack.as_bytes()),
        server_conn.write_all(ack.as_bytes())
    )?;
    tracing::info!("Bridging new connection");
    let _active_guard = metrics_utils::GaugeGuard::active_connection();

    // Tokio offers a copy_bidirectional function, but for some reason it's causing
    // the connections to end ungracefully. This is a gross manual implementation and
    // at some point we should investigate further why copy_bidirectional causes the
    // connections to end with tls_retry_write_records failures.
    //
    // This approach is definitely the slowest way we could handle this, but payloads
    // should be extremely small and requests relatively infrequent.
    let mut client_to_server_buf = [0u8; 1024 * 16];
    let mut server_to_client_buf = [0u8; 1024 * 16];
    let mut client_read_done = false;
    let mut server_read_done = false;
    let mut client_sent_bytes: u64 = 0;
    let mut server_sent_bytes: u64 = 0;

    loop {
        if client_read_done && server_read_done {
            break;
        }
        tokio::select! {
            result = client_conn.read(&mut client_to_server_buf), if !client_read_done => {
                match result {
                    Ok(0) => {
                        tracing::trace!("Client sent EOF");
                        client_read_done = true;
                        if !server_read_done {
                            match tokio::time::timeout(Duration::from_secs(10), server_conn.shutdown()).await {
                                Ok(Ok(())) => tracing::trace!("Successfully closed server connection"),
                                Ok(Err(error)) => tracing::warn!(?error, "Failed to gracefully shut down server connection"),
                                Err(_elapsed) => tracing::warn!("Timed out waiting for the server connection to shut down"),
                            }
                        }
                    }
                    Ok(n) => {
                        let slice = client_to_server_buf.get(..n).expect("AsyncRead impl provided invalid value");
                        if let Err(error) = server_conn.write_all(slice).await {
                            tracing::warn!(?error, "Failed to write client data to server connection");
                        } else {
                            tracing::trace!("Successfully forwarded {} bytes from client to server", n);
                            client_sent_bytes += n as u64;
                        }
                    }
                    Err(error) => {
                        tracing::warn!(?error, "Error reading from client");
                        client_read_done = true;
                    }
                }
            }
            result = server_conn.read(&mut server_to_client_buf), if !server_read_done => {
                match result {
                    Ok(0) => {
                        tracing::trace!("Server sent EOF");
                        server_read_done = true;
                        if !client_read_done {
                            match tokio::time::timeout(Duration::from_secs(10), client_conn.shutdown()).await {
                                Ok(Ok(())) => tracing::trace!("Successfully closed client connection"),
                                Ok(Err(error)) => tracing::warn!(?error, "Failed to gracefully shut down client connection"),
                                Err(_elapsed) => tracing::warn!("Timed out waiting for the client connection to shut down"),
                            }
                        }
                    }
                    Ok(n) => {
                        let slice = server_to_client_buf.get(..n).expect("AsyncRead impl provided invalid value");
                        if let Err(error) = client_conn.write_all(slice).await {
                            tracing::warn!(?error, "Failed to write server data to client connection");
                        } else {
                            tracing::trace!("Successfully forwarded {} bytes from server to client", n);
                            server_sent_bytes += n as u64;
                        }
                    }
                    Err(error) => {
                        tracing::warn!(?error, "Error reading from server");
                        server_read_done = true;
                    }
                }
            }
        }
    }

    tracing::info!(
        client_sent_bytes,
        server_sent_bytes,
        "Connection bridge completed"
    );
    metrics_utils::client_bytes().record(client_sent_bytes as f64);
    metrics_utils::server_bytes().record(server_sent_bytes as f64);

    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn load_example_config() -> anyhow::Result<()> {
        let example_conf_path =
            std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("bridge.toml.example");
        let example_conf = std::fs::read_to_string(&example_conf_path)?;
        let config = toml::de::from_str::<super::Config>(&example_conf)?;
        assert!(config.metrics.is_none(), "metrics should be opt-in");

        let with_metrics = example_conf
            .replace("# [metrics]", "[metrics]")
            .replace("# http_listener", "http_listener");
        let config = toml::de::from_str::<super::Config>(&with_metrics)?;
        assert!(config.metrics.is_some());

        Ok(())
    }
}

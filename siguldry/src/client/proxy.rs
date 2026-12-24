// SPDX-License-Identifier: MIT
// Copyright (c) Microsoft Corporation.

//! This is a helper for the PKCS #11 module to avoid issues with openssl.
//!
//! The client CLI uses these utilities to offer a way to proxy requests
//! via IPC; the typical case is over stdio in combination with a systemd
//! socket.
//!
//! At this time the format of communication between the proxy client and
//! server is NOT stable and no tooling should interact with the
//! service provided by [`proxy`] except via [`ProxyClient`].

use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use anyhow::Context;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::mpsc::UnboundedSender;
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;
use tracing::instrument;

use crate::protocol::{Key, Signature};
use crate::{
    client::Client,
    ipc_common::{IpcClient, is_connection_limit},
    protocol::{self, DigestAlgorithm},
};

const IPC_VERSION: u32 = 1;

/// Every connection starts with the client sending this header to the server,
/// indicating what version of the API it plans to speak. The server then responds
/// with its current IPC version. Old handlers should not be removed from the server.
///
/// This will allow for graceful migrations in scenarios where the client proxy server version
/// doesn't align with the client version (e.g. the PKCS #11 module inside a build environment
/// speaking to a socket from the builder host)
#[derive(Debug, Clone, Serialize, Deserialize)]
struct IpcHeader {
    version: u32,
}

impl IpcHeader {
    fn new() -> Self {
        Self {
            version: IPC_VERSION,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Request {
    ListKeys {},
    Unlock {
        key: String,
        password: String,
    },
    IsUnlocked {
        key: String,
    },
    Sign {
        key: String,
        algorithm: DigestAlgorithm,
        digest: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Response {
    ListKeys {
        keys: Vec<Key>,
    },
    Unlock {},
    IsUnlocked {
        unlocked: bool,
    },
    Sign {
        signature: Signature,
    },
    /// Indicates the server doesn't implement the requested function.
    ///
    /// The client can expect this if the server half is running an older
    /// version and a command has been added. Be mindful to provide a graceful
    /// upgrade path for such scenarios.
    Unsupported {},
}

pub async fn proxy<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    client: Client,
    halt_token: CancellationToken,
    requests: R,
    mut responses: W,
) -> anyhow::Result<()> {
    tracing::info!("Handling requests");
    let mut requests = BufReader::new(requests).lines();

    let mut ipc_header: Option<IpcHeader> = None;
    let result = loop {
        let line = tokio::select! {
            _ = halt_token.cancelled() => {
                tracing::info!("proxy halted; shutting down");
                break Ok(());
            }
            line = requests.next_line() => {
                if let Some(line) = line? { line } else {
                    tracing::debug!("EOF received for proxy");
                    break Ok(());
                }
            }
        };

        // Currently unused, but if we need to break the API this is helpful to match against
        let _client_version = if let Some(ipc_header) = ipc_header.as_ref() {
            ipc_header.version
        } else {
            let header: IpcHeader = serde_json::from_str(&line)?;
            let version = header.version;
            if version > IPC_VERSION {
                tracing::error!(
                    client_version = version,
                    server_version = IPC_VERSION,
                    "The IPC client is requesting an unknown protocol version"
                );
                break Err(anyhow::anyhow!(
                    "Unknown protocol version {version} requested by client"
                ));
            }
            ipc_header = Some(header);
            let mut response = serde_json::to_string(&IpcHeader::new())?;
            response.push('\n');
            responses.write_all(response.as_bytes()).await?;
            continue;
        };

        let response = match serde_json::from_str::<Request>(&line) {
            Ok(request) => match request {
                Request::ListKeys {} => {
                    let keys = client.list_keys().await?;
                    Response::ListKeys { keys }
                }
                Request::Unlock { key, password } => {
                    client.unlock(key, password).await?;
                    Response::Unlock {}
                }
                Request::IsUnlocked { key } => Response::IsUnlocked {
                    unlocked: client.is_unlocked(key).await,
                },
                Request::Sign {
                    key,
                    algorithm,
                    digest,
                } => {
                    let signature = client.sign(key, algorithm, digest).await?;
                    Response::Sign { signature }
                }
            },
            Err(error) => {
                match error.classify() {
                    serde_json::error::Category::Io => {
                        tracing::error!("Failed to read bytes from input stream");
                        break Err(anyhow::anyhow!("Failed to read bytes from input stream"));
                    }
                    serde_json::error::Category::Syntax => {
                        tracing::error!(column = error.column(), "Client sent invalid JSON");
                        break Err(anyhow::anyhow!("Client sent invalid JSON"));
                    }
                    serde_json::error::Category::Eof => {
                        tracing::error!("Unexpected end-of-line when deserializing JSON!");
                        break Err(anyhow::anyhow!(
                            "Unexpected end-of-line when deserializing JSON!"
                        ));
                    }
                    serde_json::error::Category::Data => tracing::warn!(
                        "Client sent a request of a type the proxy is not aware of (version mismatch?)"
                    ),
                }
                tracing::warn!("Client sent an unknown request type or invalid JSON");
                Response::Unsupported {}
            }
        };
        let mut response = serde_json::to_string(&response)?;
        response.push('\n');
        responses.write_all(response.as_bytes()).await?;
    };

    tracing::trace!("Shutting down client");
    tokio::time::timeout(Duration::from_secs(30), client.shutdown()).await?;
    tracing::trace!("Shutdown of client completed");

    result
}

/// How long [`ProxyClient::new`] keeps retrying a proxy that isn't accepting connections
const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_CONNECT_BACKOFF: Duration = Duration::from_secs(2);

/// Connect to the proxy and exchange IPC versions
async fn handshake(socket_path: &Path) -> anyhow::Result<(IpcClient, serde_json::Value)> {
    let mut client = IpcClient::new(socket_path)
        .await
        .context("Failed to create proxy client")?;
    let server_ipc_version = client
        .request(&IpcHeader::new())
        .await
        .context("Failed to request IPC version")?;
    Ok((client, server_ipc_version))
}

/// Connect to the proxy, backing off while it isn't accepting connections
async fn connect_with_backoff(
    socket_path: &Path,
    timeout: Duration,
) -> anyhow::Result<(IpcClient, serde_json::Value)> {
    let deadline = tokio::time::Instant::now() + timeout;
    let mut delay = Duration::from_millis(50);
    let mut attempts = 0_u32;
    loop {
        attempts += 1;
        let error = match handshake(socket_path).await {
            Ok(connected) => return Ok(connected),
            Err(error) if is_connection_limit(&error) => error,
            Err(error) => return Err(error),
        };

        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(error.context(format!(
                "The siguldry client proxy at {} did not accept a connection after {attempts} \
                 attempts over {} seconds. It has probably reached the MaxConnections limit of \
                 its systemd socket unit (look for \"Too many incoming connections\" in the \
                 journal), or its service is failing to start",
                socket_path.display(),
                timeout.as_secs(),
            )));
        }
        tracing::warn!(
            ?error,
            attempts,
            retry_in = ?delay.min(remaining),
            "The siguldry client proxy is not accepting connections; it may have reached its \
             connection limit. Backing off before retrying"
        );
        tokio::time::sleep(delay.min(remaining)).await;
        delay = (delay * 2).min(MAX_CONNECT_BACKOFF);
    }
}

/// A client that proxies requests to the Siguldry server over a local Unix socket.
///
/// In cases where you wish to separate access to certificates used to authenticate
/// with Siguldry from the client making the signing requests, or for when you need
/// to interact with Siguldry in the context of an active OpenSSL call (for example,
/// if you are implementing a PKCS #11 module used by OpenSSL via its providers API),
/// this client provides a limited set interfaces to perform signing operations.
///
/// It is intended to be used exclusively with a socket being handled by the [`proxy`]
/// function, typically via the `siguldry-client` CLI.
pub struct ProxyClient {
    rt_thread: std::thread::JoinHandle<anyhow::Result<()>>,
    request_tx: UnboundedSender<ChannelRequest>,
    connect_error: Arc<OnceLock<String>>,
}

type ChannelRequest = (Request, oneshot::Sender<anyhow::Result<Response>>);

impl ProxyClient {
    #[instrument]
    pub fn new(socket_path: PathBuf) -> anyhow::Result<Self> {
        Self::with_connect_timeout(socket_path, DEFAULT_CONNECT_TIMEOUT)
    }
    #[instrument]
    pub fn with_connect_timeout(
        socket_path: PathBuf,
        connect_timeout: Duration,
    ) -> anyhow::Result<Self> {
        let (request_tx, mut request_rx) = tokio::sync::mpsc::unbounded_channel::<ChannelRequest>();

        // Fail quickly if the socket doesn't exist. The connection would also fail,
        // but would only be visible to the caller when shutdown and the thread joins.
        if !socket_path.exists() {
            return Err(anyhow::anyhow!(
                "The socket at {} doesn't exist",
                socket_path.display()
            ));
        }

        let connect_error = Arc::new(OnceLock::new());
        let thread_connect_error = Arc::clone(&connect_error);
        let rt_thread = std::thread::Builder::new()
            .name("proxy-client-rt".to_string())
            .spawn(move || {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()?;
                runtime.block_on(async move {
                    let (mut client, server_ipc_version) =
                        match connect_with_backoff(&socket_path, connect_timeout).await {
                            Ok(connected) => connected,
                            Err(error) => {
                                let _ = thread_connect_error.set(format!("{error:#}"));
                                return Err(error);
                            }
                        };
                    tracing::info!(?socket_path, "Proxy client connected");
                    tracing::debug!(?server_ipc_version, "Server IPC header received");
                    while let Some((request, response_tx)) = request_rx.recv().await {
                        let response = client.request(&request).await.and_then(|v| {
                            serde_json::from_value(v)
                                .map_err(|_| anyhow::anyhow!("Can't deserialize proxy response"))
                        });
                        let _ = response_tx.send(response);
                    }

                    tracing::info!("Proxy client runtime thread shutting down");
                    tokio::time::timeout(Duration::from_secs(30), client.shutdown())
                        .await
                        .context("Timed out waiting for client shutdown")??;
                    Ok::<_, anyhow::Error>(())
                })?;

                Ok::<_, anyhow::Error>(())
            })?;
        Ok(Self {
            rt_thread,
            request_tx,
            connect_error,
        })
    }

    fn closed_error(&self) -> anyhow::Error {
        match self.connect_error.get() {
            Some(reason) => anyhow::anyhow!("{reason}"),
            None => anyhow::anyhow!("The connection to the siguldry client proxy was closed"),
        }
    }

    pub fn shutdown(self) -> anyhow::Result<()> {
        drop(self.request_tx);
        self.rt_thread
            .join()
            .map_err(|error| anyhow::anyhow!("Runtime thread panicked: {error:?}"))?
    }

    fn sync_request(&mut self, request: Request) -> anyhow::Result<Response> {
        let (response_tx, response_rx) = oneshot::channel();
        self.request_tx
            .send((request, response_tx))
            .map_err(|_| self.closed_error())?;
        let response = response_rx
            .blocking_recv()
            .map_err(|_| self.closed_error())?
            .context("Client proxy request failed")?;

        Ok(response)
    }

    #[instrument(skip_all)]
    pub fn list_keys(&mut self) -> anyhow::Result<Vec<protocol::Key>> {
        let request = Request::ListKeys {};
        let response = self
            .sync_request(request)
            .context("ListKeys request failed")?;

        match response {
            Response::ListKeys { keys } => Ok(keys),
            unexpected => Err(anyhow::anyhow!("Unexpected response: {:?}", unexpected)),
        }
    }

    #[instrument(skip_all)]
    pub fn unlock(&mut self, key: String, password: String) -> anyhow::Result<()> {
        let request = Request::Unlock { key, password };
        let response = self
            .sync_request(request)
            .context("Unlock request failed")?;

        match response {
            Response::Unlock {} => Ok(()),
            unexpected => Err(anyhow::anyhow!("Unexpected response: {:?}", unexpected)),
        }
    }

    #[instrument(skip_all)]
    pub fn is_unlocked(&mut self, key: String) -> anyhow::Result<bool> {
        let request = Request::IsUnlocked { key };
        let response = self
            .sync_request(request)
            .context("IsUnlocked request failed")?;

        match response {
            Response::IsUnlocked { unlocked } => Ok(unlocked),
            unexpected => Err(anyhow::anyhow!("Unexpected response: {:?}", unexpected)),
        }
    }

    #[instrument(skip_all)]
    pub fn sign(
        &mut self,
        key: String,
        algorithm: DigestAlgorithm,
        digest: String,
    ) -> anyhow::Result<Signature> {
        let request = Request::Sign {
            key,
            algorithm,
            digest,
        };
        let response = self.sync_request(request).context("Sign request failed")?;

        match response {
            Response::Sign { signature } => Ok(signature),
            unexpected => Err(anyhow::anyhow!("Unexpected response: {:?}", unexpected)),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    fn serve_handshake(stream: UnixStream) {
        let mut reader = BufReader::new(&stream);
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        (&stream).write_all(b"{\"version\":1}\n").unwrap();
        while reader.read_line(&mut line).unwrap() != 0 {}
    }

    #[test]
    fn retries_when_connections_are_dropped() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("proxy.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let accepted = Arc::new(AtomicUsize::new(0));
        let count = accepted.clone();
        let server = std::thread::spawn(move || {
            for stream in listener.incoming() {
                let stream = stream.unwrap();
                if count.fetch_add(1, Ordering::SeqCst) < 3 {
                    drop(stream);
                } else {
                    serve_handshake(stream);
                    break;
                }
            }
        });

        let client = ProxyClient::with_connect_timeout(path, Duration::from_secs(10)).unwrap();
        client.shutdown().unwrap();
        server.join().unwrap();
        assert_eq!(4, accepted.load(Ordering::SeqCst));
    }

    #[test]
    fn retries_when_connection_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("proxy.sock");
        drop(UnixListener::bind(&path).unwrap());
        let server_path = path.clone();
        let server = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            std::fs::remove_file(&server_path).unwrap();
            let listener = UnixListener::bind(&server_path).unwrap();
            serve_handshake(listener.accept().unwrap().0);
        });

        let client = ProxyClient::with_connect_timeout(path, Duration::from_secs(10)).unwrap();
        client.shutdown().unwrap();
        server.join().unwrap();
    }

    #[test]
    fn gives_up_with_an_error_naming_the_limit() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("proxy.sock");
        drop(UnixListener::bind(&path).unwrap());

        let mut client =
            ProxyClient::with_connect_timeout(path, Duration::from_millis(300)).unwrap();
        let error = client
            .list_keys()
            .expect_err("nothing is accepting connections");
        let message = format!("{error:#}");
        assert!(message.contains("MaxConnections"), "{message}");
        assert!(message.contains("refused"), "{message}");
    }
}

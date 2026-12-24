// SPDX-License-Identifier: MIT
// Copyright (c) Microsoft Corporation.

//! Provide some common utilities for doing IPC for various helpers.
//!
//! This is primarily used in combination with systemd socket activation.

use std::io::ErrorKind;
use std::path::Path;

use anyhow::Context;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, Lines, ReadHalf, WriteHalf};
use tokio::net::UnixStream;
use tracing::{Level, instrument};

/// The IPC server closed the connection without responding
#[derive(Debug, thiserror::Error)]
#[error("Unexpected EOF from IPC server")]
pub struct ConnectionClosed;

/// Returns true if the error suggests the IPC server's socket is not accepting connections
pub fn is_connection_limit(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause.downcast_ref::<ConnectionClosed>().is_some()
            || cause.downcast_ref::<std::io::Error>().is_some_and(|error| {
                matches!(
                    error.kind(),
                    ErrorKind::ConnectionRefused
                        | ErrorKind::WouldBlock
                        | ErrorKind::ConnectionReset
                        | ErrorKind::ConnectionAborted
                        | ErrorKind::BrokenPipe
                        | ErrorKind::UnexpectedEof
                )
            })
    })
}

pub struct IpcClient {
    writer: WriteHalf<UnixStream>,
    reader: Lines<BufReader<ReadHalf<UnixStream>>>,
}

impl IpcClient {
    pub async fn new(socket_path: &Path) -> anyhow::Result<Self> {
        let stream = UnixStream::connect(socket_path)
            .await
            .with_context(|| format!("Failed to connect to socket at {}", socket_path.display()))?;
        let (reader, writer) = tokio::io::split(stream);
        Ok(Self {
            writer,
            reader: BufReader::new(reader).lines(),
        })
    }

    /// Send a request to the IPC server.
    #[instrument(skip_all, level = Level::DEBUG)]
    pub async fn request<R: ?Sized + serde::Serialize>(
        &mut self,
        request: &R,
    ) -> anyhow::Result<serde_json::Value> {
        let mut request =
            serde_json::to_string(request).context("Unable to serialize request to string")?;
        request.push('\n');

        self.writer
            .write_all(request.as_bytes())
            .await
            .context("Failed to write request to connection")?;
        self.writer
            .flush()
            .await
            .context("Failed to flush request to connection")?;

        match self.reader.next_line().await {
            Ok(Some(response)) => serde_json::from_str(&response)
                .map_err(|error| anyhow::anyhow!("Failed to deserialize response: {error:?}")),
            Ok(None) => Err(ConnectionClosed.into()),
            Err(error) => {
                Err(anyhow::Error::new(error).context("Unexpected error reading from IPC server"))
            }
        }
    }

    pub async fn shutdown(mut self) -> std::io::Result<()> {
        self.writer.shutdown().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connection_limit_errors() {
        for kind in [
            ErrorKind::ConnectionRefused,
            ErrorKind::WouldBlock,
            ErrorKind::ConnectionReset,
            ErrorKind::BrokenPipe,
        ] {
            let error = anyhow::Error::new(std::io::Error::from(kind)).context("connecting");
            assert!(is_connection_limit(&error), "{kind:?}");
        }
        assert!(is_connection_limit(
            &anyhow::Error::new(ConnectionClosed).context("handshake")
        ));
    }

    #[test]
    fn other_errors_are_not_connection_limits() {
        for kind in [ErrorKind::NotFound, ErrorKind::PermissionDenied] {
            let error = anyhow::Error::new(std::io::Error::from(kind)).context("connecting");
            assert!(!is_connection_limit(&error), "{kind:?}");
        }
        assert!(!is_connection_limit(&anyhow::anyhow!("bad JSON")));
    }
}

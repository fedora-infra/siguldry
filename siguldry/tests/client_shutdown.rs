// SPDX-License-Identifier: MIT
// Copyright (c) Microsoft Corporation.

//! A client that is retrying a failing connection must give up when it is told to shut down.

#![cfg(feature = "server")]

use std::time::Duration;

use siguldry::{
    client::{Client, Config},
    error::ClientError,
};
use tokio_util::sync::CancellationToken;

#[tokio::test]
async fn halt_stops_connection_retries() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let creds =
        siguldry_test::create_credentials(dir.path(), "localhost", "localhost", &["client"])
            .await?;

    // Nothing is listening on this port, so every connection attempt fails and is retried]
    let port = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        listener.local_addr()?.port()
    };
    let config = Config {
        server_hostname: "localhost".into(),
        bridge_hostname: "localhost".into(),
        bridge_port: port,
        credentials: creds.client,
        ..Config::default()
    };

    let halt_token = CancellationToken::new();
    let client = Client::new(config)?.with_halt_token(halt_token.clone());
    let request = tokio::spawn(async move { client.who_am_i().await });

    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(
        !request.is_finished(),
        "the client should still be retrying"
    );
    halt_token.cancel();

    let result = tokio::time::timeout(Duration::from_secs(2), request).await??;
    assert!(
        matches!(result, Err(ClientError::ShuttingDown)),
        "unexpected result: {result:?}"
    );
    Ok(())
}

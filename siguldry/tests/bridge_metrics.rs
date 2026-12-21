// SPDX-License-Identifier: MIT
// Copyright (c) Microsoft Corporation.

#![cfg(all(feature = "server", feature = "cli"))]

//! The metrics recorder is process-wide, so these live apart from the other integration tests.

use std::{net::SocketAddr, time::Duration};

use siguldry::bridge::{self, Metrics};
use siguldry_test::{Instance, InstanceBuilder};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};

async fn scrape(address: SocketAddr) -> anyhow::Result<String> {
    let mut stream = TcpStream::connect(address).await?;
    stream
        .write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await?;
    let mut response = String::new();
    stream.read_to_string(&mut response).await?;
    Ok(response)
}

async fn wait_for_sample(address: SocketAddr, sample: &str) -> anyhow::Result<String> {
    let mut latest = String::new();
    let result = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            latest = scrape(address).await?;
            if latest.lines().any(|line| line == sample) {
                return Ok::<_, anyhow::Error>(());
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    match result {
        Ok(result) => result.map(|_| latest),
        Err(_) => Err(anyhow::anyhow!(
            "Never saw '{sample}', last response:\n{latest}"
        )),
    }
}

#[tokio::test]
#[tracing_test::traced_test]
async fn bridge_reports_metrics() -> anyhow::Result<()> {
    let address = std::net::TcpListener::bind("127.0.0.1:0")?.local_addr()?;
    bridge::init_metrics(&Metrics {
        http_listener: address,
    })?;
    wait_for_sample(address, "siguldry_bridge_idle_server_connections 0").await?;
    wait_for_sample(address, "siguldry_bridge_active_connections 0").await?;

    let Instance {
        server,
        bridge,
        client,
        signer_helper: (signer_halt, signer),
        state_dir: _state_dir,
        ..
    } = InstanceBuilder::new().build().await?;
    // The test server has a connection pool size of one
    wait_for_sample(address, "siguldry_bridge_idle_server_connections 1").await?;

    client.who_am_i().await?;
    wait_for_sample(address, "siguldry_bridge_active_connections 1").await?;
    // The server replaces the connection which was just bridged
    wait_for_sample(address, "siguldry_bridge_idle_server_connections 1").await?;

    client.shutdown().await;
    wait_for_sample(address, "siguldry_bridge_active_connections 0").await?;
    let metrics = wait_for_sample(address, "siguldry_bridge_client_sent_bytes_count 1").await?;
    for name in [
        "siguldry_bridge_client_sent_bytes",
        "siguldry_bridge_server_sent_bytes",
    ] {
        assert!(
            metrics.contains(&format!("# TYPE {name} histogram")),
            "{metrics}"
        );
        assert!(metrics.contains(&format!("{name}_count 1")), "{metrics}");
        assert!(!metrics.contains(&format!("{name}_sum 0\n")), "{metrics}");
    }

    // Once the server goes away, its pending connection no longer counts as idle
    server.halt().await?;
    wait_for_sample(address, "siguldry_bridge_idle_server_connections 0").await?;

    signer_halt.cancel();
    signer.await??;
    bridge.halt().await?;
    Ok(())
}

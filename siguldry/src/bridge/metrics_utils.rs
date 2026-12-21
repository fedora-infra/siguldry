// SPDX-License-Identifier: MIT
// Copyright (c) Microsoft Corporation.

//! Metrics exported by the bridge.
//!
//! Recording a metric does nothing unless a recorder has been installed with [`init`].

use metrics::{Gauge, Histogram};

const IDLE_SERVER_CONNECTIONS: &str = "siguldry_bridge_idle_server_connections";
const ACTIVE_CONNECTIONS: &str = "siguldry_bridge_active_connections";
const CLIENT_SENT: &str = "siguldry_bridge_client_sent_bytes";
const SERVER_SENT: &str = "siguldry_bridge_server_sent_bytes";

pub(super) struct GaugeGuard(Gauge);

impl GaugeGuard {
    fn new(gauge: Gauge) -> Self {
        gauge.increment(1);
        Self(gauge)
    }

    pub(super) fn idle_server_connection() -> Self {
        Self::new(metrics::gauge!(IDLE_SERVER_CONNECTIONS))
    }

    pub(super) fn active_connection() -> Self {
        Self::new(metrics::gauge!(ACTIVE_CONNECTIONS))
    }
}

impl Drop for GaugeGuard {
    fn drop(&mut self) {
        self.0.decrement(1);
    }
}

pub(super) fn client_bytes() -> Histogram {
    metrics::histogram!(CLIENT_SENT)
}

pub(super) fn server_bytes() -> Histogram {
    metrics::histogram!(SERVER_SENT)
}

/// Serve Prometheus metrics for the bridge.
#[cfg(feature = "cli")]
pub fn init(config: &super::Metrics) -> anyhow::Result<()> {
    use std::time::Duration;

    use anyhow::Context;
    use metrics_exporter_prometheus::PrometheusBuilder;

    let byte_buckets: Vec<f64> = (0..9).map(|i| f64::from(1024_u32 << (2 * i))).collect();

    PrometheusBuilder::new()
        .with_http_listener(config.http_listener)
        .set_buckets(&byte_buckets)
        .context("Invalid histogram buckets")?
        .upkeep_timeout(Duration::from_secs(15))
        .install()
        .context("Unable to configure Prometheus endpoint")?;
    tracing::info!(http_listener=?config.http_listener, "Prometheus HTTP exporter configured");

    metrics::describe_gauge!(
        IDLE_SERVER_CONNECTIONS,
        "Server connections waiting to be bridged to a client"
    );
    metrics::gauge!(IDLE_SERVER_CONNECTIONS).set(0);
    metrics::describe_gauge!(ACTIVE_CONNECTIONS, "Connections currently being bridged");
    metrics::gauge!(ACTIVE_CONNECTIONS).set(0);
    metrics::describe_histogram!(
        CLIENT_SENT,
        metrics::Unit::Bytes,
        "Bytes forwarded from the client to the server over a bridged connection"
    );
    let _ = client_bytes();
    metrics::describe_histogram!(
        SERVER_SENT,
        metrics::Unit::Bytes,
        "Bytes forwarded from the server to the client over a bridged connection"
    );
    let _ = server_bytes();

    Ok(())
}

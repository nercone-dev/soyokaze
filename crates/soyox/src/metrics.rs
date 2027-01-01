//! Counters, exposed in the Prometheus text format (version 0.0.4).
//!
//! Every label value comes from the configuration (listener and upstream
//! names, server labels) or from a fixed set (status classes), never from
//! a request, so the number of series is bounded by the configuration.

use std::collections::BTreeMap;
use std::fmt::Write;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use soyokaze::{EventKind, Observer, ServerEvent};

use crate::upstream::UpstreamGroup;

/// The counters of one listener.
#[derive(Debug, Default)]
pub struct ListenerMetrics {
    /// Connections open now.
    pub connections_open: AtomicI64,
    /// Connections accepted.
    pub connections_total: AtomicU64,
    /// Responses by status class, `1xx` to `5xx`.
    pub responses: [AtomicU64; 5],
    /// Request durations: counts at or under each bucket's bound.
    pub duration_buckets: [AtomicU64; Metrics::BUCKETS.len()],
    /// Sum of request durations, in microseconds.
    pub duration_sum: AtomicU64,
    /// Requests timed.
    pub duration_count: AtomicU64,
}

impl ListenerMetrics {
    /// Records one finished request.
    pub fn record(&self, status: u16, seconds: f64) {
        let class = usize::from(status / 100).clamp(1, 5) - 1;
        self.responses[class].fetch_add(1, Ordering::Relaxed);
        for (bucket, bound) in self.duration_buckets.iter().zip(Metrics::BUCKETS) {
            if seconds <= bound {
                bucket.fetch_add(1, Ordering::Relaxed);
            }
        }
        self.duration_sum.fetch_add((seconds * 1e6) as u64, Ordering::Relaxed);
        self.duration_count.fetch_add(1, Ordering::Relaxed);
    }
}

impl Observer for ListenerMetrics {
    /// Counts connections as they open and close.
    fn on_event(&self, event: &ServerEvent) {
        match event.kind {
            EventKind::ConnectionOpened => {
                self.connections_open.fetch_add(1, Ordering::Relaxed);
                self.connections_total.fetch_add(1, Ordering::Relaxed);
            }
            EventKind::ConnectionClosed => {
                self.connections_open.fetch_sub(1, Ordering::Relaxed);
            }
            _ => {}
        }
    }
}

/// Every counter soyox keeps, across reloads.
#[derive(Debug, Default)]
pub struct Metrics {
    listeners: Mutex<BTreeMap<String, Arc<ListenerMetrics>>>,
    /// Access log lines dropped because the writer fell behind.
    pub access_log_dropped: Arc<AtomicU64>,
    /// Error log lines dropped.
    pub error_log_dropped: Arc<AtomicU64>,
    /// Reloads that took effect.
    pub reloads: AtomicU64,
    /// Reloads refused.
    pub reload_failures: AtomicU64,
}

impl Metrics {
    /// Upper bounds of the duration histogram's buckets, in seconds.
    pub const BUCKETS: [f64; 12] = [0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0];

    /// The counters of listener `name`, made on first use.
    pub fn listener(&self, name: &str) -> Arc<ListenerMetrics> {
        let mut listeners = self.listeners.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        Arc::clone(listeners.entry(name.to_owned()).or_default())
    }

    /// A label value, escaped as the text format requires.
    pub fn label(value: &str) -> String {
        value.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n")
    }

    /// Every counter in the text format, with `upstreams`' servers.
    pub fn render(&self, upstreams: &[Arc<UpstreamGroup>]) -> String {
        let mut out = String::with_capacity(4096);
        let listeners = self.listeners.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone();

        out.push_str("# HELP soyox_connections_open Connections open now.\n# TYPE soyox_connections_open gauge\n");
        for (name, metrics) in &listeners {
            let _ = writeln!(out, "soyox_connections_open{{listener=\"{}\"}} {}", Self::label(name), metrics.connections_open.load(Ordering::Relaxed));
        }
        out.push_str("# HELP soyox_connections_total Connections accepted.\n# TYPE soyox_connections_total counter\n");
        for (name, metrics) in &listeners {
            let _ = writeln!(out, "soyox_connections_total{{listener=\"{}\"}} {}", Self::label(name), metrics.connections_total.load(Ordering::Relaxed));
        }
        out.push_str("# HELP soyox_responses_total Responses sent, by status class.\n# TYPE soyox_responses_total counter\n");
        for (name, metrics) in &listeners {
            for (class, count) in metrics.responses.iter().enumerate() {
                let _ =
                    writeln!(out, "soyox_responses_total{{listener=\"{}\",class=\"{}xx\"}} {}", Self::label(name), class + 1, count.load(Ordering::Relaxed));
            }
        }
        out.push_str(
            "# HELP soyox_request_duration_seconds Time from a request's arrival to its response's end.\n# TYPE soyox_request_duration_seconds histogram\n",
        );
        for (name, metrics) in &listeners {
            let name = Self::label(name);
            for (bucket, bound) in metrics.duration_buckets.iter().zip(Self::BUCKETS) {
                let _ = writeln!(out, "soyox_request_duration_seconds_bucket{{listener=\"{name}\",le=\"{bound}\"}} {}", bucket.load(Ordering::Relaxed));
            }
            let count = metrics.duration_count.load(Ordering::Relaxed);
            let _ = writeln!(out, "soyox_request_duration_seconds_bucket{{listener=\"{name}\",le=\"+Inf\"}} {count}");
            let _ = writeln!(out, "soyox_request_duration_seconds_sum{{listener=\"{name}\"}} {}", metrics.duration_sum.load(Ordering::Relaxed) as f64 / 1e6);
            let _ = writeln!(out, "soyox_request_duration_seconds_count{{listener=\"{name}\"}} {count}");
        }

        out.push_str("# HELP soyox_upstream_up Whether an upstream server is in rotation.\n# TYPE soyox_upstream_up gauge\n");
        for group in upstreams {
            let now = group.now();
            for peer in &group.peers {
                let _ = writeln!(
                    out,
                    "soyox_upstream_up{{upstream=\"{}\",server=\"{}\"}} {}",
                    Self::label(&group.name),
                    Self::label(&peer.label),
                    u8::from(peer.available(now))
                );
            }
        }
        out.push_str("# HELP soyox_upstream_requests_total Requests sent to an upstream server.\n# TYPE soyox_upstream_requests_total counter\n");
        for group in upstreams {
            for peer in &group.peers {
                let _ = writeln!(
                    out,
                    "soyox_upstream_requests_total{{upstream=\"{}\",server=\"{}\"}} {}",
                    Self::label(&group.name),
                    Self::label(&peer.label),
                    peer.requests.load(Ordering::Relaxed)
                );
            }
        }
        out.push_str("# HELP soyox_upstream_errors_total Requests an upstream server did not answer.\n# TYPE soyox_upstream_errors_total counter\n");
        for group in upstreams {
            for peer in &group.peers {
                let _ = writeln!(
                    out,
                    "soyox_upstream_errors_total{{upstream=\"{}\",server=\"{}\"}} {}",
                    Self::label(&group.name),
                    Self::label(&peer.label),
                    peer.errors.load(Ordering::Relaxed)
                );
            }
        }

        let _ = writeln!(out, "# HELP soyox_log_dropped_total Log lines dropped because the writer fell behind.\n# TYPE soyox_log_dropped_total counter");
        let _ = writeln!(out, "soyox_log_dropped_total{{log=\"access\"}} {}", self.access_log_dropped.load(Ordering::Relaxed));
        let _ = writeln!(out, "soyox_log_dropped_total{{log=\"error\"}} {}", self.error_log_dropped.load(Ordering::Relaxed));
        let _ = writeln!(out, "# HELP soyox_reloads_total Configuration reloads, by outcome.\n# TYPE soyox_reloads_total counter");
        let _ = writeln!(out, "soyox_reloads_total{{result=\"success\"}} {}", self.reloads.load(Ordering::Relaxed));
        let _ = writeln!(out, "soyox_reloads_total{{result=\"failure\"}} {}", self.reload_failures.load(Ordering::Relaxed));
        out
    }
}

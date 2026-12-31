// SPDX-License-Identifier: AGPL-3.0-or-later
//! Metrics registry and the process log subscriber.
//!
//! Before issue #145 the code emitted `tracing` events but no
//! subscriber was ever installed, so every worker/webhook log line
//! silently vanished and `SAMPATI_LOG_LEVEL` did nothing. The small
//! subscriber here writes one line per event to stderr —
//! `2027-01-01T00:00:00Z INFO sampati_core::worker: message key=value`
//! — which is what container and systemd log collection expect, with
//! no extra dependency to audit.

use std::collections::BTreeMap;
use std::io::Write;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Level, Metadata, Subscriber};

type CounterKey = (String, BTreeMap<String, String>);

#[derive(Clone, Default)]
pub struct MetricsRegistry {
    counters: Arc<Mutex<BTreeMap<CounterKey, u64>>>,
    gauges: Arc<Mutex<BTreeMap<CounterKey, i64>>>,
}

impl MetricsRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn inc(&self, name: &str, labels: &[(&str, &str)]) {
        self.add(name, labels, 1);
    }

    pub fn add(&self, name: &str, labels: &[(&str, &str)], by: u64) {
        if by == 0 {
            return;
        }
        let mut label_map = BTreeMap::new();
        for (k, v) in labels {
            label_map.insert((*k).to_string(), (*v).to_string());
        }
        if let Ok(mut guard) = self.counters.lock() {
            let entry = guard.entry((name.to_string(), label_map)).or_insert(0);
            *entry += by;
        }
    }

    pub fn set_gauge(&self, name: &str, labels: &[(&str, &str)], value: i64) {
        let mut label_map = BTreeMap::new();
        for (k, v) in labels {
            label_map.insert((*k).to_string(), (*v).to_string());
        }
        if let Ok(mut guard) = self.gauges.lock() {
            guard.insert((name.to_string(), label_map), value);
        }
    }

    pub fn render_prometheus(&self) -> String {
        fn format_labels(labels: &BTreeMap<String, String>) -> String {
            if labels.is_empty() {
                String::new()
            } else {
                let formatted: Vec<String> = labels
                    .iter()
                    .map(|(k, v)| {
                        format!(
                            "{k}=\"{}\"",
                            v.replace('\\', "\\\\")
                                .replace('"', "\\\"")
                                .replace('\n', "\\n")
                        )
                    })
                    .collect();
                format!("{{{}}}", formatted.join(","))
            }
        }
        let mut lines = vec![
            "# TYPE sampati_up gauge".to_string(),
            "sampati_up 1".to_string(),
        ];
        if let Ok(guard) = self.counters.lock() {
            let mut seen_types = std::collections::HashSet::new();
            for ((name, labels), val) in guard.iter() {
                if seen_types.insert(name.clone()) {
                    lines.push(format!("# TYPE {name} counter"));
                }
                lines.push(format!("{name}{} {val}", format_labels(labels)));
            }
        }
        if let Ok(guard) = self.gauges.lock() {
            let mut seen_types = std::collections::HashSet::new();
            for ((name, labels), val) in guard.iter() {
                if seen_types.insert(name.clone()) {
                    lines.push(format!("# TYPE {name} gauge"));
                }
                lines.push(format!("{name}{} {val}", format_labels(labels)));
            }
        }
        format!("{}\n", lines.join("\n"))
    }
}

/// Parse a `SAMPATI_LOG_LEVEL` value. Unknown values fall back to
/// `info` and say so, instead of silently swallowing all logs.
pub fn parse_log_level(raw: &str) -> Option<Level> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "error" => Some(Level::ERROR),
        "warn" | "warning" => Some(Level::WARN),
        "info" => Some(Level::INFO),
        "debug" => Some(Level::DEBUG),
        "trace" => Some(Level::TRACE),
        "off" => None,
        _ => Some(Level::INFO),
    }
}

struct StderrSubscriber {
    max_level: Level,
    next_span_id: AtomicU64,
}

struct FieldVisitor {
    message: String,
    fields: Vec<String>,
}

impl Visit for FieldVisitor {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            self.message = format!("{value:?}");
        } else {
            self.fields.push(format!("{}={value:?}", field.name()));
        }
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            self.message = value.to_string();
        } else {
            self.fields.push(format!("{}={value}", field.name()));
        }
    }
}

impl Subscriber for StderrSubscriber {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        *metadata.level() <= self.max_level
    }

    fn new_span(&self, _span: &Attributes<'_>) -> Id {
        Id::from_u64(self.next_span_id.fetch_add(1, Ordering::Relaxed) + 1)
    }

    fn record(&self, _span: &Id, _values: &Record<'_>) {}

    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, event: &Event<'_>) {
        let metadata = event.metadata();
        if *metadata.level() > self.max_level {
            return;
        }
        let mut visitor = FieldVisitor {
            message: String::new(),
            fields: Vec::new(),
        };
        event.record(&mut visitor);
        let mut line = format!(
            "{} {} {}: {}",
            chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ"),
            metadata.level(),
            metadata.target(),
            visitor.message
        );
        if !visitor.fields.is_empty() {
            line.push(' ');
            line.push_str(&visitor.fields.join(" "));
        }
        let stderr = std::io::stderr();
        let mut handle = stderr.lock();
        let _ = writeln!(handle, "{line}");
    }

    fn enter(&self, _span: &Id) {}

    fn exit(&self, _span: &Id) {}
}

/// Install the stderr log subscriber at the configured level. Returns
/// false when logging is off or a subscriber is already installed
/// (for example in tests); the process keeps running either way.
pub fn init_logging(level: &str) -> bool {
    let Some(max_level) = parse_log_level(level) else {
        return false;
    };
    if !matches!(
        level.trim().to_ascii_lowercase().as_str(),
        "error" | "warn" | "warning" | "info" | "debug" | "trace"
    ) {
        eprintln!(
            "warning: SAMPATI_LOG_LEVEL '{level}' is not error, warn, info, debug, trace or off; using info"
        );
    }
    tracing::subscriber::set_global_default(StderrSubscriber {
        max_level,
        next_span_id: AtomicU64::new(0),
    })
    .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metrics_render_counters_and_gauges() {
        let metrics = MetricsRegistry::new();
        metrics.inc("sampati_jobs_total", &[("result", "succeeded")]);
        metrics.add("sampati_rows_pruned_total", &[("table", "evidence")], 7);
        metrics.set_gauge("sampati_jobs_queued", &[], 3);
        let rendered = metrics.render_prometheus();
        assert!(rendered.contains("sampati_up 1"), "{rendered}");
        assert!(
            rendered.contains("sampati_jobs_total{result=\"succeeded\"} 1"),
            "{rendered}"
        );
        assert!(
            rendered.contains("sampati_rows_pruned_total{table=\"evidence\"} 7"),
            "{rendered}"
        );
        assert!(rendered.contains("sampati_jobs_queued 3"), "{rendered}");
    }

    #[test]
    fn log_levels_parse() {
        assert_eq!(parse_log_level("warn"), Some(Level::WARN));
        assert_eq!(parse_log_level("DEBUG"), Some(Level::DEBUG));
        assert_eq!(parse_log_level("off"), None);
        assert_eq!(parse_log_level("loud"), Some(Level::INFO));
    }
}

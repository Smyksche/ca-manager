//! In-memory log of a CA (for the log view of the web UI).

use std::collections::VecDeque;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use ca_protocol::Timestamp;

const CAPACITY: usize = 2000;

#[derive(Debug, Default)]
pub struct LogRing {
    lines: Mutex<VecDeque<String>>,
    json: AtomicBool,
}

impl LogRing {
    pub fn set_json(&self, json: bool) {
        self.json.store(json, Ordering::Relaxed);
    }

    pub fn info(&self, msg: &str, fields: &[(&str, &str)]) {
        self.push("INFO", msg, fields);
    }

    pub fn warn(&self, msg: &str, fields: &[(&str, &str)]) {
        self.push("WARN", msg, fields);
    }

    pub fn error(&self, msg: &str, fields: &[(&str, &str)]) {
        self.push("ERROR", msg, fields);
    }

    fn push(&self, level: &str, msg: &str, fields: &[(&str, &str)]) {
        let time = Timestamp::now().to_string();
        let line = if self.json.load(Ordering::Relaxed) {
            let mut obj = serde_json::Map::new();
            obj.insert("time".into(), time.into());
            obj.insert("level".into(), level.into());
            obj.insert("msg".into(), msg.into());
            for (k, v) in fields {
                obj.insert((*k).into(), (*v).into());
            }
            serde_json::Value::Object(obj).to_string()
        } else {
            let mut s = format!("{time} {level} {msg}");
            for (k, v) in fields {
                if v.contains([' ', '"', '=']) || v.is_empty() {
                    s.push_str(&format!(" {k}={v:?}"));
                } else {
                    s.push_str(&format!(" {k}={v}"));
                }
            }
            s
        };
        let mut lines = self
            .lines
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if lines.len() == CAPACITY {
            lines.pop_front();
        }
        lines.push_back(line);
    }

    /// The last `n` lines, oldest first.
    pub fn tail(&self, n: usize) -> Vec<String> {
        let lines = self
            .lines
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        lines
            .iter()
            .skip(lines.len().saturating_sub(n))
            .cloned()
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ring_and_formats() {
        let log = LogRing::default();
        for i in 0..CAPACITY + 5 {
            log.info("line", &[("n", &i.to_string())]);
        }
        let all = log.tail(usize::MAX);
        assert_eq!(all.len(), CAPACITY);
        assert!(all[0].ends_with("n=5"));
        log.set_json(true);
        log.warn("with spaces", &[("path", "/a b")]);
        let last = log.tail(1).remove(0);
        let v: serde_json::Value = serde_json::from_str(&last).expect("json");
        assert_eq!(v["level"], "WARN");
        assert_eq!(v["path"], "/a b");
    }
}

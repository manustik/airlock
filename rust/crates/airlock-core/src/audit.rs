use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::error::{Error, Result};
use crate::rule_feed::stable_json;
use crate::sbom::{now_iso8601, sha256_hex};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditEvent {
    pub seq: u64,
    pub timestamp: String,
    #[serde(rename = "type")]
    pub event_type: String,
    pub data: Map<String, Value>,
    pub prev_hash: String,
    pub hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditVerification {
    pub valid: bool,
    pub events: usize,
    pub errors: Vec<String>,
}

pub fn compute_audit_hash(
    seq: u64,
    timestamp: &str,
    event_type: &str,
    data: &Map<String, Value>,
    prev_hash: &str,
) -> String {
    let payload = format!(
        "{seq}|{timestamp}|{event_type}|{prev_hash}|{}",
        stable_json(&Value::Object(data.clone()))
    );
    sha256_hex(payload.as_bytes())
}

pub fn read_audit_log(log_path: &Path) -> Result<Vec<AuditEvent>> {
    let raw = match fs::read(log_path) {
        Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => {
            return Err(Error::new(format!(
                "Could not read audit log {}: {error}",
                log_path.display()
            )));
        }
    };
    let mut events = Vec::new();
    for (index, line) in raw
        .split('\n')
        .filter(|line| !line.trim().is_empty())
        .enumerate()
    {
        let line_number = index + 1;
        let parsed: Value = serde_json::from_str(line).map_err(|error| {
            Error::new(format!(
                "Audit log {} has invalid JSON on line {line_number}: {error}",
                log_path.display()
            ))
        })?;
        let Some(record) = parsed.as_object() else {
            return Err(Error::new(format!(
                "Audit log {} has invalid event on line {line_number}",
                log_path.display()
            )));
        };
        let valid = record.get("seq").and_then(Value::as_u64).is_some()
            && record.get("timestamp").and_then(Value::as_str).is_some()
            && record.get("type").and_then(Value::as_str).is_some()
            && record.get("prevHash").and_then(Value::as_str).is_some()
            && record.get("hash").and_then(Value::as_str).is_some()
            && record.get("data").and_then(Value::as_object).is_some();
        if !valid {
            return Err(Error::new(format!(
                "Audit log {} has malformed event on line {line_number}",
                log_path.display()
            )));
        }
        events.push(AuditEvent {
            seq: record["seq"].as_u64().unwrap_or(0),
            timestamp: record["timestamp"].as_str().unwrap_or("").to_string(),
            event_type: record["type"].as_str().unwrap_or("").to_string(),
            data: record["data"].as_object().cloned().unwrap_or_default(),
            prev_hash: record["prevHash"].as_str().unwrap_or("").to_string(),
            hash: record["hash"].as_str().unwrap_or("").to_string(),
        });
    }
    Ok(events)
}

pub fn append_audit_event(
    log_path: &Path,
    event_type: &str,
    data: Map<String, Value>,
) -> Result<AuditEvent> {
    if let Some(parent) = log_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|error| {
                Error::new(format!(
                    "Could not create audit log directory {}: {error}",
                    parent.display()
                ))
            })?;
        }
    }
    let mut seq = 1u64;
    let mut prev_hash = "GENESIS".to_string();
    let existing = match fs::metadata(log_path) {
        Ok(info) if info.len() > 0 => {
            let raw = fs::read(log_path).map_err(|error| {
                Error::new(format!(
                    "Could not read audit log {}: {error}",
                    log_path.display()
                ))
            })?;
            Some(String::from_utf8_lossy(&raw).into_owned())
        }
        Ok(_) => None,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => {
            return Err(Error::new(format!(
                "Could not stat audit log {}: {error}",
                log_path.display()
            )));
        }
    };
    if let Some(raw) = existing {
        if let Some(last_line) = raw.split('\n').rev().find(|line| !line.trim().is_empty()) {
            let last: Value = serde_json::from_str(last_line).map_err(|_| {
                Error::new(format!(
                    "Audit log {} has a malformed last event",
                    log_path.display()
                ))
            })?;
            let last_seq = last.get("seq").and_then(Value::as_u64);
            let last_hash = last.get("hash").and_then(Value::as_str);
            let (Some(last_seq), Some(last_hash)) = (last_seq, last_hash) else {
                return Err(Error::new(format!(
                    "Audit log {} has a malformed last event",
                    log_path.display()
                )));
            };
            seq = last_seq + 1;
            prev_hash = last_hash.to_string();
        }
    }
    let timestamp = now_iso8601();
    let hash = compute_audit_hash(seq, &timestamp, event_type, &data, &prev_hash);
    let event = AuditEvent {
        seq,
        timestamp,
        event_type: event_type.to_string(),
        data,
        prev_hash,
        hash,
    };
    let line = serde_json::to_string(&event)
        .map_err(|error| Error::new(format!("Could not serialize audit event: {error}")))?;
    let mut options = OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(log_path).map_err(|error| {
        Error::new(format!(
            "Could not append audit log {}: {error}",
            log_path.display()
        ))
    })?;
    writeln!(file, "{line}").map_err(|error| {
        Error::new(format!(
            "Could not append audit log {}: {error}",
            log_path.display()
        ))
    })?;
    Ok(event)
}

pub fn verify_audit_log(events: &[AuditEvent]) -> AuditVerification {
    let mut errors = Vec::new();
    let mut expected_prev = "GENESIS".to_string();
    let mut expected_seq = 1u64;
    for (index, event) in events.iter().enumerate() {
        if event.seq != expected_seq {
            errors.push(format!(
                "Event {}: expected seq {}, got {}",
                index + 1,
                expected_seq,
                event.seq
            ));
        }
        if event.prev_hash != expected_prev {
            errors.push(format!(
                "Event {} ({}): prevHash does not match previous event hash",
                event.seq, event.event_type
            ));
        }
        let expected_hash = compute_audit_hash(
            event.seq,
            &event.timestamp,
            &event.event_type,
            &event.data,
            &event.prev_hash,
        );
        if event.hash != expected_hash {
            errors.push(format!(
                "Event {} ({}): hash does not match content",
                event.seq, event.event_type
            ));
        }
        expected_prev = event.hash.clone();
        expected_seq = event.seq + 1;
    }
    AuditVerification {
        valid: errors.is_empty(),
        events: events.len(),
        errors,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn temp_log(name: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("time")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("airlock-rust-audit-{name}-{nanos}"));
        dir.join("audit.jsonl")
    }

    #[test]
    fn appends_chains_and_verifies_events() {
        let path = temp_log("ok");
        let first_data = json!({"runId": "run-1"})
            .as_object()
            .cloned()
            .expect("object");
        let second_data = json!({"runId": "run-1", "network": "none"})
            .as_object()
            .cloned()
            .expect("object");
        let first = append_audit_event(&path, "session_created", first_data).expect("first");
        let second = append_audit_event(&path, "sandbox_planned", second_data).expect("second");
        assert_eq!(first.seq, 1);
        assert_eq!(first.prev_hash, "GENESIS");
        assert_eq!(second.seq, 2);
        assert_eq!(second.prev_hash, first.hash);

        let events = read_audit_log(&path).expect("read");
        assert_eq!(events.len(), 2);
        let verification = verify_audit_log(&events);
        assert!(verification.valid);
        assert_eq!(verification.events, 2);
        assert!(verification.errors.is_empty());

        let mut tampered = events.clone();
        tampered[1]
            .data
            .insert("network".to_string(), Value::String("bridge".to_string()));
        let tampered_result = verify_audit_log(&tampered);
        assert!(!tampered_result.valid);
        assert!(!tampered_result.errors.is_empty());
    }

    #[test]
    fn missing_log_is_empty_and_invalid_lines_error() {
        let path = temp_log("missing");
        assert!(read_audit_log(&path).expect("missing").is_empty());
        fs::create_dir_all(path.parent().expect("parent")).expect("dir");
        fs::write(&path, "{ not json\n").expect("write");
        let error = read_audit_log(&path).expect_err("invalid");
        assert!(error.message().contains("invalid JSON on line 1"));
    }
}

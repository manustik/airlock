use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::LazyLock;
use std::time::{SystemTime, UNIX_EPOCH};

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::error::{Error, Result};
use crate::paths::resolve_lexical;
use crate::scan_repo::{collect_agent_files, js_value_to_string};
use crate::types::{Finding, Severity};

pub const TOOL_NAME: &str = "airlock";
pub const TOOL_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentSbomEntry {
    pub path: String,
    pub kinds: Vec<String>,
    pub size: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentSbomTool {
    pub name: String,
    pub version: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentSbom {
    pub schema_version: String,
    pub tool: AgentSbomTool,
    pub generated_at: String,
    pub entries: Vec<AgentSbomEntry>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub warnings: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaselineChange {
    pub path: String,
    pub previous: AgentSbomEntry,
    pub current: AgentSbomEntry,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaselineDiff {
    pub added: Vec<AgentSbomEntry>,
    pub changed: Vec<BaselineChange>,
    pub removed: Vec<AgentSbomEntry>,
    pub unchanged: usize,
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut output = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write;
        let _ = write!(output, "{byte:02x}");
    }
    output
}

fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    (
        if month <= 2 { year + 1 } else { year },
        month as u32,
        day as u32,
    )
}

pub(crate) fn now_iso8601() -> String {
    let duration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let seconds = duration.as_secs();
    let millis = duration.subsec_millis();
    let days = (seconds / 86_400) as i64;
    let remainder = seconds % 86_400;
    let hour = remainder / 3_600;
    let minute = (remainder % 3_600) / 60;
    let second = remainder % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z")
}

pub fn generate_agent_sbom(root_path: &Path) -> Result<AgentSbom> {
    let root_dir = resolve_lexical(root_path);
    let info = fs::metadata(&root_dir).map_err(|error| {
        Error::new(format!(
            "Could not stat repository path {}: {error}",
            root_dir.display()
        ))
    })?;
    if !info.is_dir() {
        return Err(Error::new(format!(
            "Repository path is not a directory: {}",
            root_dir.display()
        )));
    }
    let files = collect_agent_files(&root_dir);
    let mut entries = Vec::new();
    let mut warnings = Vec::new();

    for file in files {
        let relative_path = file.relative_path;
        let absolute_path = file.absolute_path;
        let classification = file.classification;
        let result = (|| -> std::io::Result<AgentSbomEntry> {
            let metadata = fs::metadata(&absolute_path)?;
            let content = fs::read(&absolute_path)?;
            let mut kinds: Vec<String> = classification
                .kinds
                .iter()
                .map(|kind| kind.as_str().to_string())
                .collect();
            kinds.sort();
            kinds.dedup();
            Ok(AgentSbomEntry {
                path: relative_path.clone(),
                kinds,
                size: metadata.len(),
                sha256: sha256_hex(&content),
            })
        })();
        match result {
            Ok(entry) => entries.push(entry),
            Err(error) => warnings.push(format!("Could not hash {relative_path}: {error}")),
        }
    }
    entries.sort_by(|a, b| a.path.cmp(&b.path));

    Ok(AgentSbom {
        schema_version: "1".to_string(),
        tool: AgentSbomTool {
            name: TOOL_NAME.to_string(),
            version: TOOL_VERSION.to_string(),
        },
        generated_at: now_iso8601(),
        entries,
        warnings: if warnings.is_empty() {
            None
        } else {
            Some(warnings)
        },
    })
}

pub fn read_baseline_file(baseline_path: &Path) -> Result<AgentSbom> {
    let raw = fs::read(baseline_path).map_err(|error| {
        Error::new(format!(
            "Could not read baseline {}: {error}",
            baseline_path.display()
        ))
    })?;
    let text = String::from_utf8_lossy(&raw);
    let parsed: Value = serde_json::from_str(&text).map_err(|error| {
        Error::new(format!(
            "Invalid baseline JSON in {}: {error}",
            baseline_path.display()
        ))
    })?;
    let Some(record) = parsed.as_object() else {
        return Err(Error::new(format!(
            "Baseline {} must be a JSON object",
            baseline_path.display()
        )));
    };
    if record.get("schemaVersion") != Some(&Value::String("1".to_string())) {
        return Err(Error::new(format!(
            "Unsupported baseline schema version in {}: {}",
            baseline_path.display(),
            record
                .get("schemaVersion")
                .map(js_value_to_string)
                .unwrap_or_else(|| "undefined".to_string())
        )));
    }
    let Some(raw_entries) = record.get("entries").and_then(Value::as_array) else {
        return Err(Error::new(format!(
            "Baseline {} is missing an entries array",
            baseline_path.display()
        )));
    };
    let mut entries = Vec::with_capacity(raw_entries.len());
    for (index, entry) in raw_entries.iter().enumerate() {
        let Some(item) = entry.as_object() else {
            return Err(Error::new(format!(
                "Invalid entry #{} in baseline {}",
                index + 1,
                baseline_path.display()
            )));
        };
        let path = item.get("path").and_then(Value::as_str);
        let sha256 = item.get("sha256").and_then(Value::as_str);
        let size = item.get("size").and_then(Value::as_u64);
        let kinds = item.get("kinds").and_then(Value::as_array);
        let (Some(path), Some(sha256), Some(size), Some(kinds)) = (path, sha256, size, kinds)
        else {
            return Err(Error::new(format!(
                "Invalid entry #{} in baseline {}: expected path, kinds, size, sha256",
                index + 1,
                baseline_path.display()
            )));
        };
        entries.push(AgentSbomEntry {
            path: path.replace('\\', "/"),
            kinds: kinds.iter().map(js_value_to_string).collect(),
            size,
            sha256: sha256.to_string(),
        });
    }
    let tool = match record.get("tool").and_then(Value::as_object) {
        Some(tool) => match (
            tool.get("name").and_then(Value::as_str),
            tool.get("version").and_then(Value::as_str),
        ) {
            (Some(name), Some(version)) => AgentSbomTool {
                name: name.to_string(),
                version: version.to_string(),
            },
            _ => AgentSbomTool {
                name: "baseline".to_string(),
                version: "unknown".to_string(),
            },
        },
        None => AgentSbomTool {
            name: "baseline".to_string(),
            version: "unknown".to_string(),
        },
    };
    let generated_at = record
        .get("generatedAt")
        .and_then(Value::as_str)
        .unwrap_or("1970-01-01T00:00:00.000Z")
        .to_string();
    Ok(AgentSbom {
        schema_version: "1".to_string(),
        tool,
        generated_at,
        entries,
        warnings: None,
    })
}

pub fn diff_against_baseline(current: &AgentSbom, baseline: &AgentSbom) -> BaselineDiff {
    let baseline_map: HashMap<&str, &AgentSbomEntry> = baseline
        .entries
        .iter()
        .map(|entry| (entry.path.as_str(), entry))
        .collect();
    let current_map: HashMap<&str, &AgentSbomEntry> = current
        .entries
        .iter()
        .map(|entry| (entry.path.as_str(), entry))
        .collect();
    let mut added = Vec::new();
    let mut changed = Vec::new();
    let mut removed = Vec::new();
    let mut unchanged = 0usize;

    for entry in &current.entries {
        match baseline_map.get(entry.path.as_str()) {
            None => added.push(entry.clone()),
            Some(previous) => {
                if previous.sha256 != entry.sha256 {
                    changed.push(BaselineChange {
                        path: entry.path.clone(),
                        previous: (*previous).clone(),
                        current: entry.clone(),
                    });
                } else {
                    unchanged += 1;
                }
            }
        }
    }
    for entry in &baseline.entries {
        if !current_map.contains_key(entry.path.as_str()) {
            removed.push(entry.clone());
        }
    }
    added.sort_by(|a, b| a.path.cmp(&b.path));
    changed.sort_by(|a, b| a.path.cmp(&b.path));
    removed.sort_by(|a, b| a.path.cmp(&b.path));
    BaselineDiff {
        added,
        changed,
        removed,
        unchanged,
    }
}

pub fn create_baseline_findings(diff: &BaselineDiff) -> Vec<Finding> {
    let mut findings = Vec::new();
    for entry in &diff.added {
        let mut metadata = Map::new();
        metadata.insert(
            "kinds".to_string(),
            Value::Array(entry.kinds.iter().cloned().map(Value::String).collect()),
        );
        metadata.insert("size".to_string(), Value::Number(entry.size.into()));
        metadata.insert("sha256".to_string(), Value::String(entry.sha256.clone()));
        findings.push(
            Finding::new(
                "AIR-CFG-BASELINE-NEW",
                Severity::High,
                "New agent surface not in approved baseline",
                format!(
                    "\"{}\" ({}) was added since the approved baseline.",
                    entry.path,
                    entry.kinds.join(", ")
                ),
                "agent-config",
            )
            .with_file(&entry.path)
            .with_evidence(format!(
                "{} sha256={}.",
                entry.path,
                &entry.sha256[..entry.sha256.len().min(16)]
            ))
            .with_remediation(
                "Review the new agent/configuration file carefully. Update the approved baseline only after reviewing and accepting the change.",
            )
            .with_metadata(metadata),
        );
    }
    for change in &diff.changed {
        let mut metadata = Map::new();
        metadata.insert(
            "kinds".to_string(),
            Value::Array(
                change
                    .current
                    .kinds
                    .iter()
                    .cloned()
                    .map(Value::String)
                    .collect(),
            ),
        );
        metadata.insert(
            "oldSha256".to_string(),
            Value::String(change.previous.sha256.clone()),
        );
        metadata.insert(
            "newSha256".to_string(),
            Value::String(change.current.sha256.clone()),
        );
        let previous_short: String = change.previous.sha256.chars().take(12).collect();
        let current_short: String = change.current.sha256.chars().take(12).collect();
        findings.push(
            Finding::new(
                "AIR-CFG-BASELINE-CHANGED",
                Severity::High,
                "Agent surface changed since approved baseline",
                format!(
                    "\"{}\" content differs from the approved baseline (old sha256 {}… → new {}…).",
                    change.path, previous_short, current_short
                ),
                "agent-config",
            )
            .with_file(&change.path)
            .with_evidence(format!(
                "{} sha256={}.",
                change.path,
                &change.current.sha256[..change.current.sha256.len().min(16)]
            ))
            .with_remediation(
                "Review the diff for this agent/configuration file. Update the approved baseline only after reviewing and accepting the change.",
            )
            .with_metadata(metadata),
        );
    }
    for entry in &diff.removed {
        let mut metadata = Map::new();
        metadata.insert(
            "kinds".to_string(),
            Value::Array(entry.kinds.iter().cloned().map(Value::String).collect()),
        );
        metadata.insert("sha256".to_string(), Value::String(entry.sha256.clone()));
        findings.push(
            Finding::new(
                "AIR-CFG-BASELINE-REMOVED",
                Severity::Low,
                "Agent surface removed since approved baseline",
                format!(
                    "\"{}\" existed in the approved baseline but is no longer present.",
                    entry.path
                ),
                "agent-config",
            )
            .with_file(&entry.path)
            .with_evidence(format!("{} (removed)", entry.path))
            .with_remediation(
                "Confirm the removal is intentional, then update the approved baseline.",
            )
            .with_metadata(metadata),
        );
    }
    findings
}

static SAFE_GIT_RANGE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9_./~^@{}+-]+$").expect("safe git range regex"));

pub fn get_git_changed_files(root_path: &Path, range: &str) -> Result<Vec<String>> {
    let trimmed = range.trim();
    if trimmed.is_empty() || trimmed.starts_with('-') || !SAFE_GIT_RANGE.is_match(trimmed) {
        return Err(Error::new(format!(
            "Invalid --diff git range \"{range}\". Use a revision range such as origin/main...HEAD or main..feature."
        )));
    }
    let root_dir = resolve_lexical(root_path);
    let output = Command::new("git")
        .arg("-C")
        .arg(&root_dir)
        .args(["diff", "--name-only", "-z", "--diff-filter=ACMR", trimmed])
        .output()
        .map_err(|error| Error::new(format!("git diff failed for range \"{range}\": {error}")))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        if !stderr.is_empty() {
            return Err(Error::new(format!(
                "git diff failed for range \"{range}\": {stderr}"
            )));
        }
        return Err(Error::new(format!(
            "git diff failed for range \"{range}\": git exited with {}",
            output.status
        )));
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut files: Vec<String> = stdout
        .split('\0')
        .map(|entry| entry.trim().replace('\\', "/"))
        .filter(|entry| !entry.is_empty())
        .collect();
    files.sort();
    Ok(files)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_epoch_timestamp() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(19_723), (2024, 1, 1));
    }

    #[test]
    fn rejects_invalid_git_ranges() {
        let root = std::env::temp_dir();
        assert!(get_git_changed_files(&root, "--output=/tmp/x").is_err());
        assert!(get_git_changed_files(&root, "main..").is_err());
        assert!(get_git_changed_files(&root, " ").is_err());
    }
}

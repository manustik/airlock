use std::collections::HashMap;
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use yaml_serde as serde_yaml;

use crate::error::{Error, Result};
use crate::rules::glob_match;
use crate::types::{Finding, Severity};

pub type RuleOverrides = HashMap<String, Option<Severity>>;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigIgnoreRule {
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rules: Option<Vec<String>>,
}

/// Explicit repository scan configuration (`--config` file).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AirlockConfig {
    pub version: u32,
    pub ignore: Vec<ConfigIgnoreRule>,
    pub rules: RuleOverrides,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_file_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub large_script_bytes: Option<u64>,
}

pub fn empty_config() -> AirlockConfig {
    AirlockConfig {
        version: 1,
        ignore: Vec::new(),
        rules: HashMap::new(),
        max_file_bytes: None,
        large_script_bytes: None,
    }
}

fn js_string(value: &Value) -> String {
    match value {
        Value::Null => "null".to_string(),
        Value::Bool(flag) => flag.to_string(),
        Value::Number(number) => number.to_string(),
        Value::String(text) => text.clone(),
        Value::Array(_) => "[object Array]".to_string(),
        Value::Object(_) => "[object Object]".to_string(),
    }
}

fn normalize_ignore_entry(value: &Value, index: usize) -> Result<ConfigIgnoreRule> {
    if let Value::String(path) = value {
        if !path.trim().is_empty() {
            return Ok(ConfigIgnoreRule {
                path: path.trim().to_string(),
                rules: None,
            });
        }
    }
    if let Value::Object(record) = value {
        let path = match record.get("path") {
            Some(Value::String(path)) if !path.trim().is_empty() => path.trim().to_string(),
            _ => {
                return Err(Error::new(format!(
                    "Invalid ignore entry #{}: \"path\" must be a non-empty string",
                    index + 1
                )));
            }
        };
        let rules = match record.get("rules") {
            None => None,
            Some(Value::Array(items)) => {
                let mut normalized = Vec::with_capacity(items.len());
                for item in items {
                    match item {
                        Value::String(rule) if !rule.trim().is_empty() => {
                            normalized.push(rule.trim().to_string());
                        }
                        _ => {
                            return Err(Error::new(format!(
                                "Invalid ignore entry #{}: \"rules\" must be an array of rule IDs",
                                index + 1
                            )));
                        }
                    }
                }
                if normalized.is_empty() {
                    None
                } else {
                    Some(normalized)
                }
            }
            Some(_) => {
                return Err(Error::new(format!(
                    "Invalid ignore entry #{}: \"rules\" must be an array of rule IDs",
                    index + 1
                )));
            }
        };
        return Ok(ConfigIgnoreRule { path, rules });
    }
    Err(Error::new(format!("Invalid ignore entry #{}", index + 1)))
}

fn parse_severity_override(value: &Value) -> Option<Option<Severity>> {
    if let Value::String(text) = value {
        if text == "off" {
            return Some(None);
        }
        return match text.as_str() {
            "info" => Some(Some(Severity::Info)),
            "low" => Some(Some(Severity::Low)),
            "medium" => Some(Some(Severity::Medium)),
            "high" => Some(Some(Severity::High)),
            "critical" => Some(Some(Severity::Critical)),
            _ => None,
        };
    }
    None
}

fn is_positive_integer(value: &Value) -> bool {
    match value {
        Value::Number(number) => {
            if let Some(integer) = number.as_i64() {
                integer > 0
            } else if let Some(integer) = number.as_u64() {
                integer > 0
            } else {
                number
                    .as_f64()
                    .is_some_and(|float| float.is_finite() && float > 0.0 && float.fract() == 0.0)
            }
        }
        _ => false,
    }
}

/// Parses and validates a config object decoded from YAML/JSON.
pub fn parse_config_object(raw: &Value, source_label: &str) -> Result<AirlockConfig> {
    let Value::Object(record) = raw else {
        return Err(Error::new(format!(
            "{source_label}: config must be a YAML mapping"
        )));
    };
    if let Some(version) = record.get("version") {
        let is_one = match version {
            Value::Number(number) => number.as_f64() == Some(1.0),
            _ => false,
        };
        if !is_one {
            return Err(Error::new(format!(
                "{source_label}: unsupported config version {} (expected 1)",
                js_string(version)
            )));
        }
    }

    let ignore = match record.get("ignore") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(entries)) => {
            let mut ignore = Vec::with_capacity(entries.len());
            for (index, entry) in entries.iter().enumerate() {
                ignore.push(normalize_ignore_entry(entry, index)?);
            }
            ignore
        }
        Some(_) => {
            return Err(Error::new(format!(
                "{source_label}: \"ignore\" must be a list"
            )));
        }
    };

    let rules = match record.get("rules") {
        None | Some(Value::Null) => HashMap::new(),
        Some(Value::Object(entries)) => {
            let mut rules = HashMap::with_capacity(entries.len());
            for (id, value) in entries {
                let Some(override_value) = parse_severity_override(value) else {
                    return Err(Error::new(format!(
                        "{source_label}: invalid override for rule \"{id}\": expected a severity or \"off\""
                    )));
                };
                rules.insert(id.clone(), override_value);
            }
            rules
        }
        Some(_) => {
            return Err(Error::new(format!(
                "{source_label}: \"rules\" must be a mapping of rule ID to severity or \"off\""
            )));
        }
    };

    let max_file_bytes = match record.get("maxFileBytes") {
        None => None,
        Some(value) if is_positive_integer(value) => Some(
            value
                .as_u64()
                .or_else(|| value.as_f64().map(|number| number as u64))
                .unwrap_or_default(),
        ),
        Some(_) => {
            return Err(Error::new(format!(
                "{source_label}: \"maxFileBytes\" must be a positive integer"
            )));
        }
    };
    let large_script_bytes = match record.get("largeScriptBytes") {
        None => None,
        Some(value) if is_positive_integer(value) => Some(
            value
                .as_u64()
                .or_else(|| value.as_f64().map(|number| number as u64))
                .unwrap_or_default(),
        ),
        Some(_) => {
            return Err(Error::new(format!(
                "{source_label}: \"largeScriptBytes\" must be a positive integer"
            )));
        }
    };

    Ok(AirlockConfig {
        version: 1,
        ignore,
        rules,
        max_file_bytes,
        large_script_bytes,
    })
}

pub fn load_config(config_path: &Path) -> Result<AirlockConfig> {
    let raw = fs::read_to_string(config_path).map_err(|error| {
        Error::new(format!(
            "Could not read config {}: {error}",
            config_path.display()
        ))
    })?;
    let parsed: Value = serde_yaml::from_str(&raw).map_err(|error| {
        Error::new(format!(
            "Failed to parse config {}: {error}",
            config_path.display()
        ))
    })?;
    parse_config_object(&parsed, &config_path.display().to_string())
}

pub fn is_finding_ignored(finding: &Finding, config: &AirlockConfig) -> bool {
    let Some(file) = finding.file.as_deref() else {
        return false;
    };
    let normalized = file.replace('\\', "/");
    for entry in &config.ignore {
        if !glob_match(&entry.path, &normalized) {
            continue;
        }
        match &entry.rules {
            Some(rules) if !rules.is_empty() => {
                if rules.iter().any(|rule| rule == &finding.rule_id) {
                    return true;
                }
            }
            _ => return true,
        }
    }
    false
}

pub fn is_path_ignored(file_path: &str, config: &AirlockConfig) -> bool {
    let normalized = file_path.replace('\\', "/");
    config.ignore.iter().any(|entry| {
        if entry.rules.as_ref().is_some_and(|rules| !rules.is_empty()) {
            return false;
        }
        glob_match(&entry.path, &normalized)
    })
}

/// Converts an arbitrary YAML value into JSON-compatible values using string keys.
pub(crate) fn yaml_to_json(value: serde_yaml::Value) -> Value {
    match value {
        serde_yaml::Value::Null => Value::Null,
        serde_yaml::Value::Bool(flag) => Value::Bool(flag),
        serde_yaml::Value::Number(number) => {
            if let Some(integer) = number.as_i64() {
                Value::Number(integer.into())
            } else if let Some(integer) = number.as_u64() {
                Value::Number(integer.into())
            } else if let Some(float) = number.as_f64() {
                serde_json::Number::from_f64(float)
                    .map(Value::Number)
                    .unwrap_or(Value::Null)
            } else {
                Value::Null
            }
        }
        serde_yaml::Value::String(text) => Value::String(text),
        serde_yaml::Value::Sequence(items) => {
            Value::Array(items.into_iter().map(yaml_to_json).collect())
        }
        serde_yaml::Value::Mapping(mapping) => {
            let mut map = Map::new();
            for (key, item) in mapping {
                let key = match key {
                    serde_yaml::Value::String(text) => text,
                    serde_yaml::Value::Bool(flag) => flag.to_string(),
                    serde_yaml::Value::Number(number) => number.to_string(),
                    serde_yaml::Value::Null => "null".to_string(),
                    _ => continue,
                };
                map.insert(key, yaml_to_json(item));
            }
            Value::Object(map)
        }
        _ => Value::Null,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config_from_json(raw: &str) -> AirlockConfig {
        let value: Value = serde_json::from_str(raw).expect("json");
        parse_config_object(&value, "config").expect("config")
    }

    #[test]
    fn parses_ignore_paths_overrides_and_limits() {
        let config = config_from_json(
            r#"{
                "version": 1,
                "ignore": ["docs/**", {"path": "test/fixtures/**", "rules": ["AIR-PI-001"]}],
                "rules": {"AIR-EX-002": "medium", "AIR-IOC-007": "off"},
                "maxFileBytes": 1234,
                "largeScriptBytes": 567
            }"#,
        );
        assert_eq!(config.ignore.len(), 2);
        assert_eq!(
            config.ignore[0],
            ConfigIgnoreRule {
                path: "docs/**".to_string(),
                rules: None
            }
        );
        assert_eq!(
            config.ignore[1],
            ConfigIgnoreRule {
                path: "test/fixtures/**".to_string(),
                rules: Some(vec!["AIR-PI-001".to_string()])
            }
        );
        assert_eq!(
            config.rules.get("AIR-EX-002"),
            Some(&Some(Severity::Medium))
        );
        assert_eq!(config.rules.get("AIR-IOC-007"), Some(&None));
        assert_eq!(config.max_file_bytes, Some(1234));
        assert_eq!(config.large_script_bytes, Some(567));
    }

    #[test]
    fn rejects_invalid_config_values() {
        let invalid_version: Value = serde_json::json!({"version": 2});
        assert!(parse_config_object(&invalid_version, "config").is_err());
        let invalid_severity: Value = serde_json::json!({"rules": {"AIR-X": "nope"}});
        assert!(parse_config_object(&invalid_severity, "config").is_err());
        let invalid_limit: Value = serde_json::json!({"maxFileBytes": 0});
        assert!(parse_config_object(&invalid_limit, "config").is_err());
        let invalid_ignore: Value = serde_json::json!({"ignore": [{"path": ""}]});
        assert!(parse_config_object(&invalid_ignore, "config").is_err());
    }

    #[test]
    fn applies_path_and_rule_ignores() {
        let config = config_from_json(
            r#"{
                "version": 1,
                "ignore": ["docs/**", {"path": "AGENTS.md", "rules": ["AIR-CFG-EXT-001"]}],
                "rules": {}
            }"#,
        );
        assert!(is_path_ignored("docs/guide.md", &config));
        assert!(is_path_ignored("docs\\guide.md", &config));
        assert!(!is_path_ignored("AGENTS.md", &config));
        assert!(!is_path_ignored("README.md", &config));

        let mut finding = Finding::new("AIR-CFG-EXT-001", Severity::High, "t", "m", "agent-config")
            .with_file("AGENTS.md");
        assert!(is_finding_ignored(&finding, &config));
        finding.rule_id = "AIR-PI-001".to_string();
        assert!(!is_finding_ignored(&finding, &config));
        let docs_finding = Finding::new("AIR-PI-001", Severity::High, "t", "m", "agent-config")
            .with_file("docs/guide.md");
        assert!(is_finding_ignored(&docs_finding, &config));
    }
}

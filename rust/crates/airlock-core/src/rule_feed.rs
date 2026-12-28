use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use base64::Engine;
use ed25519_dalek::pkcs8::{DecodePrivateKey, DecodePublicKey};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use yaml_serde as serde_yaml;

use crate::error::{Error, Result};
use crate::rules::build_rule_regex;

const SEVERITIES: &[&str] = &["info", "low", "medium", "high", "critical"];
const TARGETS: &[&str] = &["repo", "email", "url", "text"];

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleBundlePayload {
    pub schema_version: u64,
    pub id: String,
    pub version: String,
    pub issued_at: String,
    pub rules: Vec<Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleBundleSignature {
    pub algorithm: String,
    pub value: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignedRuleBundle {
    pub schema_version: u64,
    pub id: String,
    pub version: String,
    pub issued_at: String,
    pub rules: Vec<Value>,
    pub signature: RuleBundleSignature,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleBundleVerification {
    pub valid: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bundle: Option<SignedRuleBundle>,
    pub rule_count: usize,
}

fn js_string_for_error(value: Option<&Value>) -> String {
    match value {
        None => "undefined".to_string(),
        Some(Value::Null) => "null".to_string(),
        Some(Value::Bool(flag)) => flag.to_string(),
        Some(Value::Number(number)) => number.to_string(),
        Some(Value::String(text)) => text.clone(),
        Some(Value::Array(_)) => "[object Array]".to_string(),
        Some(Value::Object(_)) => "[object Object]".to_string(),
    }
}

pub(crate) fn stable_json(value: &Value) -> String {
    match value {
        Value::Null => "null".to_string(),
        Value::Bool(flag) => flag.to_string(),
        Value::Number(number) => number.to_string(),
        Value::String(text) => serde_json::to_string(text).unwrap_or_default(),
        Value::Array(items) => {
            let parts: Vec<String> = items.iter().map(stable_json).collect();
            format!("[{}]", parts.join(","))
        }
        Value::Object(record) => {
            let mut keys: Vec<&String> = record.keys().collect();
            keys.sort();
            let parts: Vec<String> = keys
                .into_iter()
                .map(|key| {
                    let encoded_key = serde_json::to_string(key).unwrap_or_default();
                    format!(
                        "{}:{}",
                        encoded_key,
                        record.get(key).map(stable_json).unwrap_or_default()
                    )
                })
                .collect();
            format!("{{{}}}", parts.join(","))
        }
    }
}

pub fn canonical_rule_bundle_payload(payload: &RuleBundlePayload) -> Vec<u8> {
    let mut map = Map::new();
    map.insert(
        "schemaVersion".to_string(),
        Value::Number(payload.schema_version.into()),
    );
    map.insert("id".to_string(), Value::String(payload.id.clone()));
    map.insert(
        "version".to_string(),
        Value::String(payload.version.clone()),
    );
    map.insert(
        "issuedAt".to_string(),
        Value::String(payload.issued_at.clone()),
    );
    map.insert("rules".to_string(), Value::Array(payload.rules.clone()));
    stable_json(&Value::Object(map)).into_bytes()
}

fn validate_payload(value: &Value) -> std::result::Result<RuleBundlePayload, String> {
    let Some(record) = value.as_object() else {
        return Err("Rule bundle must be a JSON object".to_string());
    };
    let schema_ok = record
        .get("schemaVersion")
        .and_then(Value::as_f64)
        .is_some_and(|version| version == 1.0);
    if !schema_ok {
        return Err(format!(
            "Unsupported rule bundle schemaVersion: {}",
            js_string_for_error(record.get("schemaVersion"))
        ));
    }
    for field in ["id", "version", "issuedAt"] {
        match record.get(field) {
            Some(Value::String(text)) if !text.trim().is_empty() => {}
            _ => {
                return Err(format!(
                    "Rule bundle \"{field}\" must be a non-empty string"
                ));
            }
        }
    }
    let id = record
        .get("id")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let valid_id = !id.is_empty()
        && id.len() <= 64
        && id
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-'));
    if !valid_id {
        return Err(
            "Rule bundle \"id\" may only contain letters, numbers, dot, underscore and hyphen"
                .to_string(),
        );
    }
    let Some(rules) = record.get("rules").and_then(Value::as_array) else {
        return Err("Rule bundle \"rules\" must be a non-empty array".to_string());
    };
    if rules.is_empty() {
        return Err("Rule bundle \"rules\" must be a non-empty array".to_string());
    }
    if rules.len() > 10_000 {
        return Err("Rule bundle contains too many rules (limit 10000)".to_string());
    }
    let mut seen = HashSet::new();
    for (index, entry) in rules.iter().enumerate() {
        let Some(rule) = entry.as_object() else {
            return Err(format!("Invalid rule #{}: expected an object", index + 1));
        };
        for field in ["id", "title", "category", "description", "pattern"] {
            match rule.get(field) {
                Some(Value::String(text)) if !text.trim().is_empty() => {}
                _ => {
                    return Err(format!(
                        "Invalid rule #{}: missing required string field \"{field}\"",
                        index + 1
                    ));
                }
            }
        }
        let rule_id = rule
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        if !seen.insert(rule_id.clone()) {
            return Err(format!("Duplicate rule id \"{rule_id}\" in bundle"));
        }
        let severity_ok = rule
            .get("severity")
            .and_then(Value::as_str)
            .is_some_and(|severity| SEVERITIES.contains(&severity));
        if !severity_ok {
            return Err(format!("Rule {rule_id} has invalid severity"));
        }
        let flags = match rule.get("flags") {
            None => String::new(),
            Some(Value::String(flags)) => {
                if !flags.chars().all(|ch| "dgimsuvy".contains(ch)) {
                    return Err(format!("Rule {rule_id} has invalid regex flags"));
                }
                flags.clone()
            }
            Some(_) => {
                return Err(format!("Rule {rule_id} has invalid regex flags"));
            }
        };
        let pattern = rule
            .get("pattern")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if let Err(error) = build_rule_regex(pattern, &flags) {
            return Err(format!("Rule {rule_id} has invalid regex: {error}"));
        }
        if let Some(applies_to) = rule.get("appliesTo") {
            let valid = applies_to.as_array().is_some_and(|targets| {
                targets.iter().all(|target| {
                    let target = match target {
                        Value::String(text) => text.clone(),
                        Value::Null => "null".to_string(),
                        Value::Bool(flag) => flag.to_string(),
                        Value::Number(number) => number.to_string(),
                        Value::Array(items) => items
                            .iter()
                            .map(|item| match item {
                                Value::String(text) => text.clone(),
                                Value::Null => String::new(),
                                other => js_string_for_error(Some(other)),
                            })
                            .collect::<Vec<_>>()
                            .join(","),
                        Value::Object(_) => "[object Object]".to_string(),
                    };
                    TARGETS.contains(&target.as_str())
                })
            });
            if !valid {
                return Err(format!("Rule {rule_id} has invalid appliesTo targets"));
            }
        }
        if let Some(file_globs) = rule.get("fileGlobs") {
            let valid = file_globs.as_array().is_some_and(|globs| {
                globs
                    .iter()
                    .all(|glob| glob.as_str().is_some_and(|text| !text.trim().is_empty()))
            });
            if !valid {
                return Err(format!("Rule {rule_id} has invalid fileGlobs"));
            }
        }
        if let Some(tags) = rule.get("tags") {
            let valid = tags.as_array().is_some_and(|tags| {
                tags.iter()
                    .all(|tag| tag.as_str().is_some_and(|text| !text.trim().is_empty()))
            });
            if !valid {
                return Err(format!("Rule {rule_id} has invalid tags"));
            }
        }
    }
    Ok(RuleBundlePayload {
        schema_version: 1,
        id,
        version: record
            .get("version")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string(),
        issued_at: record
            .get("issuedAt")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string(),
        rules: rules.clone(),
    })
}

fn parse_private_key(private_key_pem: &str) -> Result<SigningKey> {
    SigningKey::from_pkcs8_pem(private_key_pem).map_err(|error| {
        Error::new(format!(
            "Rule bundle signing key must be an Ed25519 private key: {error}"
        ))
    })
}

pub fn sign_rule_bundle(
    payload: &RuleBundlePayload,
    private_key_pem: &str,
    key_id: Option<&str>,
) -> Result<SignedRuleBundle> {
    let value = serde_json::to_value(payload)
        .map_err(|error| Error::new(format!("Invalid rule bundle payload: {error}")))?;
    let validated = validate_payload(&value).map_err(Error::new)?;
    let signing_key = parse_private_key(private_key_pem)?;
    let message = canonical_rule_bundle_payload(&validated);
    let signature = signing_key.sign(&message);
    let encoded = base64::engine::general_purpose::STANDARD.encode(signature.to_bytes());
    Ok(SignedRuleBundle {
        schema_version: validated.schema_version,
        id: validated.id,
        version: validated.version,
        issued_at: validated.issued_at,
        rules: validated.rules,
        signature: RuleBundleSignature {
            algorithm: "ed25519".to_string(),
            value: encoded,
            key_id: key_id
                .filter(|value| !value.is_empty())
                .map(|value| value.to_string()),
        },
    })
}

fn decode_base64_lenient(input: &str) -> Vec<u8> {
    let filtered: String = input
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '+' | '/' | '=' | '-' | '_'))
        .map(|ch| match ch {
            '-' => '+',
            '_' => '/',
            other => other,
        })
        .collect();
    let trimmed = filtered.trim_end_matches('=');
    let mut padded = trimmed.to_string();
    while !padded.len().is_multiple_of(4) {
        padded.push('=');
    }
    base64::engine::general_purpose::STANDARD
        .decode(padded.as_bytes())
        .unwrap_or_default()
}

fn failure(error: impl Into<String>) -> RuleBundleVerification {
    RuleBundleVerification {
        valid: false,
        error: Some(error.into()),
        bundle: None,
        rule_count: 0,
    }
}

pub fn verify_signed_rule_bundle(input: &Value, public_key_pem: &str) -> RuleBundleVerification {
    let Some(record) = input.as_object() else {
        return failure("Rule bundle must be a JSON object");
    };
    let Some(signature_record) = record.get("signature").and_then(Value::as_object) else {
        return failure("Rule bundle is missing a signature object");
    };
    let algorithm = signature_record.get("algorithm").and_then(Value::as_str);
    if algorithm != Some("ed25519") {
        return failure(format!(
            "Unsupported signature algorithm: {}",
            js_string_for_error(signature_record.get("algorithm"))
        ));
    }
    let signature_value = match signature_record.get("value") {
        Some(Value::String(value)) if !value.trim().is_empty() => value.clone(),
        _ => return failure("Rule bundle signature value is missing"),
    };
    let validated = match validate_payload(input) {
        Ok(payload) => payload,
        Err(error) => return failure(error),
    };
    let verifying_key = match VerifyingKey::from_public_key_pem(public_key_pem) {
        Ok(key) => key,
        Err(error) => return failure(format!("Invalid Ed25519 public key: {error}")),
    };
    let signature_bytes = decode_base64_lenient(&signature_value);
    if signature_bytes.len() != 64 {
        return failure(
            "Signature verification failed (bundle was modified or signed by another key)",
        );
    }
    let Ok(signature) = Signature::from_slice(&signature_bytes) else {
        return failure(
            "Signature verification failed (bundle was modified or signed by another key)",
        );
    };
    let message = canonical_rule_bundle_payload(&validated);
    if verifying_key.verify(&message, &signature).is_err() {
        return failure(
            "Signature verification failed (bundle was modified or signed by another key)",
        );
    }
    let key_id = signature_record
        .get("keyId")
        .and_then(Value::as_str)
        .map(|value| value.to_string());
    let bundle = SignedRuleBundle {
        schema_version: validated.schema_version,
        id: validated.id,
        version: validated.version,
        issued_at: validated.issued_at,
        rules: validated.rules,
        signature: RuleBundleSignature {
            algorithm: "ed25519".to_string(),
            value: signature_value,
            key_id,
        },
    };
    RuleBundleVerification {
        valid: true,
        error: None,
        rule_count: bundle.rules.len(),
        bundle: Some(bundle),
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct InstalledRuleBundle {
    pub path: PathBuf,
    pub rule_count: usize,
    pub bundle: SignedRuleBundle,
}

pub fn install_signed_rule_bundle(
    input: &Value,
    public_key_pem: &str,
    output_dir: &Path,
) -> Result<InstalledRuleBundle> {
    let verification = verify_signed_rule_bundle(input, public_key_pem);
    let bundle = match (verification.valid, verification.bundle) {
        (true, Some(bundle)) => bundle,
        _ => {
            return Err(Error::new(format!(
                "Signed rule bundle rejected: {}",
                verification
                    .error
                    .unwrap_or_else(|| "invalid bundle".to_string())
            )));
        }
    };
    fs::create_dir_all(output_dir).map_err(|error| {
        Error::new(format!(
            "Could not create rule bundle directory {}: {error}",
            output_dir.display()
        ))
    })?;
    let target = output_dir.join(format!("{}.yaml", bundle.id));
    let mut wrapper = Map::new();
    wrapper.insert("rules".to_string(), Value::Array(bundle.rules.clone()));
    let yaml = serde_yaml::to_string(&Value::Object(wrapper))
        .map_err(|error| Error::new(format!("Could not serialize rule bundle: {error}")))?;
    let header = format!(
        "# Verified Airlock rule bundle: {}@{} ({})\n",
        bundle.id, bundle.version, bundle.issued_at
    );
    fs::write(&target, format!("{header}{yaml}")).map_err(|error| {
        Error::new(format!(
            "Could not write rule bundle {}: {error}",
            target.display()
        ))
    })?;
    Ok(InstalledRuleBundle {
        path: target,
        rule_count: bundle.rules.len(),
        bundle,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stable_json_sorts_keys_recursively() {
        let value = serde_json::json!({
            "b": [{"z": 1, "a": "x"}],
            "a": true
        });
        assert_eq!(stable_json(&value), r#"{"a":true,"b":[{"a":"x","z":1}]}"#);
    }

    #[test]
    fn canonical_payload_matches_typescript_key_order() {
        let payload = RuleBundlePayload {
            schema_version: 1,
            id: "community-rules".to_string(),
            version: "2026.12.20".to_string(),
            issued_at: "2026-12-20T00:00:00Z".to_string(),
            rules: vec![serde_json::json!({
                "title": "T",
                "id": "AIR-TEST-001",
                "severity": "high",
                "pattern": "x"
            })],
        };
        let canonical = String::from_utf8(canonical_rule_bundle_payload(&payload)).expect("utf8");
        assert_eq!(
            canonical,
            r#"{"id":"community-rules","issuedAt":"2026-12-20T00:00:00Z","rules":[{"id":"AIR-TEST-001","pattern":"x","severity":"high","title":"T"}],"schemaVersion":1,"version":"2026.12.20"}"#
        );
    }
}

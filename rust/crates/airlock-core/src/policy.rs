use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use yaml_serde as serde_yaml;

use crate::error::{Error, Result};
use crate::paths::resolve_lexical;
use crate::sbom::sha256_hex;
use crate::scan_repo::js_value_to_string;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PolicyProfile {
    Untrusted,
    Trusted,
}

impl PolicyProfile {
    pub fn as_str(self) -> &'static str {
        match self {
            PolicyProfile::Untrusted => "untrusted",
            PolicyProfile::Trusted => "trusted",
        }
    }

    fn parse(value: &Value) -> Option<Self> {
        match value {
            Value::String(text) if text == "untrusted" => Some(PolicyProfile::Untrusted),
            Value::String(text) if text == "trusted" => Some(PolicyProfile::Trusted),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PolicyRuntime {
    Auto,
    Docker,
    Podman,
}

impl PolicyRuntime {
    pub fn as_str(self) -> &'static str {
        match self {
            PolicyRuntime::Auto => "auto",
            PolicyRuntime::Docker => "docker",
            PolicyRuntime::Podman => "podman",
        }
    }

    fn parse(value: &Value) -> Option<Self> {
        match value {
            Value::String(text) if text == "auto" => Some(PolicyRuntime::Auto),
            Value::String(text) if text == "docker" => Some(PolicyRuntime::Docker),
            Value::String(text) if text == "podman" => Some(PolicyRuntime::Podman),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NetworkMode {
    None,
    Allowlist,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyNetwork {
    pub mode: NetworkMode,
    pub allow_domains: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyGit {
    pub allow_push: bool,
    pub allow_remotes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyEnv {
    pub passthrough: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyLimits {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpus: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pids_limit: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AirlockRunPolicy {
    pub version: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile: Option<PolicyProfile>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proxy_image: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub runtime: Option<PolicyRuntime>,
    pub network: PolicyNetwork,
    pub git: PolicyGit,
    pub env: PolicyEnv,
    pub limits: PolicyLimits,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trusted_baseline: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LoadedRunPolicy {
    pub policy: AirlockRunPolicy,
    pub path: String,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RunPolicyInputs {
    pub profile: String,
    pub runtime: String,
    pub image: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trusted_baseline: Option<String>,
    pub allow_push: bool,
    pub allow_remote: Vec<String>,
    pub allow_domain: Vec<String>,
    pub proxy_image: String,
    pub env: Vec<String>,
    pub memory: String,
    pub cpus: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pids_limit: Option<u64>,
}

fn as_object<'a>(value: &'a Value, label: &str) -> Result<&'a Map<String, Value>> {
    value
        .as_object()
        .ok_or_else(|| Error::new(format!("{label}: policy must be a YAML mapping")))
}

fn reject_unknown_keys(record: &Map<String, Value>, allowed: &[&str], label: &str) -> Result<()> {
    let known: HashSet<&str> = allowed.iter().copied().collect();
    for key in record.keys() {
        if !known.contains(key.as_str()) {
            return Err(Error::new(format!("{label}: unknown key \"{key}\"")));
        }
    }
    Ok(())
}

fn non_empty_string(value: &Value, label: &str) -> Result<String> {
    let Some(text) = value.as_str() else {
        return Err(Error::new(format!("{label} must be a non-empty string")));
    };
    if text.trim().is_empty() {
        return Err(Error::new(format!("{label} must be a non-empty string")));
    }
    Ok(text.trim().to_string())
}

fn string_list(value: Option<&Value>, label: &str) -> Result<Vec<String>> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    let Some(items) = value.as_array() else {
        return Err(Error::new(format!("{label} must be a list of strings")));
    };
    let mut output = Vec::with_capacity(items.len());
    for (index, entry) in items.iter().enumerate() {
        let Some(text) = entry.as_str() else {
            return Err(Error::new(format!(
                "{label}[{index}] must be a non-empty string"
            )));
        };
        if text.trim().is_empty() {
            return Err(Error::new(format!(
                "{label}[{index}] must be a non-empty string"
            )));
        }
        output.push(text.trim().to_string());
    }
    Ok(output)
}

static DOMAIN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:\*\.)?[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?(?::\d{1,5})?$").expect("domain regex")
});

pub fn validate_allowed_domains(domains: &[String]) -> Result<Vec<String>> {
    let mut normalized = Vec::new();
    let mut seen = HashSet::new();
    for raw in domains {
        let value = raw.trim().to_ascii_lowercase();
        if value.is_empty() {
            continue;
        }
        if value.contains(',') || value.chars().any(char::is_whitespace) {
            return Err(Error::new(format!(
                "Invalid --allow-domain entry: \"{raw}\""
            )));
        }
        if !DOMAIN_RE.is_match(&value) {
            return Err(Error::new(format!(
                "Invalid --allow-domain entry \"{raw}\". Use a hostname like api.example.com, a wildcard like *.example.com, or host:port."
            )));
        }
        if value == "localhost" || value.starts_with("localhost:") || value.contains("..") {
            return Err(Error::new(format!(
                "Blocked --allow-domain entry: \"{raw}\""
            )));
        }
        if let Some(port_index) = value.rfind(':') {
            let port_part = &value[port_index + 1..];
            let Ok(port_number) = port_part.parse::<u64>() else {
                return Err(Error::new(format!(
                    "Invalid port in --allow-domain entry: \"{raw}\""
                )));
            };
            if !(1..=65_535).contains(&port_number) {
                return Err(Error::new(format!(
                    "Invalid port in --allow-domain entry: \"{raw}\""
                )));
            }
        }
        if seen.insert(value.clone()) {
            normalized.push(value);
        }
    }
    Ok(normalized)
}

pub fn validate_allowed_remotes(remotes: &[String]) -> Result<Vec<String>> {
    let mut normalized = Vec::new();
    let mut seen = HashSet::new();
    for raw in remotes {
        let value = raw.trim();
        if value.is_empty() {
            continue;
        }
        if value.contains(',') {
            return Err(Error::new(
                "Allowed git remote prefixes must not contain commas.",
            ));
        }
        if !(value.starts_with("http://")
            || value.starts_with("https://")
            || value.starts_with("ssh://")
            || value.starts_with("git@"))
        {
            return Err(Error::new(format!(
                "Allowed git remote prefix \"{value}\" must start with http://, https://, ssh:// or git@."
            )));
        }
        if seen.insert(value.to_string()) {
            normalized.push(value.to_string());
        }
    }
    Ok(normalized)
}

fn parse_network(value: Option<&Value>) -> Result<PolicyNetwork> {
    let Some(value) = value else {
        return Ok(PolicyNetwork {
            mode: NetworkMode::None,
            allow_domains: Vec::new(),
        });
    };
    let record = as_object(value, "policy.network")?;
    reject_unknown_keys(record, &["mode", "allowDomains"], "policy.network")?;
    let raw_domains = string_list(record.get("allowDomains"), "policy.network.allowDomains")?;
    let inferred_mode = if raw_domains.is_empty() {
        NetworkMode::None
    } else {
        NetworkMode::Allowlist
    };
    let mode = match record.get("mode") {
        None => inferred_mode,
        Some(value) => match value {
            Value::String(text) if text == "none" => NetworkMode::None,
            Value::String(text) if text == "allowlist" => NetworkMode::Allowlist,
            other => {
                return Err(Error::new(format!(
                    "policy.network.mode: expected \"none\" or \"allowlist\", got {}. Unsafe open-network modes are not allowed in policy files.",
                    serde_json::to_string(other).unwrap_or_default()
                )));
            }
        },
    };
    if mode == NetworkMode::None && !raw_domains.is_empty() {
        return Err(Error::new(
            "policy.network.mode \"none\" cannot be combined with allowDomains",
        ));
    }
    if mode == NetworkMode::Allowlist && raw_domains.is_empty() {
        return Err(Error::new(
            "policy.network.mode \"allowlist\" requires at least one allowDomains entry",
        ));
    }
    Ok(PolicyNetwork {
        mode,
        allow_domains: validate_allowed_domains(&raw_domains)?,
    })
}

fn parse_git(value: Option<&Value>) -> Result<PolicyGit> {
    let Some(value) = value else {
        return Ok(PolicyGit {
            allow_push: false,
            allow_remotes: Vec::new(),
        });
    };
    let record = as_object(value, "policy.git")?;
    reject_unknown_keys(record, &["allowPush", "allowRemotes"], "policy.git")?;
    if let Some(allow_push) = record.get("allowPush") {
        if !allow_push.is_boolean() {
            return Err(Error::new("policy.git.allowPush must be a boolean"));
        }
    }
    let allow_push = record.get("allowPush") == Some(&Value::Bool(true));
    let allow_remotes = validate_allowed_remotes(&string_list(
        record.get("allowRemotes"),
        "policy.git.allowRemotes",
    )?)?;
    if allow_push && allow_remotes.is_empty() {
        return Err(Error::new(
            "policy.git.allowPush requires at least one allowRemotes entry",
        ));
    }
    Ok(PolicyGit {
        allow_push,
        allow_remotes,
    })
}

static ENV_NAME_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z_][A-Za-z0-9_]*$").expect("env name regex"));

fn parse_env(value: Option<&Value>) -> Result<PolicyEnv> {
    let Some(value) = value else {
        return Ok(PolicyEnv {
            passthrough: Vec::new(),
        });
    };
    let record = as_object(value, "policy.env")?;
    reject_unknown_keys(record, &["passthrough"], "policy.env")?;
    let names = string_list(record.get("passthrough"), "policy.env.passthrough")?;
    for (index, name) in names.iter().enumerate() {
        if !ENV_NAME_RE.is_match(name) {
            return Err(Error::new(format!(
                "policy.env.passthrough[{index}] is not a valid environment variable name"
            )));
        }
    }
    let mut seen = HashSet::new();
    let passthrough = names
        .into_iter()
        .filter(|name| seen.insert(name.clone()))
        .collect();
    Ok(PolicyEnv { passthrough })
}

static MEMORY_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^\d+(?:\.\d+)?[bkmg]?$").expect("memory regex"));
static CPUS_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\d+(?:\.\d+)?$").expect("cpus regex"));

fn js_number_string(number: &serde_json::Number) -> String {
    if let Some(integer) = number.as_i64() {
        return integer.to_string();
    }
    if let Some(integer) = number.as_u64() {
        return integer.to_string();
    }
    match number.as_f64() {
        Some(float) if float.is_finite() && float.fract() == 0.0 => {
            format!("{}", float as i64)
        }
        Some(float) => float.to_string(),
        None => number.to_string(),
    }
}

fn parse_limits(value: Option<&Value>) -> Result<PolicyLimits> {
    let Some(value) = value else {
        return Ok(PolicyLimits::default());
    };
    let record = as_object(value, "policy.limits")?;
    reject_unknown_keys(record, &["memory", "cpus", "pidsLimit"], "policy.limits")?;
    let mut limits = PolicyLimits::default();
    if let Some(memory_value) = record.get("memory") {
        let memory = non_empty_string(memory_value, "policy.limits.memory")?;
        if !MEMORY_RE.is_match(&memory) || number_prefix(&memory) <= 0.0 {
            return Err(Error::new(format!(
                "policy.limits.memory is invalid: \"{memory}\" (example: 2g)"
            )));
        }
        limits.memory = Some(memory);
    }
    if let Some(cpus_value) = record.get("cpus") {
        let raw_cpus = match cpus_value {
            Value::Number(number) => Value::String(js_number_string(number)),
            other => other.clone(),
        };
        let cpus = non_empty_string(&raw_cpus, "policy.limits.cpus")?;
        if !CPUS_RE.is_match(&cpus) || cpus.parse::<f64>().unwrap_or(0.0) <= 0.0 {
            return Err(Error::new(format!(
                "policy.limits.cpus is invalid: \"{cpus}\" (example: 2)"
            )));
        }
        limits.cpus = Some(cpus);
    }
    if let Some(pids_value) = record.get("pidsLimit") {
        let valid = match pids_value {
            Value::Number(number) => {
                if let Some(integer) = number.as_u64() {
                    integer > 0
                } else if let Some(float) = number.as_f64() {
                    float.is_finite() && float > 0.0 && float.fract() == 0.0
                } else {
                    false
                }
            }
            _ => false,
        };
        let pids_limit = if valid {
            pids_value.as_u64().or_else(|| {
                pids_value
                    .as_f64()
                    .filter(|float| float.is_finite() && *float > 0.0 && float.fract() == 0.0)
                    .map(|float| float as u64)
            })
        } else {
            None
        };
        let Some(pids_limit) = pids_limit else {
            return Err(Error::new(
                "policy.limits.pidsLimit must be a positive integer",
            ));
        };
        limits.pids_limit = Some(pids_limit);
    }
    Ok(limits)
}

fn number_prefix(value: &str) -> f64 {
    let bytes = value.as_bytes();
    let mut end = 0usize;
    let mut seen_dot = false;
    while end < bytes.len() {
        let byte = bytes[end];
        if byte.is_ascii_digit() {
            end += 1;
        } else if byte == b'.' && !seen_dot {
            seen_dot = true;
            end += 1;
        } else {
            break;
        }
    }
    value[..end].parse::<f64>().unwrap_or(0.0)
}

pub fn parse_policy_object(
    raw: &Value,
    source_label: &str,
    base_dir: Option<&str>,
) -> Result<AirlockRunPolicy> {
    let record = as_object(raw, source_label)?;
    reject_unknown_keys(
        record,
        &[
            "version",
            "profile",
            "image",
            "proxyImage",
            "runtime",
            "network",
            "git",
            "env",
            "limits",
            "trustedBaseline",
        ],
        source_label,
    )?;
    if let Some(version) = record.get("version") {
        let is_one = version.as_f64().is_some_and(|number| number == 1.0);
        if !is_one {
            return Err(Error::new(format!(
                "{source_label}: unsupported policy version {} (expected 1)",
                js_value_to_string(version)
            )));
        }
    }
    let profile = match record.get("profile") {
        None => None,
        Some(value) => match PolicyProfile::parse(value) {
            Some(profile) => Some(profile),
            None => {
                return Err(Error::new(format!(
                    "{source_label}: policy.profile must be \"untrusted\" or \"trusted\""
                )));
            }
        },
    };
    let runtime = match record.get("runtime") {
        None => None,
        Some(value) => match PolicyRuntime::parse(value) {
            Some(runtime) => Some(runtime),
            None => {
                return Err(Error::new(format!(
                    "{source_label}: policy.runtime must be \"auto\", \"docker\" or \"podman\""
                )));
            }
        },
    };
    let parse_image = |key: &str| -> Result<Option<String>> {
        let Some(value) = record.get(key) else {
            return Ok(None);
        };
        let image = non_empty_string(value, &format!("{source_label}: policy.{key}"))?;
        if image.chars().any(char::is_whitespace) {
            return Err(Error::new(format!(
                "{source_label}: policy.{key} must not contain whitespace"
            )));
        }
        Ok(Some(image))
    };
    let image = parse_image("image")?;
    let proxy_image = parse_image("proxyImage")?;
    let trusted_baseline = match record.get("trustedBaseline") {
        None => None,
        Some(value) => {
            let baseline =
                non_empty_string(value, &format!("{source_label}: policy.trustedBaseline"))?;
            let resolved = match base_dir {
                Some(base_dir) => resolve_lexical(&Path::new(base_dir).join(baseline))
                    .to_string_lossy()
                    .into_owned(),
                None => baseline,
            };
            Some(resolved)
        }
    };
    let network = parse_network(record.get("network"))?;
    let git = parse_git(record.get("git"))?;
    let env = parse_env(record.get("env"))?;
    let limits = parse_limits(record.get("limits"))?;
    Ok(AirlockRunPolicy {
        version: 1,
        profile,
        image,
        proxy_image,
        runtime,
        network,
        git,
        env,
        limits,
        trusted_baseline,
    })
}

pub fn load_policy(policy_path: &Path) -> Result<LoadedRunPolicy> {
    let absolute_path: PathBuf = resolve_lexical(policy_path);
    let raw = fs::read_to_string(&absolute_path).map_err(|error| {
        Error::new(format!(
            "Could not read policy {}: {error}",
            policy_path.display()
        ))
    })?;
    let parsed: Value = serde_yaml::from_str(&raw).map_err(|error| {
        Error::new(format!(
            "Failed to parse policy {}: {error}",
            policy_path.display()
        ))
    })?;
    let base_dir = absolute_path
        .parent()
        .map(|parent| parent.to_string_lossy().into_owned());
    let policy = parse_policy_object(&parsed, &policy_path.to_string_lossy(), base_dir.as_deref())?;
    Ok(LoadedRunPolicy {
        sha256: sha256_hex(raw.as_bytes()),
        path: absolute_path.to_string_lossy().into_owned(),
        policy,
    })
}

/// Applies policy defaults to CLI values. Explicitly provided CLI flags always
/// win; flags left at their defaults inherit the policy value.
pub fn apply_policy_to_run_options(
    policy: Option<&AirlockRunPolicy>,
    cli: &RunPolicyInputs,
    is_explicit: impl Fn(&str) -> bool,
) -> RunPolicyInputs {
    let Some(policy) = policy else {
        return cli.clone();
    };
    let pick_optional = |key: &str, cli_value: Option<&String>, policy_value: Option<&String>| {
        if is_explicit(key) {
            cli_value.cloned()
        } else {
            policy_value.cloned().or_else(|| cli_value.cloned())
        }
    };
    let profile = if is_explicit("profile") {
        cli.profile.clone()
    } else {
        policy
            .profile
            .map(|value| value.as_str().to_string())
            .unwrap_or_else(|| cli.profile.clone())
    };
    let runtime = if is_explicit("runtime") {
        cli.runtime.clone()
    } else {
        policy
            .runtime
            .map(|value| value.as_str().to_string())
            .unwrap_or_else(|| cli.runtime.clone())
    };
    let image = if is_explicit("image") {
        cli.image.clone()
    } else {
        policy.image.clone().unwrap_or_else(|| cli.image.clone())
    };
    let proxy_image = if is_explicit("proxyImage") {
        cli.proxy_image.clone()
    } else {
        policy
            .proxy_image
            .clone()
            .unwrap_or_else(|| cli.proxy_image.clone())
    };
    let trusted_baseline = pick_optional(
        "trustedBaseline",
        cli.trusted_baseline.as_ref(),
        policy.trusted_baseline.as_ref(),
    );
    let allow_push = if is_explicit("allowPush") {
        cli.allow_push
    } else {
        policy.git.allow_push
    };
    let allow_remote = if is_explicit("allowRemote") {
        cli.allow_remote.clone()
    } else {
        policy.git.allow_remotes.clone()
    };
    let allow_domain = if is_explicit("allowDomain") {
        cli.allow_domain.clone()
    } else {
        policy.network.allow_domains.clone()
    };
    let env = if is_explicit("env") {
        cli.env.clone()
    } else {
        policy.env.passthrough.clone()
    };
    let memory = if is_explicit("memory") {
        cli.memory.clone()
    } else {
        policy
            .limits
            .memory
            .clone()
            .unwrap_or_else(|| cli.memory.clone())
    };
    let cpus = if is_explicit("cpus") {
        cli.cpus.clone()
    } else {
        policy
            .limits
            .cpus
            .clone()
            .unwrap_or_else(|| cli.cpus.clone())
    };
    let pids_limit = if is_explicit("pidsLimit") {
        cli.pids_limit
    } else {
        policy.limits.pids_limit.or(cli.pids_limit)
    };
    RunPolicyInputs {
        profile,
        runtime,
        image,
        trusted_baseline,
        allow_push,
        allow_remote,
        allow_domain,
        proxy_image,
        env,
        memory,
        cpus,
        pids_limit,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_allowed_domains_and_remotes() {
        assert_eq!(
            validate_allowed_domains(&[
                "Registry.NPMJS.org".to_string(),
                "registry.npmjs.org".to_string(),
                "*.example.com:8443".to_string(),
            ])
            .expect("domains"),
            vec!["registry.npmjs.org", "*.example.com:8443"]
        );
        assert!(validate_allowed_domains(&["localhost".to_string()]).is_err());
        assert!(validate_allowed_domains(&["api.example.com:99999".to_string()]).is_err());
        assert_eq!(
            validate_allowed_remotes(&[
                "https://github.com/org/repo.git".to_string(),
                "https://github.com/org/repo.git".to_string(),
            ])
            .expect("remotes"),
            vec!["https://github.com/org/repo.git"]
        );
        assert!(validate_allowed_remotes(&["not-a-url".to_string()]).is_err());
    }
}

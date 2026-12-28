use std::fs;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::config::AirlockConfig;
use crate::error::Result;
use crate::paths::resolve_lexical;
use crate::rules::CompiledRule;
use crate::scan_repo::{scan_repo, ScanRepoOptions};
use crate::text_utils::truncate_chars;
use crate::types::{Finding, Risk, Severity, SeverityCounts};

pub struct IncidentScanOptions<'a> {
    pub repo_path: Option<PathBuf>,
    pub home_path: Option<PathBuf>,
    pub rules: &'a [CompiledRule],
    pub config: Option<&'a AirlockConfig>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IncidentScanResult {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub repo_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub home_path: Option<String>,
    pub risk: Risk,
    pub counts: SeverityCounts,
    pub findings: Vec<Finding>,
    pub token_revocation_warning: String,
    pub runbook: Vec<String>,
}

const HOST_MARKERS: &[&str] = &[
    ".cheopis",
    ".cache/cheopis",
    ".config/cheopis",
    ".github/setup.js",
];

static KNOWN_BAD_REMOTE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:gitcopies\.com|abra-cadabra(?:\[\.\]|\.)(?:cfd|sbs))")
        .expect("known bad remote regex")
});

pub const INCIDENT_TOKEN_WARNING: &str =
    "Do not revoke tokens or credentials before inspecting the host for revocation-triggered wipe payloads (AI Hulud and similar worms may delete or overwrite data when tokens are revoked). Isolate first, preserve evidence, then rotate from a clean device.";

pub const INCIDENT_RUNBOOK: &[&str] = &[
    "Isolate the affected machine/repository from the network without deleting files or revoking tokens yet.",
    "Inspect for destructive or revocation-triggered wipe payloads (for example DontRevokeOrItGoesBoom markers, dangerous home-directory deletes) and back up or snapshot evidence first.",
    "Review recovery shell profiles, agent configs, hooks/tasks/rules, GitHub workflows/actions, git remotes and recent commits for unexpected changes.",
    "After the wipe/destructive payload is ruled out or neutralized, revoke and rotate tokens, passwords, SSH keys, npm/cloud credentials and active sessions from a separate clean device.",
    "Remove injected hooks, workflows, actions, remotes and loader scripts; restore trusted agent configuration and update approved SBOM baselines.",
    "Check GitHub/cloud audit logs for exfiltration repositories or pushes, monitor for follow-up activity, and re-scan after cleanup.",
    "If a credential stealer executed, consider restoring the host from a clean image before reconnecting it to trusted services.",
];

fn scan_host_markers(home_path: &Path, findings: &mut Vec<Finding>) {
    let resolved_home = resolve_lexical(home_path);
    for relative in HOST_MARKERS {
        let marker = resolved_home.join(relative);
        if fs::metadata(&marker).is_err() {
            continue;
        }
        let mut metadata = Map::new();
        metadata.insert("scope".to_string(), Value::String("home".to_string()));
        metadata.insert("marker".to_string(), Value::String((*relative).to_string()));
        findings.push(
            Finding::new(
                "AIR-INCIDENT-HOST-001",
                Severity::Critical,
                "Host AI Hulud-style runtime marker found",
                format!(
                    "Host marker \"{relative}\" exists under the scanned home directory. AI Hulud and similar malware keep loader/cache markers outside repositories."
                ),
                "incident",
            )
            .with_file(*relative)
            .with_evidence(format!("{relative} exists in scanned home"))
            .with_remediation(
                "Isolate the host, inspect the marker contents without executing them, check for wipe payloads before revoking tokens, and follow the incident runbook.",
            )
            .with_metadata(metadata),
        );
    }
}

fn scan_git_remotes(repo_path: &Path, findings: &mut Vec<Finding>) {
    let config_path = resolve_lexical(repo_path).join(".git").join("config");
    let Ok(bytes) = fs::read(&config_path) else {
        return;
    };
    let content = String::from_utf8_lossy(&bytes);
    for (index, line) in content
        .split('\n')
        .map(|line| line.strip_suffix('\r').unwrap_or(line))
        .enumerate()
    {
        let Some(found) = KNOWN_BAD_REMOTE.find(line) else {
            continue;
        };
        let mut metadata = Map::new();
        metadata.insert(
            "remote".to_string(),
            Value::String(found.as_str().to_string()),
        );
        let mut finding = Finding::new(
            "AIR-INCIDENT-REMOTE-001",
            Severity::Critical,
            "Known malicious git remote configured",
            "The repository .git/config contains a remote associated with known exfiltration campaigns (Unit 42 backup domain or AI Hulud C2).",
            "incident",
        )
        .with_file(".git/config")
        .with_evidence(truncate_chars(line.trim(), 160))
        .with_remediation(
            "Do not push to or contact this remote. Remove the remote entry after preserving evidence and check recent pushes/credentials.",
        )
        .with_metadata(metadata);
        finding.line = Some(u32::try_from(index + 1).unwrap_or(u32::MAX));
        findings.push(finding);
    }
}

fn count_findings(findings: &[Finding]) -> (Risk, SeverityCounts) {
    let mut counts = SeverityCounts::default();
    let mut risk: Option<Severity> = None;
    for finding in findings {
        counts.increment(finding.severity);
        risk = Some(match risk {
            Some(current) if current >= finding.severity => current,
            _ => finding.severity,
        });
    }
    (Risk::from_severity(risk), counts)
}

pub fn scan_incident(options: &IncidentScanOptions<'_>) -> Result<IncidentScanResult> {
    let mut findings: Vec<Finding> = Vec::new();

    if let Some(repo_path) = options.repo_path.as_deref() {
        let mut scan_options = ScanRepoOptions::new(options.rules);
        scan_options.config = options.config;
        let repo_scan = scan_repo(repo_path, &scan_options)?;
        findings.extend(repo_scan.findings);
        scan_git_remotes(repo_path, &mut findings);
    }
    if let Some(home_path) = options.home_path.as_deref() {
        let mut scan_options = ScanRepoOptions::new(options.rules);
        scan_options.config = options.config;
        let home_scan = scan_repo(home_path, &scan_options)?;
        findings.extend(home_scan.findings);
        scan_host_markers(home_path, &mut findings);
    }

    let (risk, counts) = count_findings(&findings);
    Ok(IncidentScanResult {
        repo_path: options
            .repo_path
            .as_deref()
            .map(|path| resolve_lexical(path).to_string_lossy().into_owned()),
        home_path: options
            .home_path
            .as_deref()
            .map(|path| resolve_lexical(path).to_string_lossy().into_owned()),
        risk,
        counts,
        findings,
        token_revocation_warning: INCIDENT_TOKEN_WARNING.to_string(),
        runbook: INCIDENT_RUNBOOK
            .iter()
            .map(|step| (*step).to_string())
            .collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_warning_and_runbook_are_safe() {
        assert!(INCIDENT_TOKEN_WARNING.contains("before inspecting the host"));
        assert!(INCIDENT_TOKEN_WARNING.contains("wipe payloads"));
        assert!(INCIDENT_RUNBOOK
            .iter()
            .any(|step| step.contains("revoke and rotate tokens")));
        assert!(INCIDENT_RUNBOOK
            .iter()
            .any(|step| step.contains("wipe payload")));
    }
}

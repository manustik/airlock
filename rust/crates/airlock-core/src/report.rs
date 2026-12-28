use std::collections::HashSet;
use std::sync::LazyLock;

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::sbom::{now_iso8601, sha256_hex, TOOL_NAME, TOOL_VERSION};
use crate::types::{AttachmentInfo, Finding, Risk, Severity, TargetKind};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputFormat {
    Text,
    Json,
    Sarif,
    Markdown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailThreshold {
    Never,
    AtLeast(Severity),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReportTool {
    pub name: String,
    pub version: String,
}

impl Default for ReportTool {
    fn default() -> Self {
        Self {
            name: TOOL_NAME.to_string(),
            version: TOOL_VERSION.to_string(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanTarget {
    pub kind: TargetKind,
    pub value: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub final_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

impl Default for ScanTarget {
    fn default() -> Self {
        Self {
            kind: TargetKind::Repo,
            value: String::new(),
            final_url: None,
            content_type: None,
            sha256: None,
        }
    }
}

impl ScanTarget {
    pub fn new(kind: TargetKind, value: impl Into<String>) -> Self {
        Self {
            kind,
            value: value.into(),
            final_url: None,
            content_type: None,
            sha256: None,
        }
    }

    pub fn with_final_url(mut self, final_url: impl Into<String>) -> Self {
        self.final_url = Some(final_url.into());
        self
    }

    pub fn with_content_type(mut self, content_type: impl Into<String>) -> Self {
        self.content_type = Some(content_type.into());
        self
    }

    pub fn with_sha256(mut self, sha256: impl Into<String>) -> Self {
        self.sha256 = Some(sha256.into());
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanStats {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scanned_files: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent_files: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attachments: Option<Vec<AttachmentInfo>>,
}

/// Severity counts using the report JSON key order from the TypeScript CLI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ReportCounts {
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    pub info: usize,
}

impl ReportCounts {
    pub fn increment(&mut self, severity: Severity) {
        match severity {
            Severity::Critical => self.critical += 1,
            Severity::High => self.high += 1,
            Severity::Medium => self.medium += 1,
            Severity::Low => self.low += 1,
            Severity::Info => self.info += 1,
        }
    }

    pub fn get(&self, severity: Severity) -> usize {
        match severity {
            Severity::Critical => self.critical,
            Severity::High => self.high,
            Severity::Medium => self.medium,
            Severity::Low => self.low,
            Severity::Info => self.info,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanReport {
    pub schema_version: String,
    pub tool: ReportTool,
    pub target: ScanTarget,
    pub scanned_at: String,
    pub risk: Risk,
    pub counts: ReportCounts,
    pub findings: Vec<Finding>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stats: Option<ScanStats>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub warnings: Option<Vec<String>>,
}

pub fn max_severity(findings: &[Finding]) -> Risk {
    let best = findings.iter().map(|finding| finding.severity).max();
    Risk::from_severity(best)
}

pub fn count_by_severity(findings: &[Finding]) -> ReportCounts {
    let mut counts = ReportCounts::default();
    for finding in findings {
        counts.increment(finding.severity);
    }
    counts
}

pub fn sort_findings(findings: &[Finding]) -> Vec<Finding> {
    let mut sorted = findings.to_vec();
    sorted.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| {
                a.file
                    .as_deref()
                    .unwrap_or("")
                    .cmp(b.file.as_deref().unwrap_or(""))
            })
            .then_with(|| a.line.unwrap_or(0).cmp(&b.line.unwrap_or(0)))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
    });
    sorted
}

pub fn dedupe_findings(findings: &[Finding]) -> Vec<Finding> {
    let mut seen = HashSet::new();
    let mut result = Vec::new();
    for finding in findings {
        let key = [
            finding.rule_id.clone(),
            finding.severity.as_str().to_string(),
            finding.file.clone().unwrap_or_default(),
            finding
                .line
                .map(|line| line.to_string())
                .unwrap_or_default(),
            finding
                .column
                .map(|column| column.to_string())
                .unwrap_or_default(),
            finding.message.clone(),
            finding.evidence.clone().unwrap_or_default(),
        ]
        .join("\0");
        if seen.insert(key) {
            result.push(finding.clone());
        }
    }
    result
}

#[derive(Debug, Clone, Default)]
pub struct CreateReportOptions {
    pub target: ScanTarget,
    pub content: Option<String>,
    pub stats: Option<ScanStats>,
    pub warnings: Option<Vec<String>>,
    pub findings: Vec<Finding>,
}

pub fn create_report(options: CreateReportOptions) -> ScanReport {
    let findings = sort_findings(&dedupe_findings(&options.findings));
    let risk = max_severity(&findings);
    let counts = count_by_severity(&findings);
    ScanReport {
        schema_version: "1".to_string(),
        tool: ReportTool::default(),
        target: options.target,
        scanned_at: now_iso8601(),
        risk,
        counts,
        findings,
        content: options.content,
        stats: options.stats,
        warnings: options.warnings.filter(|warnings| !warnings.is_empty()),
    }
}

pub fn create_text_report(
    kind: TargetKind,
    value: impl Into<String>,
    findings: Vec<Finding>,
) -> ScanReport {
    create_report(CreateReportOptions {
        target: ScanTarget::new(kind, value),
        findings,
        ..Default::default()
    })
}

pub fn meets_threshold(findings: &[Finding], threshold: FailThreshold) -> bool {
    let FailThreshold::AtLeast(threshold) = threshold else {
        return false;
    };
    findings.iter().any(|finding| finding.severity >= threshold)
}

const SEVERITIES_DISPLAY: [Severity; 5] = [
    Severity::Critical,
    Severity::High,
    Severity::Medium,
    Severity::Low,
    Severity::Info,
];

fn summary_counts(report: &ScanReport) -> String {
    SEVERITIES_DISPLAY
        .iter()
        .filter(|severity| report.counts.get(**severity) > 0)
        .map(|severity| format!("{}={}", severity.as_str(), report.counts.get(*severity)))
        .collect::<Vec<_>>()
        .join(" ")
}

pub fn format_human_report(report: &ScanReport) -> String {
    let mut lines: Vec<String> = Vec::new();
    lines.push(format!(
        "airlock {} \u{2014} {}: {}",
        report.tool.version,
        report.target.kind.as_str(),
        report.target.value
    ));
    if let Some(final_url) = &report.target.final_url {
        if final_url != &report.target.value {
            lines.push(format!("Final URL: {final_url}"));
        }
    }
    if let Some(stats) = &report.stats {
        if let Some(scanned_files) = stats.scanned_files {
            let extra = stats
                .agent_files
                .as_ref()
                .filter(|files| !files.is_empty())
                .map(|files| format!(" \u{00b7} Agent/config files: {}", files.len()))
                .unwrap_or_default();
            lines.push(format!("Scanned files: {scanned_files}{extra}"));
        }
    }
    let risk_label = match report.risk {
        Risk::None => "none".to_string(),
        other => other.as_str().to_uppercase(),
    };
    let counts_suffix = if report.findings.is_empty() {
        String::new()
    } else {
        format!(" ({})", summary_counts(report))
    };
    lines.push(format!(
        "Risk: {risk_label} \u{00b7} Findings: {}{counts_suffix}",
        report.findings.len()
    ));

    if report.findings.is_empty() {
        lines.push("No findings.".to_string());
    } else {
        lines.push(String::new());
        for finding in &report.findings {
            let location = finding
                .file
                .as_ref()
                .map(|file| {
                    let mut location = file.clone();
                    if let Some(line) = finding.line {
                        location.push_str(&format!(":{line}"));
                        if let Some(column) = finding.column {
                            location.push_str(&format!(":{column}"));
                        }
                    }
                    location
                })
                .unwrap_or_default();
            lines.push(format!(
                "[{}] {} ({})",
                finding.severity.as_str().to_uppercase(),
                finding.title,
                finding.rule_id
            ));
            if !location.is_empty() {
                lines.push(format!("  Location: {location}"));
            }
            lines.push(format!("  {}", finding.message));
            if let Some(evidence) = &finding.evidence {
                lines.push(format!("  Evidence: {evidence}"));
            }
            if let Some(remediation) = &finding.remediation {
                lines.push(format!("  Fix: {remediation}"));
            }
            lines.push(String::new());
        }
    }

    if let Some(warnings) = &report.warnings {
        if !warnings.is_empty() {
            lines.push("Warnings:".to_string());
            for warning in warnings {
                lines.push(format!("  - {warning}"));
            }
        }
    }
    lines.join("\n").trim_end().to_string()
}

pub fn format_json_report(report: &ScanReport) -> String {
    format!(
        "{}\n",
        serde_json::to_string_pretty(report).unwrap_or_else(|_| "{}".to_string())
    )
}

pub fn format_markdown_report(report: &ScanReport) -> String {
    let mut lines: Vec<String> = Vec::new();
    lines.push(format!(
        "# Airlock report \u{2014} {}: `{}`",
        report.target.kind.as_str(),
        report.target.value
    ));
    lines.push(String::new());
    lines.push(format!("- **Risk:** {}", report.risk.as_str()));
    lines.push(format!("- **Findings:** {}", report.findings.len()));
    lines.push(format!("- **Tool:** airlock {}", report.tool.version));
    lines.push(String::new());
    if report.findings.is_empty() {
        lines.push("No findings.".to_string());
    } else {
        lines.push("| Severity | Rule | Title | Location |".to_string());
        lines.push("| --- | --- | --- | --- |".to_string());
        for finding in &report.findings {
            let location = finding
                .file
                .as_ref()
                .map(|file| {
                    file.clone()
                        + &finding
                            .line
                            .map(|line| format!(":{line}"))
                            .unwrap_or_default()
                })
                .unwrap_or_default();
            lines.push(format!(
                "| {} | {} | {} | {} |",
                finding.severity.as_str(),
                finding.rule_id,
                finding.title.replace('|', "\\|"),
                location
            ));
        }
        lines.push(String::new());
        for finding in &report.findings {
            lines.push(format!(
                "## [{}] {} ({})",
                finding.severity.as_str().to_uppercase(),
                finding.title,
                finding.rule_id
            ));
            lines.push(String::new());
            if let Some(file) = &finding.file {
                let location = file.clone()
                    + &finding
                        .line
                        .map(|line| format!(":{line}"))
                        .unwrap_or_default();
                lines.push(format!("**Location:** `{location}`"));
                lines.push(String::new());
            }
            lines.push(finding.message.clone());
            lines.push(String::new());
            if let Some(evidence) = &finding.evidence {
                lines.push(format!("**Evidence:** `{}`", evidence.replace('`', "'")));
                lines.push(String::new());
            }
            if let Some(remediation) = &finding.remediation {
                lines.push(format!("**Remediation:** {remediation}"));
                lines.push(String::new());
            }
        }
    }
    format!("{}\n", lines.join("\n").trim_end())
}

static SARIF_RULE_NAME_NON_ALNUM: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[^A-Za-z0-9]+").expect("sarif rule name regex"));

fn sarif_level(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical | Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Info | Severity::Low => "note",
    }
}

pub fn format_sarif_report(report: &ScanReport) -> String {
    let mut rule_order: Vec<String> = Vec::new();
    let mut rule_map: std::collections::HashMap<String, &Finding> =
        std::collections::HashMap::new();
    for finding in &report.findings {
        if !rule_map.contains_key(&finding.rule_id) {
            rule_order.push(finding.rule_id.clone());
            rule_map.insert(finding.rule_id.clone(), finding);
        }
    }
    let mut rules = Vec::new();
    for rule_id in rule_order {
        if let Some(finding) = rule_map.get(&rule_id) {
            let mut rule = Map::new();
            rule.insert("id".to_string(), Value::String(finding.rule_id.clone()));
            rule.insert(
                "name".to_string(),
                Value::String(
                    SARIF_RULE_NAME_NON_ALNUM
                        .replace_all(&finding.title, "_")
                        .into_owned(),
                ),
            );
            let mut short_description = Map::new();
            short_description.insert("text".to_string(), Value::String(finding.title.clone()));
            rule.insert(
                "shortDescription".to_string(),
                Value::Object(short_description),
            );
            let mut full_description = Map::new();
            full_description.insert("text".to_string(), Value::String(finding.message.clone()));
            rule.insert(
                "fullDescription".to_string(),
                Value::Object(full_description),
            );
            if let Some(remediation) = &finding.remediation {
                let mut help = Map::new();
                help.insert("text".to_string(), Value::String(remediation.clone()));
                help.insert("markdown".to_string(), Value::String(remediation.clone()));
                rule.insert("help".to_string(), Value::Object(help));
            }
            let mut properties = Map::new();
            properties.insert(
                "severity".to_string(),
                Value::String(finding.severity.as_str().to_string()),
            );
            properties.insert(
                "category".to_string(),
                Value::String(finding.category.clone()),
            );
            properties.insert(
                "tags".to_string(),
                Value::Array(vec![Value::String(finding.category.clone())]),
            );
            rule.insert("properties".to_string(), Value::Object(properties));
            rules.push(Value::Object(rule));
        }
    }

    let mut results = Vec::new();
    for finding in &report.findings {
        let fingerprint = sha256_hex(
            format!(
                "{}|{}|{}|{}|{}",
                finding.rule_id,
                finding.file.as_deref().unwrap_or(""),
                finding
                    .line
                    .map(|line| line.to_string())
                    .unwrap_or_default(),
                finding
                    .column
                    .map(|column| column.to_string())
                    .unwrap_or_default(),
                finding.title
            )
            .as_bytes(),
        );
        let fingerprint: String = fingerprint.chars().take(32).collect();
        let mut result = Map::new();
        result.insert("ruleId".to_string(), Value::String(finding.rule_id.clone()));
        result.insert(
            "level".to_string(),
            Value::String(sarif_level(finding.severity).to_string()),
        );
        let mut message = Map::new();
        message.insert(
            "text".to_string(),
            Value::String(format!("{}: {}", finding.title, finding.message)),
        );
        result.insert("message".to_string(), Value::Object(message));
        let mut fingerprints = Map::new();
        fingerprints.insert(
            "airlockFingerprint/v1".to_string(),
            Value::String(fingerprint),
        );
        result.insert(
            "partialFingerprints".to_string(),
            Value::Object(fingerprints),
        );
        let mut properties = Map::new();
        properties.insert(
            "severity".to_string(),
            Value::String(finding.severity.as_str().to_string()),
        );
        properties.insert(
            "category".to_string(),
            Value::String(finding.category.clone()),
        );
        if let Some(metadata) = &finding.metadata {
            for (key, value) in metadata {
                if !properties.contains_key(key) {
                    properties.insert(key.clone(), value.clone());
                }
            }
        }
        result.insert("properties".to_string(), Value::Object(properties));
        if let Some(file) = &finding.file {
            let mut artifact_location = Map::new();
            artifact_location.insert("uri".to_string(), Value::String(file.replace('\\', "/")));
            let mut region = Map::new();
            region.insert(
                "startLine".to_string(),
                Value::Number(finding.line.unwrap_or(1).into()),
            );
            region.insert(
                "startColumn".to_string(),
                Value::Number(finding.column.unwrap_or(1).into()),
            );
            let mut physical_location = Map::new();
            physical_location.insert(
                "artifactLocation".to_string(),
                Value::Object(artifact_location),
            );
            physical_location.insert("region".to_string(), Value::Object(region));
            let mut location = Map::new();
            location.insert(
                "physicalLocation".to_string(),
                Value::Object(physical_location),
            );
            result.insert(
                "locations".to_string(),
                Value::Array(vec![Value::Object(location)]),
            );
        }
        if let Some(evidence) = &finding.evidence {
            let mut snippet = Map::new();
            snippet.insert("text".to_string(), Value::String(evidence.clone()));
            result.insert("snippet".to_string(), Value::Object(snippet));
        }
        results.push(Value::Object(result));
    }

    let mut driver = Map::new();
    driver.insert("name".to_string(), Value::String(TOOL_NAME.to_string()));
    driver.insert(
        "version".to_string(),
        Value::String(TOOL_VERSION.to_string()),
    );
    driver.insert(
        "informationUri".to_string(),
        Value::String("https://github.com/manustik/airlock".to_string()),
    );
    driver.insert("rules".to_string(), Value::Array(rules));
    let mut tool = Map::new();
    tool.insert("driver".to_string(), Value::Object(driver));
    let mut run = Map::new();
    run.insert("tool".to_string(), Value::Object(tool));
    run.insert("results".to_string(), Value::Array(results));

    let mut root = Map::new();
    root.insert(
        "$schema".to_string(),
        Value::String("https://json.schemastore.org/sarif-2.1.0.json".to_string()),
    );
    root.insert("version".to_string(), Value::String("2.1.0".to_string()));
    root.insert("runs".to_string(), Value::Array(vec![Value::Object(run)]));

    format!(
        "{}\n",
        serde_json::to_string_pretty(&Value::Object(root)).unwrap_or_else(|_| "{}".to_string())
    )
}

pub fn format_report(report: &ScanReport, format: OutputFormat) -> String {
    match format {
        OutputFormat::Json => format_json_report(report),
        OutputFormat::Sarif => format_sarif_report(report),
        OutputFormat::Markdown => format_markdown_report(report),
        OutputFormat::Text => format!("{}\n", format_human_report(report)),
    }
}

/// Trusted metadata-only summary safe to show to a model (evidence omitted).
pub fn format_findings_for_model(findings: &[Finding], include_location: bool) -> String {
    if findings.is_empty() {
        return "Airlock scan: no findings.".to_string();
    }
    let risk = max_severity(findings);
    let mut lines = vec![
        format!(
            "Airlock scan: {} finding(s), highest severity: {}.",
            findings.len(),
            risk.as_str()
        ),
        "Findings metadata (trusted summary; evidence omitted):".to_string(),
    ];
    for finding in findings {
        let mut location = String::new();
        if include_location {
            if let Some(file) = &finding.file {
                location = format!(
                    " ({}{})",
                    file,
                    finding
                        .line
                        .map(|line| format!(":{line}"))
                        .unwrap_or_default()
                );
            }
        }
        lines.push(format!(
            "- [{}] {} {}{location}",
            finding.severity.as_str(),
            finding.rule_id,
            finding.title
        ));
    }
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_finding() -> Finding {
        Finding::new(
            "TEST-001",
            Severity::High,
            "Test finding",
            "Test message",
            "test",
        )
        .with_file("AGENTS.md")
        .with_location(3, 2)
        .with_remediation("Fix it")
    }

    #[test]
    fn formats_human_markdown_and_json_reports() {
        let report = create_text_report(TargetKind::Repo, ".", vec![sample_finding()]);
        let human = format_human_report(&report);
        assert!(human.starts_with("airlock 0.2.0 \u{2014} repo: .\n"));
        assert!(human.contains("Risk: HIGH \u{00b7} Findings: 1 (high=1)"));
        assert!(human.contains("[HIGH] Test finding (TEST-001)"));
        assert!(human.contains("Location: AGENTS.md:3:2"));
        assert!(human.ends_with("  Fix: Fix it"));

        let markdown = format_markdown_report(&report);
        assert!(markdown.starts_with("# Airlock report \u{2014} repo: `.`\n"));
        assert!(markdown.contains("| high | TEST-001 | Test finding | AGENTS.md:3 |"));

        let json = format_json_report(&report);
        let parsed: Value = serde_json::from_str(&json).expect("json");
        assert_eq!(parsed["schemaVersion"], "1");
        assert_eq!(parsed["risk"], "high");
        assert_eq!(parsed["counts"]["high"], 1);
    }

    #[test]
    fn formats_sarif_with_deterministic_fingerprint() {
        let report = create_text_report(TargetKind::Repo, ".", vec![sample_finding()]);
        let sarif: Value = serde_json::from_str(&format_sarif_report(&report)).expect("sarif");
        assert_eq!(sarif["version"], "2.1.0");
        assert_eq!(sarif["runs"][0]["tool"]["driver"]["name"], "airlock");
        let fingerprint = sarif["runs"][0]["results"][0]["partialFingerprints"]
            ["airlockFingerprint/v1"]
            .as_str()
            .expect("fingerprint");
        assert_eq!(fingerprint.len(), 32);
    }

    #[test]
    fn dedupes_sorts_and_checks_thresholds() {
        let low = Finding::new("B", Severity::Low, "low", "m", "c");
        let high = Finding::new("A", Severity::High, "high", "m", "c");
        let report = create_report(CreateReportOptions {
            target: ScanTarget::new(TargetKind::Text, "-"),
            findings: vec![low.clone(), high.clone(), low.clone()],
            ..Default::default()
        });
        assert_eq!(report.findings.len(), 2);
        assert_eq!(report.findings[0].severity, Severity::High);
        assert!(meets_threshold(
            &report.findings,
            FailThreshold::AtLeast(Severity::High)
        ));
        assert!(!meets_threshold(&report.findings, FailThreshold::Never));
    }

    #[test]
    fn formats_trusted_model_summary_without_evidence() {
        let mut finding = sample_finding();
        finding.evidence = Some("secret attacker text".to_string());
        let summary = format_findings_for_model(&[finding], true);
        assert!(summary.contains("[high] TEST-001 Test finding (AGENTS.md:3)"));
        assert!(!summary.contains("secret attacker text"));
    }
}

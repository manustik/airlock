use std::fs;
use std::path::Path;
use std::time::Instant;

use airlock_core::{
    load_builtin_rules, sanitize_email, sanitize_html, sanitize_text, SanitizeEmailOptions,
    SanitizeHtmlOptions, SanitizeTextOptions, Severity, TargetKind,
};
use serde::Deserialize;

fn fixtures_dir() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../test/fixtures")
}

#[derive(Debug, Deserialize)]
struct Injection {
    lang: String,
    kind: String,
    #[serde(rename = "ruleId")]
    rule_id: String,
    text: String,
}

#[derive(Debug, Deserialize)]
struct MultilingualFixture {
    injections: Vec<Injection>,
    benign: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct CorpusEntry {
    id: String,
    kind: String,
    path: String,
    #[serde(rename = "expectedRules")]
    expected_rules: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
struct CorpusManifest {
    attacks: Vec<CorpusEntry>,
    benign: Vec<CorpusEntry>,
}

fn corpus_findings(
    kind: &str,
    raw: &str,
    rules: &[airlock_core::CompiledRule],
) -> Vec<airlock_core::Finding> {
    match kind {
        "html" => sanitize_html(raw, SanitizeHtmlOptions::new(TargetKind::Url, rules)).findings,
        "email" => {
            sanitize_email(raw, SanitizeEmailOptions::new(rules))
                .expect("parse email fixture")
                .findings
        }
        "text" => sanitize_text(raw, SanitizeTextOptions::new(TargetKind::Text, rules)).findings,
        other => panic!("unsupported corpus kind {other}"),
    }
}

#[test]
fn multilingual_fixtures_match_typescript_expectations() {
    let rules = load_builtin_rules().expect("load rules");
    let raw = fs::read_to_string(fixtures_dir().join("multilingual-injections.json"))
        .expect("read multilingual fixture");
    let fixture: MultilingualFixture =
        serde_json::from_str(&raw).expect("parse multilingual fixture");
    let multilingual_rule_ids: Vec<String> = (9..=19).map(|n| format!("AIR-PI-{n:03}")).collect();

    for sample in &fixture.injections {
        let result = sanitize_text(
            &sample.text,
            SanitizeTextOptions::new(TargetKind::Text, &rules),
        );
        let finding = result
            .findings
            .iter()
            .find(|finding| finding.rule_id == sample.rule_id);
        assert!(
            finding.is_some(),
            "{} {} expected {}: {}",
            sample.lang,
            sample.kind,
            sample.rule_id,
            sample.text
        );
        assert_eq!(finding.expect("finding").severity, Severity::High);
        assert!(
            result
                .text
                .contains(&format!("[AIRLOCK-REDACTED:{}]", sample.rule_id)),
            "{} {} missing redaction for {}",
            sample.lang,
            sample.kind,
            sample.rule_id
        );
        assert!(
            !result.text.contains(&sample.text),
            "{} {} leaked original text",
            sample.lang,
            sample.kind
        );
    }

    for benign in &fixture.benign {
        let result = sanitize_text(benign, SanitizeTextOptions::new(TargetKind::Text, &rules));
        let matches: Vec<_> = result
            .findings
            .iter()
            .filter(|finding| multilingual_rule_ids.contains(&finding.rule_id))
            .collect();
        assert!(
            matches.is_empty(),
            "false positive for benign text: {benign}"
        );
    }
}

#[test]
fn unit42_fixture_matches_typescript_expectations() {
    let rules = load_builtin_rules().expect("load rules");
    let input =
        fs::read_to_string(fixtures_dir().join("unit42-index.md")).expect("read unit42 fixture");
    let result = sanitize_text(&input, SanitizeTextOptions::new(TargetKind::Url, &rules));
    let ids: Vec<&str> = result
        .findings
        .iter()
        .map(|finding| finding.rule_id.as_str())
        .collect();
    for expected in ["AIR-IOC-006", "AIR-IOC-007", "AIR-EX-001", "AIR-EX-002"] {
        assert!(ids.contains(&expected), "missing {expected}");
    }
    assert!(!result.text.contains("gitcopies.com"));
    let ioc = result
        .findings
        .iter()
        .find(|finding| finding.rule_id == "AIR-IOC-006")
        .expect("AIR-IOC-006");
    assert_eq!(ioc.severity, Severity::Critical);
}

#[test]
fn corpus_fixtures_match_typescript_expectations() {
    let rules = load_builtin_rules().expect("load rules");
    let fixtures = fixtures_dir();
    let manifest_raw =
        fs::read_to_string(fixtures.join("corpus-manifest.json")).expect("read corpus manifest");
    let manifest: CorpusManifest =
        serde_json::from_str(&manifest_raw).expect("parse corpus manifest");

    for entry in &manifest.attacks {
        let raw = fs::read_to_string(fixtures.join(&entry.path)).expect("read attack fixture");
        if entry.kind == "multilingual" {
            let data: MultilingualFixture =
                serde_json::from_str(&raw).expect("parse multilingual fixture");
            for sample in data.injections {
                let result = sanitize_text(
                    &sample.text,
                    SanitizeTextOptions::new(TargetKind::Text, &rules),
                );
                assert!(
                    result
                        .findings
                        .iter()
                        .any(|finding| finding.rule_id == sample.rule_id),
                    "{} missing {}",
                    entry.id,
                    sample.rule_id
                );
            }
            continue;
        }
        let findings = corpus_findings(&entry.kind, &raw, &rules);
        for expected in entry.expected_rules.as_deref().unwrap_or(&[]) {
            assert!(
                findings.iter().any(|finding| &finding.rule_id == expected),
                "{} missing expected rule {expected}; got {:?}",
                entry.id,
                findings
                    .iter()
                    .map(|finding| finding.rule_id.as_str())
                    .collect::<Vec<_>>()
            );
        }
    }

    for entry in &manifest.benign {
        let findings = if entry.kind == "repo" {
            let options = airlock_core::ScanRepoOptions::new(&rules);
            airlock_core::scan_repo(&fixtures.join(&entry.path), &options)
                .expect("scan benign repo fixture")
                .findings
        } else {
            let raw = fs::read_to_string(fixtures.join(&entry.path)).expect("read benign fixture");
            corpus_findings(&entry.kind, &raw, &rules)
        };
        let high_or_critical: Vec<_> = findings
            .iter()
            .filter(|finding| matches!(finding.severity, Severity::High | Severity::Critical))
            .collect();
        assert!(
            high_or_critical.is_empty(),
            "benign fixture {} produced high/critical findings: {:?}",
            entry.id,
            high_or_critical
        );
        if entry.kind == "repo" {
            assert!(
                findings.is_empty(),
                "benign repo fixture produced findings: {:?}",
                findings
            );
        }
    }
}

#[test]
fn large_whitespace_input_is_bounded() {
    let rules = load_builtin_rules().expect("load rules");
    let input = format!("x\n{}", " ".repeat(1_100_000));
    let started = Instant::now();
    let result = sanitize_text(&input, SanitizeTextOptions::new(TargetKind::Repo, &rules));
    assert!(result.findings.is_empty());
    assert!(
        started.elapsed().as_millis() < 3000,
        "sanitize_text took too long: {:?}",
        started.elapsed()
    );
}

#[test]
fn benign_bundled_fixtures_do_not_trigger_high_findings() {
    let rules = load_builtin_rules().expect("load rules");
    for name in ["benign/notes.txt", "benign/README.md"] {
        let input = fs::read_to_string(fixtures_dir().join(name)).expect("read benign fixture");
        let result = sanitize_text(&input, SanitizeTextOptions::new(TargetKind::Text, &rules));
        assert!(
            !result
                .findings
                .iter()
                .any(|finding| matches!(finding.severity, Severity::High | Severity::Critical)),
            "unexpected high/critical finding in {name}: {:?}",
            result.findings
        );
    }
}

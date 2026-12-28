use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use airlock_core::{
    apply_rule_overrides, build_email_untrusted_content, build_url_untrusted_content,
    create_baseline_findings, create_report, diff_against_baseline, email_raw_sha256, empty_config,
    fetch_url_sanitized, format_findings_for_model, format_human_report, format_report,
    generate_agent_sbom, get_git_changed_files, install_signed_rule_bundle, is_finding_ignored,
    load_config, load_rules, meets_threshold, read_audit_log, read_baseline_file, sanitize_email,
    sanitize_text, scan_incident, scan_repo, sha256_hex, verify_audit_log,
    verify_signed_rule_bundle, wrap_untrusted_content, AirlockConfig, CompiledRule,
    CreateReportOptions, FailThreshold, FetchError, FetchUrlOptions, IncidentScanOptions,
    LoadRulesOptions, OutputFormat, SanitizeEmailOptions, SanitizeTextOptions, ScanRepoOptions,
    ScanStats, ScanTarget, Severity, TargetKind, WrapUntrustedContentOptions, TOOL_VERSION,
};
use clap::{Args, Parser, Subcommand};
use serde_json::{Map, Value};

const ABOUT: &str = "Zero-trust security harness for AI agents: sanitize untrusted context, scan agent configs, expose safe MCP tools, and run agents in isolated sandboxes.";
const MAX_INPUT_FILE_BYTES: u64 = 10_000_000;

#[derive(Debug, Parser)]
#[command(name = "airlock", about = ABOUT, disable_version_flag = true)]
struct Cli {
    #[arg(short = 'V', long = "version", global = true)]
    version: bool,
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Scan untrusted content or repositories for prompt injection and agent malware
    Scan(ScanCommand),
    /// Generate an Agent SBOM JSON inventory
    Sbom(SbomArgs),
    /// Incident response scanners for AI Hulud-style compromises
    Incident(IncidentCommand),
    /// Verify or install signed community rule bundles
    Rules(RulesCommand),
    /// Inspect or verify hash-chained Airlock run audit logs
    Audit(AuditCommand),
    /// Fetch a URL and print sanitized visible content wrapped as untrusted data
    Fetch(FetchArgs),
}

#[derive(Debug, Args)]
struct ScanCommand {
    #[command(subcommand)]
    command: ScanSubcommand,
}

#[derive(Debug, Subcommand)]
enum ScanSubcommand {
    /// Scan a repository for dangerous agent configs, hooks, tasks, hidden content, and IOCs
    Repo(ScanRepoArgs),
    /// Scan and sanitize a .eml file (use "-" to read from stdin)
    Email(ScanEmailArgs),
    /// Scan arbitrary text from a file, or "-" to read stdin
    Text(ScanTextArgs),
    /// Fetch and scan a URL for hidden content and prompt injection (SSRF-safe)
    Url(ScanUrlArgs),
}

#[derive(Debug, Args)]
struct ScanUrlArgs {
    /// URL to fetch (http:// or https://)
    url: String,
    #[command(flatten)]
    common: ScanCommonArgs,
    /// Include the sanitized visible content wrapped as untrusted data
    #[arg(long = "content")]
    content: bool,
    /// Compare heuristic HTML input with a rendered DOM (Playwright unavailable in Rust CLI)
    #[arg(long = "dom-diff")]
    dom_diff: bool,
}

#[derive(Debug, Args)]
struct FetchArgs {
    /// URL to fetch (http:// or https://)
    url: String,
    /// Print JSON including report, findings, and wrapped content
    #[arg(long = "json")]
    json: bool,
    #[command(flatten)]
    rules_config: RulesAndConfigArgs,
    /// Exit 1 if findings reach this severity (or never)
    #[arg(long = "fail-on", default_value = "never")]
    fail_on: String,
    /// Compare heuristic HTML input with a rendered DOM (Playwright unavailable in Rust CLI)
    #[arg(long = "dom-diff")]
    dom_diff: bool,
}

#[derive(Debug, Args)]
struct RulesAndConfigArgs {
    /// Additional rule file or directory (repeatable)
    #[arg(long = "rules", value_name = "PATH")]
    rules: Vec<PathBuf>,
    /// Explicit Airlock config YAML for rule overrides/ignores/limits
    #[arg(long = "config", value_name = "PATH")]
    config: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct ScanCommonArgs {
    /// Output format: text, json, sarif, markdown
    #[arg(long = "format", default_value = "text")]
    format: String,
    /// Exit 1 if findings reach this severity (or never)
    #[arg(long = "fail-on", default_value = "high")]
    fail_on: String,
    #[command(flatten)]
    rules_config: RulesAndConfigArgs,
}

#[derive(Debug, Args)]
struct ScanTextArgs {
    /// File to scan, or "-" for stdin (default)
    file: Option<String>,
    #[command(flatten)]
    common: ScanCommonArgs,
    /// Include the sanitized text wrapped as untrusted data
    #[arg(long = "content")]
    content: bool,
}

#[derive(Debug, Args)]
struct ScanEmailArgs {
    /// .eml file to scan (use "-" to read from stdin)
    file: String,
    #[command(flatten)]
    common: ScanCommonArgs,
    /// Include the sanitized email wrapped as untrusted data
    #[arg(long = "content")]
    content: bool,
}

#[derive(Debug, Args)]
struct ScanRepoArgs {
    /// Repository path (default: current directory)
    path: Option<String>,
    #[command(flatten)]
    common: ScanCommonArgs,
    /// Skip content scan for files larger than this many bytes
    #[arg(long = "max-file-bytes")]
    max_file_bytes: Option<u64>,
    /// Size threshold for suspicious scripts
    #[arg(long = "large-script-bytes")]
    large_script_bytes: Option<u64>,
    /// Compare agent surfaces against an approved SBOM baseline JSON
    #[arg(long = "baseline", value_name = "FILE")]
    baseline: Option<PathBuf>,
    /// Scan only agent files changed in a git revision range
    #[arg(long = "diff", value_name = "RANGE")]
    diff: Option<String>,
}

#[derive(Debug, Args)]
struct SbomArgs {
    /// Repository path (default: current directory)
    path: Option<String>,
    /// Write SBOM JSON to a file instead of stdout
    #[arg(long = "output", value_name = "FILE")]
    output: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct IncidentCommand {
    #[command(subcommand)]
    command: IncidentSubcommand,
}

#[derive(Debug, Subcommand)]
enum IncidentSubcommand {
    /// Scan repository and/or home for AI Hulud-style markers and agent surfaces
    Scan(IncidentScanArgs),
}

#[derive(Debug, Args)]
struct IncidentScanArgs {
    /// Repository path (default: current directory unless --home is set)
    path: Option<String>,
    /// Home directory to scan for host markers and agent configs
    #[arg(long = "home", value_name = "DIR")]
    home: Option<PathBuf>,
    /// Print JSON result
    #[arg(long = "json")]
    json: bool,
    #[command(flatten)]
    rules_config: RulesAndConfigArgs,
}

#[derive(Debug, Args)]
struct RulesCommand {
    #[command(subcommand)]
    command: RulesSubcommand,
}

#[derive(Debug, Subcommand)]
enum RulesSubcommand {
    /// Verify an Ed25519-signed rule bundle JSON file
    Verify(RulesVerifyArgs),
    /// Verify a signed rule bundle and write its YAML rules to an explicit directory
    Install(RulesInstallArgs),
}

#[derive(Debug, Args)]
struct RulesVerifyArgs {
    /// Signed rule bundle JSON file
    file: PathBuf,
    /// Ed25519 public key PEM file
    #[arg(long = "public-key", value_name = "FILE")]
    public_key: PathBuf,
    /// Print JSON result
    #[arg(long = "json")]
    json: bool,
}

#[derive(Debug, Args)]
struct RulesInstallArgs {
    /// Signed rule bundle JSON file
    file: PathBuf,
    /// Ed25519 public key PEM file
    #[arg(long = "public-key", value_name = "FILE")]
    public_key: PathBuf,
    /// Directory to write the verified rules file
    #[arg(long = "output", value_name = "DIR")]
    output: PathBuf,
    /// Print JSON result
    #[arg(long = "json")]
    json: bool,
}

#[derive(Debug, Args)]
struct AuditCommand {
    #[command(subcommand)]
    command: AuditSubcommand,
}

#[derive(Debug, Subcommand)]
enum AuditSubcommand {
    /// Verify the hash chain and sequence of an audit log
    Verify(AuditFileArgs),
    /// Show events from an audit log
    Show(AuditFileArgs),
}

#[derive(Debug, Args)]
struct AuditFileArgs {
    /// Audit log JSONL file
    file: PathBuf,
    /// Print JSON result
    #[arg(long = "json")]
    json: bool,
}

type CliResult<T> = std::result::Result<T, String>;

fn core<T>(result: airlock_core::Result<T>) -> CliResult<T> {
    result.map_err(|error| error.message().to_string())
}

fn core_fetch<T>(result: std::result::Result<T, FetchError>) -> CliResult<T> {
    result.map_err(|error| format!("{error} (fetch safety check)"))
}

fn parse_format(value: &str) -> CliResult<OutputFormat> {
    match value {
        "text" => Ok(OutputFormat::Text),
        "json" => Ok(OutputFormat::Json),
        "sarif" => Ok(OutputFormat::Sarif),
        "markdown" => Ok(OutputFormat::Markdown),
        _ => Err(format!(
            "Invalid --format \"{value}\". Expected one of: text, json, sarif, markdown"
        )),
    }
}

fn parse_fail_on(value: &str) -> CliResult<FailThreshold> {
    match value {
        "critical" => Ok(FailThreshold::AtLeast(Severity::Critical)),
        "high" => Ok(FailThreshold::AtLeast(Severity::High)),
        "medium" => Ok(FailThreshold::AtLeast(Severity::Medium)),
        "low" => Ok(FailThreshold::AtLeast(Severity::Low)),
        "info" => Ok(FailThreshold::AtLeast(Severity::Info)),
        "never" => Ok(FailThreshold::Never),
        _ => Err(format!(
            "Invalid --fail-on \"{value}\". Expected one of: critical, high, medium, low, info, never"
        )),
    }
}

fn resolve_rules_and_config(
    args: &RulesAndConfigArgs,
) -> CliResult<(Vec<CompiledRule>, AirlockConfig)> {
    let config = match &args.config {
        Some(path) => core(load_config(path))?,
        None => empty_config(),
    };
    let loaded = core(load_rules(LoadRulesOptions {
        extra_paths: args.rules.clone(),
        include_builtin: true,
    }))?;
    let rules = core(apply_rule_overrides(loaded, &config.rules))?;
    Ok((rules, config))
}

fn read_input_file_or_stdin(file_path: &str) -> CliResult<String> {
    if file_path == "-" {
        let mut bytes = Vec::new();
        io::stdin()
            .read_to_end(&mut bytes)
            .map_err(|error| format!("Could not read stdin: {error}"))?;
        return Ok(String::from_utf8_lossy(&bytes).into_owned());
    }
    let metadata = fs::metadata(file_path).map_err(|error| error.to_string())?;
    if !metadata.is_file() {
        return Err(format!("Not a file: {file_path}"));
    }
    if metadata.len() > MAX_INPUT_FILE_BYTES {
        return Err(format!(
            "File is too large ({} bytes > {MAX_INPUT_FILE_BYTES} byte limit).",
            metadata.len()
        ));
    }
    let bytes = fs::read(file_path).map_err(|error| error.to_string())?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

fn write_stdout(text: &str) -> CliResult<()> {
    io::stdout()
        .write_all(text.as_bytes())
        .map_err(|error| format!("Could not write stdout: {error}"))
}

fn output_report(
    report: &airlock_core::ScanReport,
    format: OutputFormat,
    fail_on: FailThreshold,
) -> CliResult<i32> {
    write_stdout(&format_report(report, format))?;
    Ok(if meets_threshold(&report.findings, fail_on) {
        1
    } else {
        0
    })
}

fn cmd_scan_text(args: ScanTextArgs) -> CliResult<i32> {
    let format = parse_format(&args.common.format)?;
    let fail_on = parse_fail_on(&args.common.fail_on)?;
    let (rules, _config) = resolve_rules_and_config(&args.common.rules_config)?;
    let source = args.file.as_deref().unwrap_or("-");
    let input = read_input_file_or_stdin(source)?;
    let sha256 = sha256_hex(input.as_bytes());
    let result = sanitize_text(&input, SanitizeTextOptions::new(TargetKind::Text, &rules));
    let envelope = if args.content {
        Some(wrap_untrusted_content(WrapUntrustedContentOptions {
            kind: "file",
            content: &result.text,
            provenance: if source == "-" { "stdin" } else { source },
            sha256: Some(&sha256),
            findings_summary: Some(&format!("{} finding(s)", result.findings.len())),
        }))
    } else {
        None
    };
    let report = create_report(CreateReportOptions {
        target: ScanTarget::new(TargetKind::Text, source).with_sha256(sha256),
        content: envelope.clone(),
        findings: result.findings,
        ..Default::default()
    });
    if format == OutputFormat::Text {
        if let Some(envelope) = envelope {
            write_stdout(&format!("{}\n\n{}", format_human_report(&report), envelope))?;
            return Ok(if meets_threshold(&report.findings, fail_on) {
                1
            } else {
                0
            });
        }
    }
    output_report(&report, format, fail_on)
}

fn cmd_scan_email(args: ScanEmailArgs) -> CliResult<i32> {
    let format = parse_format(&args.common.format)?;
    let fail_on = parse_fail_on(&args.common.fail_on)?;
    let (rules, _config) = resolve_rules_and_config(&args.common.rules_config)?;
    let source = if args.file == "-" {
        "stdin"
    } else {
        args.file.as_str()
    };
    let raw = read_input_file_or_stdin(&args.file)?;
    let sha256 = email_raw_sha256(&raw);
    let result = core(sanitize_email(
        &raw,
        SanitizeEmailOptions::new(&rules).with_file_path(source),
    ))?;
    let envelope = if args.content {
        Some(build_email_untrusted_content(&result, source, &sha256))
    } else {
        None
    };
    let report = create_report(CreateReportOptions {
        target: ScanTarget::new(TargetKind::Email, source).with_sha256(sha256),
        findings: result.findings,
        stats: Some(ScanStats {
            attachments: Some(result.attachments),
            ..Default::default()
        }),
        content: envelope.clone(),
        ..Default::default()
    });
    if format == OutputFormat::Text {
        if let Some(envelope) = envelope {
            write_stdout(&format!("{}\n\n{}", format_human_report(&report), envelope))?;
            return Ok(if meets_threshold(&report.findings, fail_on) {
                1
            } else {
                0
            });
        }
    }
    output_report(&report, format, fail_on)
}

fn build_url_target(url: &str, result: &airlock_core::FetchResult) -> ScanTarget {
    ScanTarget::new(TargetKind::Url, url)
        .with_final_url(result.final_url.clone())
        .with_content_type(result.content_type.clone())
        .with_sha256(result.sha256.clone())
}

fn fetch_options<'a>(rules: &'a [CompiledRule], dom_diff: bool) -> FetchUrlOptions<'a> {
    let mut options = FetchUrlOptions::new(rules);
    options.dom_visibility_diff = dom_diff;
    options
}

fn cmd_scan_url(args: ScanUrlArgs) -> CliResult<i32> {
    let format = parse_format(&args.common.format)?;
    let fail_on = parse_fail_on(&args.common.fail_on)?;
    let (rules, _config) = resolve_rules_and_config(&args.common.rules_config)?;
    let result = core_fetch(fetch_url_sanitized(
        &args.url,
        &fetch_options(&rules, args.dom_diff),
    ))?;
    let envelope = if args.content {
        Some(build_url_untrusted_content(&result))
    } else {
        None
    };
    let report = create_report(CreateReportOptions {
        target: build_url_target(&args.url, &result),
        findings: result.findings,
        content: envelope.clone(),
        warnings: result.warnings,
        ..Default::default()
    });
    if format == OutputFormat::Text {
        if let Some(envelope) = envelope {
            write_stdout(&format!("{}\n\n{}", format_human_report(&report), envelope))?;
            return Ok(if meets_threshold(&report.findings, fail_on) {
                1
            } else {
                0
            });
        }
    }
    output_report(&report, format, fail_on)
}

fn cmd_fetch(args: FetchArgs) -> CliResult<i32> {
    let fail_on = parse_fail_on(&args.fail_on)?;
    let (rules, _config) = resolve_rules_and_config(&args.rules_config)?;
    let result = core_fetch(fetch_url_sanitized(
        &args.url,
        &fetch_options(&rules, args.dom_diff),
    ))?;
    let envelope = build_url_untrusted_content(&result);
    let exit_code = if meets_threshold(&result.findings, fail_on) {
        1
    } else {
        0
    };
    if let Some(warnings) = &result.warnings {
        for warning in warnings {
            eprintln!("airlock warning: {warning}");
        }
    }
    if args.json {
        let report = create_report(CreateReportOptions {
            target: build_url_target(&args.url, &result),
            findings: result.findings,
            content: Some(envelope),
            warnings: result.warnings,
            ..Default::default()
        });
        write_stdout(&format!(
            "{}\n",
            serde_json::to_string_pretty(&report).map_err(|error| error.to_string())?
        ))?;
    } else {
        write_stdout(&envelope)?;
        eprintln!("{}", format_findings_for_model(&result.findings, true));
    }
    Ok(exit_code)
}

fn cmd_scan_repo(args: ScanRepoArgs) -> CliResult<i32> {
    let format = parse_format(&args.common.format)?;
    let fail_on = parse_fail_on(&args.common.fail_on)?;
    let (rules, config) = resolve_rules_and_config(&args.common.rules_config)?;
    let root = args.path.unwrap_or_else(|| ".".to_string());
    let only_files = match &args.diff {
        Some(range) => Some(core(get_git_changed_files(Path::new(&root), range))?),
        None => None,
    };
    let mut scan_options = ScanRepoOptions::new(&rules);
    scan_options.config = Some(&config);
    scan_options.max_file_bytes = args.max_file_bytes;
    scan_options.large_script_bytes = args.large_script_bytes;
    scan_options.only_files = only_files;
    let result = core(scan_repo(Path::new(&root), &scan_options))?;
    let mut findings = result.findings;
    if let Some(baseline_path) = &args.baseline {
        let previous = core(read_baseline_file(baseline_path))?;
        let current = core(generate_agent_sbom(Path::new(&root)))?;
        let diff = diff_against_baseline(&current, &previous);
        findings.extend(
            create_baseline_findings(&diff)
                .into_iter()
                .filter(|finding| !is_finding_ignored(finding, &config)),
        );
    }
    let report = create_report(CreateReportOptions {
        target: ScanTarget::new(TargetKind::Repo, root),
        findings,
        stats: Some(ScanStats {
            scanned_files: Some(result.scanned_files),
            agent_files: Some(result.agent_files),
            attachments: None,
        }),
        warnings: Some(result.warnings),
        ..Default::default()
    });
    output_report(&report, format, fail_on)
}

fn cmd_sbom(args: SbomArgs) -> CliResult<i32> {
    let root = args.path.unwrap_or_else(|| ".".to_string());
    let sbom = core(generate_agent_sbom(Path::new(&root)))?;
    let json = format!(
        "{}\n",
        serde_json::to_string_pretty(&sbom).map_err(|error| error.to_string())?
    );
    if let Some(output) = &args.output {
        fs::write(output, json).map_err(|error| error.to_string())?;
        eprintln!(
            "Airlock Agent SBOM written to {} ({} entries). Review it before trusting as a baseline.",
            output.display(),
            sbom.entries.len()
        );
    } else {
        write_stdout(&json)?;
    }
    Ok(0)
}

fn cmd_incident_scan(args: IncidentScanArgs) -> CliResult<i32> {
    let (rules, config) = resolve_rules_and_config(&args.rules_config)?;
    let effective_repo = match &args.path {
        Some(path) => Some(path.clone()),
        None if args.home.is_some() => None,
        None => Some(".".to_string()),
    };
    let result = core(scan_incident(&IncidentScanOptions {
        repo_path: effective_repo.map(PathBuf::from),
        home_path: args.home.clone(),
        rules: &rules,
        config: Some(&config),
    }))?;
    if args.json {
        write_stdout(&format!(
            "{}\n",
            serde_json::to_string_pretty(&result).map_err(|error| error.to_string())?
        ))?;
    } else {
        let mut lines: Vec<String> = Vec::new();
        let mut header = "Airlock incident scan".to_string();
        if let Some(repo_path) = &result.repo_path {
            header.push_str(&format!(" \u{2014} repo: {repo_path}"));
        }
        if let Some(home_path) = &result.home_path {
            header.push_str(&format!(" \u{2014} home: {home_path}"));
        }
        lines.push(header);
        lines.push(format!(
            "Risk: {} \u{00b7} Findings: {}",
            result.risk.as_str().to_uppercase(),
            result.findings.len()
        ));
        lines.push(format!(
            "  critical={} high={} medium={} low={} info={}",
            result.counts.critical,
            result.counts.high,
            result.counts.medium,
            result.counts.low,
            result.counts.info
        ));
        if result.findings.is_empty() {
            lines.push(String::new());
            lines.push("No incident indicators found in the scanned paths.".to_string());
        } else {
            lines.push(String::new());
            lines.push("Findings:".to_string());
            for finding in &result.findings {
                let location = finding
                    .file
                    .as_ref()
                    .map(|file| {
                        let mut location = format!(" ({file}");
                        if let Some(line) = finding.line {
                            location.push_str(&format!(":{line}"));
                        }
                        location.push(')');
                        location
                    })
                    .unwrap_or_default();
                lines.push(format!(
                    "- [{}] {}{}: {}",
                    finding.severity.as_str().to_uppercase(),
                    finding.rule_id,
                    location,
                    finding.title
                ));
                if !finding.message.is_empty() {
                    lines.push(format!("  {}", finding.message));
                }
            }
        }
        lines.push(String::new());
        lines.push(format!("IMPORTANT: {}", result.token_revocation_warning));
        lines.push(String::new());
        lines.push("Runbook:".to_string());
        for (index, step) in result.runbook.iter().enumerate() {
            lines.push(format!("{}. {step}", index + 1));
        }
        write_stdout(&format!("{}\n", lines.join("\n")))?;
    }
    let severe = result
        .findings
        .iter()
        .any(|finding| matches!(finding.severity, Severity::High | Severity::Critical));
    Ok(if severe { 1 } else { 0 })
}

fn read_json_file(path: &Path) -> CliResult<Value> {
    let raw = fs::read_to_string(path)
        .map_err(|error| format!("Could not read {}: {error}", path.display()))?;
    serde_json::from_str(&raw).map_err(|error| error.to_string())
}

fn cmd_rules_verify(args: RulesVerifyArgs) -> CliResult<i32> {
    let bundle = read_json_file(&args.file)?;
    let public_key = fs::read_to_string(&args.public_key)
        .map_err(|error| format!("Could not read {}: {error}", args.public_key.display()))?;
    let verification = verify_signed_rule_bundle(&bundle, &public_key);
    if args.json {
        let mut output = Map::new();
        output.insert("valid".to_string(), Value::Bool(verification.valid));
        if let Some(error) = &verification.error {
            output.insert("error".to_string(), Value::String(error.clone()));
        }
        output.insert(
            "ruleCount".to_string(),
            Value::Number(verification.rule_count.into()),
        );
        if let Some(bundle) = &verification.bundle {
            output.insert("id".to_string(), Value::String(bundle.id.clone()));
            output.insert("version".to_string(), Value::String(bundle.version.clone()));
            output.insert(
                "issuedAt".to_string(),
                Value::String(bundle.issued_at.clone()),
            );
            if let Some(key_id) = &bundle.signature.key_id {
                output.insert("keyId".to_string(), Value::String(key_id.clone()));
            }
        }
        write_stdout(&format!(
            "{}\n",
            serde_json::to_string_pretty(&Value::Object(output))
                .map_err(|error| error.to_string())?
        ))?;
    } else if verification.valid {
        if let Some(bundle) = &verification.bundle {
            write_stdout(&format!(
                "Signed rule bundle valid: {}@{} ({} rule(s)).\n",
                bundle.id, bundle.version, verification.rule_count
            ))?;
        }
    } else {
        eprintln!(
            "Signed rule bundle INVALID: {}",
            verification.error.as_deref().unwrap_or("invalid bundle")
        );
    }
    Ok(if verification.valid { 0 } else { 1 })
}

fn cmd_rules_install(args: RulesInstallArgs) -> CliResult<i32> {
    let bundle = read_json_file(&args.file)?;
    let public_key = fs::read_to_string(&args.public_key)
        .map_err(|error| format!("Could not read {}: {error}", args.public_key.display()))?;
    let installed = core(install_signed_rule_bundle(
        &bundle,
        &public_key,
        &args.output,
    ))?;
    if args.json {
        let mut output = Map::new();
        output.insert(
            "path".to_string(),
            Value::String(installed.path.to_string_lossy().into_owned()),
        );
        output.insert(
            "ruleCount".to_string(),
            Value::Number(installed.rule_count.into()),
        );
        output.insert("id".to_string(), Value::String(installed.bundle.id.clone()));
        output.insert(
            "version".to_string(),
            Value::String(installed.bundle.version.clone()),
        );
        write_stdout(&format!(
            "{}\n",
            serde_json::to_string_pretty(&Value::Object(output))
                .map_err(|error| error.to_string())?
        ))?;
    } else {
        write_stdout(&format!(
            "Installed {} signed rule(s) from {}@{} to {}. Pass --rules {} to opt in.\n",
            installed.rule_count,
            installed.bundle.id,
            installed.bundle.version,
            installed.path.display(),
            args.output.display()
        ))?;
    }
    Ok(0)
}

fn cmd_audit_verify(args: AuditFileArgs) -> CliResult<i32> {
    let events = core(read_audit_log(&args.file))?;
    let verification = verify_audit_log(&events);
    if args.json {
        write_stdout(&format!(
            "{}\n",
            serde_json::to_string_pretty(&verification).map_err(|error| error.to_string())?
        ))?;
    } else if verification.valid {
        write_stdout(&format!(
            "Audit log valid: {} event(s), hash chain intact.\n",
            verification.events
        ))?;
    } else {
        write_stdout(&format!(
            "Audit log INVALID: {} event(s), errors:\n{}\n",
            verification.events,
            verification
                .errors
                .iter()
                .map(|error| format!("- {error}"))
                .collect::<Vec<_>>()
                .join("\n")
        ))?;
    }
    Ok(if verification.valid { 0 } else { 1 })
}

fn cmd_audit_show(args: AuditFileArgs) -> CliResult<i32> {
    let events = core(read_audit_log(&args.file))?;
    if args.json {
        write_stdout(&format!(
            "{}\n",
            serde_json::to_string_pretty(&events).map_err(|error| error.to_string())?
        ))?;
    } else {
        let mut output = String::new();
        for event in &events {
            let data = serde_json::to_string(&event.data).map_err(|error| error.to_string())?;
            output.push_str(&format!(
                "#{} {} {} {}\n",
                event.seq, event.timestamp, event.event_type, data
            ));
        }
        write_stdout(&output)?;
    }
    Ok(0)
}

fn run(cli: Cli) -> CliResult<i32> {
    if cli.version {
        write_stdout(&format!("{TOOL_VERSION}\n"))?;
        return Ok(0);
    }
    let Some(command) = cli.command else {
        use clap::CommandFactory;
        let mut command = Cli::command();
        let help = command.render_help().to_string();
        write_stdout(&help)?;
        return Ok(0);
    };
    match command {
        Commands::Scan(scan) => match scan.command {
            ScanSubcommand::Text(args) => cmd_scan_text(args),
            ScanSubcommand::Email(args) => cmd_scan_email(args),
            ScanSubcommand::Repo(args) => cmd_scan_repo(args),
            ScanSubcommand::Url(args) => cmd_scan_url(args),
        },
        Commands::Sbom(args) => cmd_sbom(args),
        Commands::Fetch(args) => cmd_fetch(args),
        Commands::Incident(incident) => match incident.command {
            IncidentSubcommand::Scan(args) => cmd_incident_scan(args),
        },
        Commands::Rules(rules) => match rules.command {
            RulesSubcommand::Verify(args) => cmd_rules_verify(args),
            RulesSubcommand::Install(args) => cmd_rules_install(args),
        },
        Commands::Audit(audit) => match audit.command {
            AuditSubcommand::Verify(args) => cmd_audit_verify(args),
            AuditSubcommand::Show(args) => cmd_audit_show(args),
        },
    }
}

fn main() {
    let cli = Cli::parse();
    let code = match run(cli) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("airlock: error: {error}");
            2
        }
    };
    std::process::exit(code);
}

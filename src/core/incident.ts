import { readFile, stat } from 'node:fs/promises';
import path from 'node:path';
import type { CompiledRule, Finding, Severity } from '../types.js';
import { SEVERITY_ORDER } from '../types.js';
import type { AirlockConfig } from './config.js';
import { scanRepo } from './scan-repo.js';

export interface IncidentScanOptions {
  repoPath?: string;
  homePath?: string;
  rules: CompiledRule[];
  config?: AirlockConfig;
}

export interface IncidentScanResult {
  repoPath?: string;
  homePath?: string;
  risk: Severity | 'none';
  counts: Record<Severity, number>;
  findings: Finding[];
  tokenRevocationWarning: string;
  runbook: string[];
}

const HOST_MARKERS = [
  '.cheopis',
  '.cache/cheopis',
  '.config/cheopis',
  '.github/setup.js',
];

const KNOWN_BAD_REMOTE =
  /(?:gitcopies\.com|abra-cadabra(?:\[\.\]|\.)(?:cfd|sbs))/i;

export const INCIDENT_TOKEN_WARNING =
  'Do not revoke tokens or credentials before inspecting the host for revocation-triggered wipe payloads (AI Hulud and similar worms may delete or overwrite data when tokens are revoked). Isolate first, preserve evidence, then rotate from a clean device.';

export const INCIDENT_RUNBOOK = [
  'Isolate the affected machine/repository from the network without deleting files or revoking tokens yet.',
  'Inspect for destructive or revocation-triggered wipe payloads (for example DontRevokeOrItGoesBoom markers, dangerous home-directory deletes) and back up or snapshot evidence first.',
  'Review recovery shell profiles, agent configs, hooks/tasks/rules, GitHub workflows/actions, git remotes and recent commits for unexpected changes.',
  'After the wipe/destructive payload is ruled out or neutralized, revoke and rotate tokens, passwords, SSH keys, npm/cloud credentials and active sessions from a separate clean device.',
  'Remove injected hooks, workflows, actions, remotes and loader scripts; restore trusted agent configuration and update approved SBOM baselines.',
  'Check GitHub/cloud audit logs for exfiltration repositories or pushes, monitor for follow-up activity, and re-scan after cleanup.',
  'If a credential stealer executed, consider restoring the host from a clean image before reconnecting it to trusted services.',
];

function emptyCounts(): Record<Severity, number> {
  return { info: 0, low: 0, medium: 0, high: 0, critical: 0 };
}

function countFindings(findings: Finding[]): {
  risk: Severity | 'none';
  counts: Record<Severity, number>;
} {
  const counts = emptyCounts();
  let risk: Severity | 'none' = 'none';
  for (const finding of findings) {
    counts[finding.severity] += 1;
    if (risk === 'none' || SEVERITY_ORDER[finding.severity] > SEVERITY_ORDER[risk]) {
      risk = finding.severity;
    }
  }
  return { risk, counts };
}

async function exists(target: string): Promise<boolean> {
  try {
    await stat(target);
    return true;
  } catch {
    return false;
  }
}

async function scanHostMarkers(
  homePath: string,
  findings: Finding[],
): Promise<void> {
  const resolvedHome = path.resolve(homePath);
  for (const relative of HOST_MARKERS) {
    const marker = path.join(resolvedHome, relative);
    if (!(await exists(marker))) continue;
    findings.push({
      ruleId: 'AIR-INCIDENT-HOST-001',
      severity: 'critical',
      title: 'Host AI Hulud-style runtime marker found',
      message: `Host marker "${relative}" exists under the scanned home directory. AI Hulud and similar malware keep loader/cache markers outside repositories.`,
      category: 'incident',
      file: relative,
      evidence: `${relative} exists in scanned home`,
      remediation:
        'Isolate the host, inspect the marker contents without executing them, check for wipe payloads before revoking tokens, and follow the incident runbook.',
      metadata: { scope: 'home', marker: relative },
    });
  }
}

async function scanGitRemotes(
  repoPath: string,
  findings: Finding[],
): Promise<void> {
  const configPath = path.join(path.resolve(repoPath), '.git', 'config');
  let content: string;
  try {
    content = await readFile(configPath, 'utf8');
  } catch {
    return;
  }
  const lines = content.split(/\r?\n/);
  for (const [index, line] of lines.entries()) {
    const match = KNOWN_BAD_REMOTE.exec(line);
    if (!match) continue;
    findings.push({
      ruleId: 'AIR-INCIDENT-REMOTE-001',
      severity: 'critical',
      title: 'Known malicious git remote configured',
      message:
        'The repository .git/config contains a remote associated with known exfiltration campaigns (Unit 42 backup domain or AI Hulud C2).',
      category: 'incident',
      file: '.git/config',
      line: index + 1,
      evidence: line.trim().slice(0, 160),
      remediation:
        'Do not push to or contact this remote. Remove the remote entry after preserving evidence and check recent pushes/credentials.',
      metadata: { remote: match[0] },
    });
  }
}

export async function scanIncident(
  options: IncidentScanOptions,
): Promise<IncidentScanResult> {
  const findings: Finding[] = [];
  const result: IncidentScanResult = {
    ...(options.repoPath ? { repoPath: path.resolve(options.repoPath) } : {}),
    ...(options.homePath ? { homePath: path.resolve(options.homePath) } : {}),
    risk: 'none',
    counts: emptyCounts(),
    findings,
    tokenRevocationWarning: INCIDENT_TOKEN_WARNING,
    runbook: [...INCIDENT_RUNBOOK],
  };

  if (options.repoPath) {
    const repoScan = await scanRepo(options.repoPath, {
      rules: options.rules,
      ...(options.config ? { config: options.config } : {}),
    });
    findings.push(...repoScan.findings);
    await scanGitRemotes(options.repoPath, findings);
  }
  if (options.homePath) {
    const homeScan = await scanRepo(options.homePath, {
      rules: options.rules,
      ...(options.config ? { config: options.config } : {}),
    });
    findings.push(...homeScan.findings);
    await scanHostMarkers(options.homePath, findings);
  }

  const counted = countFindings(findings);
  result.risk = counted.risk;
  result.counts = counted.counts;
  return result;
}

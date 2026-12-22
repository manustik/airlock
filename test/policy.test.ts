import { mkdtemp, readFile, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  applyPolicyToRunOptions,
  loadPolicy,
  parsePolicyObject,
  readAuditLog,
  runAgent,
  verifyAuditLog,
  type RunPolicyInputs,
} from '../src/index.js';

function cliDefaults(overrides: Partial<RunPolicyInputs> = {}): RunPolicyInputs {
  return {
    profile: 'untrusted',
    runtime: 'auto',
    image: 'airlock-agent:latest',
    allowPush: false,
    allowRemote: [],
    allowDomain: [],
    proxyImage: 'node:22-alpine',
    env: [],
    memory: '2g',
    cpus: '2',
    pidsLimit: undefined,
    ...overrides,
  };
}

describe('declarative run policy', () => {
  it('parses defaults and a full policy', () => {
    expect(parsePolicyObject({ version: 1 })).toEqual({
      version: 1,
      network: { mode: 'none', allowDomains: [] },
      git: { allowPush: false, allowRemotes: [] },
      env: { passthrough: [] },
      limits: {},
    });

    const policy = parsePolicyObject(
      {
        version: 1,
        profile: 'trusted',
        image: 'agent:1',
        proxyImage: 'proxy:2',
        runtime: 'podman',
        network: { mode: 'allowlist', allowDomains: ['Registry.NPMJS.org', '*.example.com:8443'] },
        git: { allowPush: true, allowRemotes: ['https://github.com/org/repo.git'] },
        env: { passthrough: ['OPENAI_API_KEY', 'OPENAI_API_KEY', 'ANTHROPIC_API_KEY'] },
        limits: { memory: '4g', cpus: 2, pidsLimit: 128 },
        trustedBaseline: './baseline.json',
      },
      'policy.yaml',
      '/tmp/policies',
    );
    expect(policy).toMatchObject({
      profile: 'trusted',
      image: 'agent:1',
      proxyImage: 'proxy:2',
      runtime: 'podman',
      network: { mode: 'allowlist', allowDomains: ['registry.npmjs.org', '*.example.com:8443'] },
      git: { allowPush: true, allowRemotes: ['https://github.com/org/repo.git'] },
      env: { passthrough: ['OPENAI_API_KEY', 'ANTHROPIC_API_KEY'] },
      limits: { memory: '4g', cpus: '2', pidsLimit: 128 },
      trustedBaseline: path.resolve('/tmp/policies', './baseline.json'),
    });
  });

  it('rejects unknown keys, unsafe network modes and malformed values', () => {
    expect(() => parsePolicyObject({ version: 2 })).toThrow(/unsupported policy version/);
    expect(() => parsePolicyObject({ network: { mode: 'bridge' } })).toThrow(/not allowed in policy files/);
    expect(() => parsePolicyObject({ network: { mode: 'none', allowDomains: ['api.example.com'] } })).toThrow(
      /cannot be combined/,
    );
    expect(() => parsePolicyObject({ network: { mode: 'allowlist' } })).toThrow(/requires at least one/);
    expect(() => parsePolicyObject({ network: { allowDomains: ['localhost'] } })).toThrow(/Blocked/);
    expect(() => parsePolicyObject({ git: { allowPush: true } })).toThrow(/requires at least one allowRemotes/);
    expect(() => parsePolicyObject({ git: { allowRemotes: ['not-a-url'] } })).toThrow(/must start with/);
    expect(() => parsePolicyObject({ env: { passthrough: ['bad name'] } })).toThrow(/not a valid/);
    expect(() => parsePolicyObject({ env: { OPENAI_API_KEY: 'secret' } })).toThrow(/unknown key/);
    expect(() => parsePolicyObject({ limits: { memory: 'lots' } })).toThrow(/memory is invalid/);
    expect(() => parsePolicyObject({ limits: { cpus: 0 } })).toThrow(/cpus is invalid/);
    expect(() => parsePolicyObject({ limits: { pidsLimit: 1.5 } })).toThrow(/positive integer/);
    expect(() => parsePolicyObject({ profile: 'admin' })).toThrow(/must be "untrusted" or "trusted"/);
    expect(() => parsePolicyObject({ extra: true })).toThrow(/unknown key/);
    expect(() => parsePolicyObject([])).toThrow(/YAML mapping/);
  });

  it('loads a policy file relative to its directory and records a hash', async () => {
    const dir = await mkdtemp(path.join(os.tmpdir(), 'airlock-policy-'));
    const file = path.join(dir, 'policy.yaml');
    await writeFile(
      file,
      [
        'version: 1',
        'profile: trusted',
        'network:',
        '  mode: allowlist',
        '  allowDomains: [api.openai.com]',
        'env:',
        '  passthrough: [OPENAI_API_KEY]',
        'trustedBaseline: approved.json',
      ].join('\n'),
      'utf8',
    );
    const loaded = await loadPolicy(file);
    expect(loaded.path).toBe(path.resolve(file));
    expect(loaded.sha256).toMatch(/^[a-f0-9]{64}$/);
    expect(loaded.policy.network).toEqual({ mode: 'allowlist', allowDomains: ['api.openai.com'] });
    expect(loaded.policy.trustedBaseline).toBe(path.join(dir, 'approved.json'));
  });

  it('uses policy defaults while explicit CLI flags win', () => {
    const policy = parsePolicyObject({
      version: 1,
      profile: 'trusted',
      image: 'policy-agent:1',
      network: { mode: 'allowlist', allowDomains: ['api.openai.com'] },
      git: { allowPush: true, allowRemotes: ['https://github.com/org/repo.git'] },
      env: { passthrough: ['OPENAI_API_KEY'] },
      limits: { memory: '4g', cpus: '3', pidsLimit: 100 },
    });
    const fromPolicy = applyPolicyToRunOptions(policy, cliDefaults(), () => false);
    expect(fromPolicy).toMatchObject({
      profile: 'trusted',
      image: 'policy-agent:1',
      allowPush: true,
      allowRemote: ['https://github.com/org/repo.git'],
      allowDomain: ['api.openai.com'],
      env: ['OPENAI_API_KEY'],
      memory: '4g',
      cpus: '3',
      pidsLimit: 100,
    });

    const explicitProfile = (name: string) => name === 'profile' || name === 'allowDomain';
    const withOverrides = applyPolicyToRunOptions(
      policy,
      cliDefaults({ profile: 'untrusted', allowDomain: ['registry.npmjs.org'] }),
      explicitProfile,
    );
    expect(withOverrides.profile).toBe('untrusted');
    expect(withOverrides.allowDomain).toEqual(['registry.npmjs.org']);
    expect(withOverrides.image).toBe('policy-agent:1');

    expect(applyPolicyToRunOptions(null, cliDefaults(), () => false)).toEqual(cliDefaults());
  });

  it('audits the loaded policy hash during a dry-run', async () => {
    const repo = await mkdtemp(path.join(os.tmpdir(), 'airlock-policy-repo-'));
    await writeFile(path.join(repo, 'README.md'), '# Clean\n', 'utf8');
    const stateDir = await mkdtemp(path.join(os.tmpdir(), 'airlock-policy-state-'));
    const policyDir = await mkdtemp(path.join(os.tmpdir(), 'airlock-policy-file-'));
    const policyFile = path.join(policyDir, 'policy.yaml');
    await writeFile(policyFile, 'version: 1\nprofile: untrusted\n', 'utf8');
    const loaded = await loadPolicy(policyFile);
    const policyInputs = applyPolicyToRunOptions(loaded.policy, cliDefaults(), () => false);

    const result = await runAgent({
      repoPath: repo,
      agent: 'custom',
      command: 'echo',
      agentArgs: ['hello'],
      image: policyInputs.image,
      profile: 'untrusted',
      runtime: 'auto',
      stateDir,
      dryRun: true,
      policyInfo: { path: loaded.path, sha256: loaded.sha256 },
    });
    expect(await readFile(policyFile, 'utf8')).toContain('version: 1');
    const events = await readAuditLog(result.plan.auditPath);
    expect(events.map((event) => event.type)).toEqual([
      'session_created',
      'policy_loaded',
      'workspace_prepared',
      'sandbox_planned',
      'session_finished',
    ]);
    const policyEvent = events.find((event) => event.type === 'policy_loaded');
    expect(policyEvent?.data).toEqual({ runId: result.plan.runId, path: loaded.path, sha256: loaded.sha256 });
    expect(verifyAuditLog(events)).toMatchObject({ valid: true, events: 5 });
  });
});

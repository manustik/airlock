import { generateKeyPairSync } from 'node:crypto';
import { mkdtemp, readFile, readdir } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  installSignedRuleBundle,
  loadRules,
  signRuleBundle,
  verifySignedRuleBundle,
  type RuleBundlePayload,
} from '../src/index.js';

function keyPair() {
  return generateKeyPairSync('ed25519', {
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
}

function bundlePayload(): RuleBundlePayload {
  return {
    schemaVersion: 1,
    id: 'community-rules',
    version: '2026.12.20',
    issuedAt: '2026-12-20T00:00:00Z',
    rules: [
      {
        id: 'AIR-TEST-001',
        title: 'Test community rule',
        severity: 'high',
        category: 'prompt-injection',
        description: 'Detects a synthetic test phrase used only in tests.',
        pattern: '\\bairlock-community-test-phrase\\b',
        flags: 'i',
        appliesTo: ['text', 'repo'],
      },
    ],
  };
}

describe('signed community rule bundles', () => {
  it('verifies a valid Ed25519 signed bundle and installs its YAML rules for opt-in use', async () => {
    const keys = keyPair();
    const signed = signRuleBundle(bundlePayload(), keys.privateKey, 'test-key-1');
    const verification = verifySignedRuleBundle(signed, keys.publicKey);
    expect(verification.valid).toBe(true);
    expect(verification.ruleCount).toBe(1);
    expect(verification.bundle?.signature.keyId).toBe('test-key-1');

    const output = await mkdtemp(path.join(os.tmpdir(), 'airlock-feed-'));
    const installed = await installSignedRuleBundle(signed, keys.publicKey, output);
    expect(installed.ruleCount).toBe(1);
    expect((await readFile(installed.path, 'utf8')).length).toBeGreaterThan(0);
    const optInRules = await loadRules({ includeBuiltin: false, extraPaths: [output] });
    expect(optInRules.map((rule) => rule.id)).toEqual(['AIR-TEST-001']);
    // Bundled rules remain the default when no opt-in path is passed.
    const bundled = await loadRules();
    expect(bundled.some((rule) => rule.id === 'AIR-TEST-001')).toBe(false);
  });

  it('rejects tampered bundles, wrong keys and invalid rule definitions', async () => {
    const keys = keyPair();
    const other = keyPair();
    const signed = signRuleBundle(bundlePayload(), keys.privateKey);
    const tampered = {
      ...signed,
      rules: [{ ...signed.rules[0]!, title: 'Tampered title' }],
    };
    expect(verifySignedRuleBundle(tampered, keys.publicKey)).toMatchObject({
      valid: false,
      ruleCount: 0,
    });
    expect(verifySignedRuleBundle(signed, other.publicKey)).toMatchObject({
      valid: false,
      ruleCount: 0,
    });
    expect(verifySignedRuleBundle({ ...signed, signature: undefined }, keys.publicKey).valid).toBe(
      false,
    );
    expect(
      verifySignedRuleBundle({ ...signed, schemaVersion: 2 }, keys.publicKey).valid,
    ).toBe(false);

    const invalidPayload = bundlePayload();
    invalidPayload.rules = [
      { ...invalidPayload.rules[0]!, pattern: '([unterminated' },
    ];
    expect(() => signRuleBundle(invalidPayload, keys.privateKey)).toThrow(/invalid regex/i);

    const output = await mkdtemp(path.join(os.tmpdir(), 'airlock-feed-reject-'));
    await expect(
      installSignedRuleBundle(tampered, keys.publicKey, output),
    ).rejects.toThrow(/rejected/i);
    expect(await readdir(output)).toEqual([]);
  });
});

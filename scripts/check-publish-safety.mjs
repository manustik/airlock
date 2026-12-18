#!/usr/bin/env node
/**
 * Guard against accidental supply-chain or publishing hazards in the package
 * manifest. Run after `pnpm build` and before any manual npm publish/release.
 */
import { readFile, stat } from 'node:fs/promises';
import path from 'node:path';
import process from 'node:process';

const root = process.cwd();
const packageJsonPath = path.join(root, 'package.json');
const packageJson = JSON.parse(await readFile(packageJsonPath, 'utf8'));
const errors = [];

const FORBIDDEN_LIFECYCLE = [
  'preinstall',
  'install',
  'postinstall',
  'prepare',
  'prepack',
  'prepublish',
  'prepublishOnly',
  'postpack',
  'postpublish',
];

for (const lifecycle of FORBIDDEN_LIFECYCLE) {
  if (typeof packageJson.scripts?.[lifecycle] === 'string') {
    errors.push(
      `package.json defines forbidden lifecycle script "${lifecycle}". Published packages must be inert; run build/tests explicitly instead.`,
    );
  }
}

const files = Array.isArray(packageJson.files) ? packageJson.files : [];
if (files.length === 0) {
  errors.push('package.json must use a non-empty "files" allowlist.');
}
const forbiddenFileEntries = files.filter(
  (entry) =>
    entry === '*' ||
    entry === '**' ||
    entry.startsWith('.') ||
    /(?:^|\/)(?:\.env|scripts|test|src|\.github|examples)(?:\/|$)/.test(entry),
);
if (forbiddenFileEntries.length > 0) {
  errors.push(
    `package.json "files" contains overly broad or sensitive entries: ${forbiddenFileEntries.join(', ')}`,
  );
}
for (const required of ['dist', 'rules', 'README.md', 'LICENSE']) {
  if (!files.includes(required)) {
    errors.push(`package.json "files" must include "${required}".`);
  }
}

if (packageJson.bin?.airlock !== './dist/cli.js') {
  errors.push('package.json bin.airlock must point to ./dist/cli.js.');
}

const dependencyGroups = ['dependencies', 'devDependencies', 'optionalDependencies'];
for (const group of dependencyGroups) {
  for (const [name, version] of Object.entries(packageJson[group] ?? {})) {
    if (typeof version !== 'string') {
      errors.push(`Dependency ${group}.${name} has a non-string specifier.`);
      continue;
    }
    if (/^(file:|link:|git\+|github:|https?:)/i.test(version)) {
      errors.push(
        `Dependency ${group}.${name} uses a non-registry specifier "${version}"; pin registry versions only.`,
      );
    }
  }
}

const cliPath = path.join(root, 'dist', 'cli.js');
try {
  const info = await stat(cliPath);
  if (!info.isFile()) errors.push('dist/cli.js does not exist; run pnpm build first.');
  const header = (await readFile(cliPath, 'utf8')).slice(0, 64);
  if (!header.startsWith('#!/usr/bin/env node')) {
    errors.push('dist/cli.js is missing the node shebang.');
  }
} catch {
  errors.push('dist/cli.js does not exist; run pnpm build first.');
}

if (errors.length > 0) {
  console.error('Publish safety check failed:');
  for (const error of errors) console.error(`- ${error}`);
  process.exit(1);
}

console.log('Publish safety check passed: no lifecycle scripts, allowlisted files, registry-only dependencies, CLI binary present.');

import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

describe('documentation code snippets', () => {
  it('keeps JSON examples in the MCP client guide valid', async () => {
    const text = await readFile(path.join(repoRoot, 'docs', 'mcp-clients.md'), 'utf8');
    const blocks = [...text.matchAll(/```json\n([\s\S]*?)```/g)].map((match) => match[1] ?? '');
    expect(blocks.length).toBeGreaterThanOrEqual(4);
    for (const block of blocks) {
      const parsed = JSON.parse(block) as {
        mcpServers?: Record<string, { command?: string; args?: string[] }>;
        mcp?: Record<string, { command?: string[] }>;
      };
      const server = parsed.mcpServers?.airlock ?? parsed.mcp?.airlock;
      expect(server).toBeDefined();
      const args = 'args' in (server ?? {}) ? server?.args : server?.command;
      expect(args?.some((arg) => arg.endsWith('dist/cli.js'))).toBe(true);
    }
  });

  it('keeps the MCP guide linked from README', async () => {
    const readme = await readFile(path.join(repoRoot, 'README.md'), 'utf8');
    expect(readme).toContain('docs/mcp-clients.md');
  });
});

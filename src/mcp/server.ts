import { readFile, stat } from 'node:fs/promises';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { z } from 'zod';
import type { CompiledRule } from '../types.js';
import { wrapUntrustedContent } from '../core/envelope.js';
import {
  buildEmailUntrustedContent,
  emailRawSha256,
  sanitizeEmail,
} from '../core/sanitize-email.js';
import { sanitizeText } from '../core/sanitize-text.js';
import { buildUrlUntrustedContent, fetchUrlSanitized } from '../core/fetch-url.js';
import { scanRepo } from '../core/scan-repo.js';
import { formatFindingsForModel } from '../core/summary.js';
import { createHash } from 'node:crypto';
import { TOOL_VERSION } from '../version.js';

export interface McpServerOptions {
  rules: CompiledRule[];
}

const MAX_EMAIL_BYTES = 10_000_000;

export function createMcpServer(options: McpServerOptions): McpServer {
  const { rules } = options;
  const server = new McpServer({ name: 'airlock', version: TOOL_VERSION });

  server.registerTool(
    'safe_fetch',
    {
      title: 'Safe fetch URL',
      description:
        'Fetch an HTTP(S) URL with SSRF protection, sanitize hidden HTML/CSS/comments/invisible Unicode/Base64 instructions, and return the content wrapped as untrusted data. Use this instead of raw web fetching.',
      inputSchema: {
        url: z.string().min(1).describe('HTTP or HTTPS URL to fetch and sanitize'),
      },
    },
    async ({ url }) => {
      try {
        const result = await fetchUrlSanitized(url, { rules });
        const summary = formatFindingsForModel(result.findings);
        const envelope = buildUrlUntrustedContent(result);
        return {
          content: [
            {
              type: 'text' as const,
              text: `${summary}\n\n${envelope}`,
            },
          ],
        };
      } catch (error) {
        return {
          isError: true,
          content: [
            {
              type: 'text' as const,
              text: `Airlock safe_fetch error: ${(error as Error).message}`,
            },
          ],
        };
      }
    },
  );

  server.registerTool(
    'read_email',
    {
      title: 'Read sanitized email',
      description:
        'Read a local .eml file, strip hidden HTML/CSS/comments/invisible Unicode/Base64 instructions, scan text-like attachments in memory, report attachment risks while omitting attachment bodies, and return headers plus visible text wrapped as untrusted data.',
      inputSchema: {
        path: z.string().min(1).describe('Path to a local .eml file'),
      },
    },
    async ({ path }) => {
      try {
        const info = await stat(path);
        if (!info.isFile()) {
          throw new Error(`Not a file: ${path}`);
        }
        if (info.size > MAX_EMAIL_BYTES) {
          throw new Error(
            `Email file is too large (${info.size} bytes > ${MAX_EMAIL_BYTES} byte limit).`,
          );
        }
        const raw = await readFile(path, 'utf8');
        const result = await sanitizeEmail(raw, { rules, filePath: path });
        const summary = formatFindingsForModel(result.findings);
        const envelope = buildEmailUntrustedContent(
          result,
          path,
          emailRawSha256(raw),
        );
        return {
          content: [
            {
              type: 'text' as const,
              text: `${summary}\n\n${envelope}`,
            },
          ],
        };
      } catch (error) {
        return {
          isError: true,
          content: [
            {
              type: 'text' as const,
              text: `Airlock read_email error: ${(error as Error).message}`,
            },
          ],
        };
      }
    },
  );

  server.registerTool(
    'sanitize_text',
    {
      title: 'Sanitize untrusted text',
      description:
        'Sanitize arbitrary untrusted text: strip hidden Unicode, detect/redact Base64 instructions, detect prompt-injection patterns, and wrap the result as untrusted data.',
      inputSchema: {
        text: z.string().describe('Untrusted text to sanitize'),
        provenance: z
          .string()
          .optional()
          .describe('Optional source label for provenance metadata'),
      },
    },
    async ({ text, provenance }) => {
      try {
        const result = sanitizeText(text, { target: 'text', rules });
        const summary = formatFindingsForModel(result.findings);
        const hash = createHash('sha256').update(text).digest('hex');
        const envelope = wrapUntrustedContent({
          kind: 'text',
          content: result.text,
          provenance: provenance ?? 'text',
          sha256: hash,
          findingsSummary: `${result.findings.length} finding(s)`,
        });
        return {
          content: [
            {
              type: 'text' as const,
              text: `${summary}\n\n${envelope}`,
            },
          ],
        };
      } catch (error) {
        return {
          isError: true,
          content: [
            {
              type: 'text' as const,
              text: `Airlock sanitize_text error: ${(error as Error).message}`,
            },
          ],
        };
      }
    },
  );

  server.registerTool(
    'scan_repo',
    {
      title: 'Scan repository agent configs',
      description:
        'Scan a local repository for dangerous agent configs, hooks, auto-run tasks, hidden instructions, large .github scripts, and known IOCs. Returns trusted metadata-only findings.',
      inputSchema: {
        path: z
          .string()
          .min(1)
          .default('.')
          .describe('Path to a local repository directory'),
      },
    },
    async ({ path }) => {
      try {
        const result = await scanRepo(path, { rules });
        const summary = formatFindingsForModel(result.findings, {
          includeLocation: true,
        });
        const lines = [
          summary,
          `Scanned files: ${result.scannedFiles}; agent/config files: ${result.agentFiles.length}.`,
        ];
        if (result.warnings.length > 0) {
          lines.push(`Warnings: ${result.warnings.join(' | ')}`);
        }
        return {
          content: [
            {
              type: 'text' as const,
              text: lines.join('\n'),
            },
          ],
        };
      } catch (error) {
        return {
          isError: true,
          content: [
            {
              type: 'text' as const,
              text: `Airlock scan_repo error: ${(error as Error).message}`,
            },
          ],
        };
      }
    },
  );

  return server;
}

export async function runMcpServer(options: McpServerOptions): Promise<void> {
  const server = createMcpServer(options);
  const transport = new StdioServerTransport();
  await server.connect(transport);
}

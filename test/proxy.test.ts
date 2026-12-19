import { spawn } from 'node:child_process';
import http from 'node:http';
import net from 'node:net';
import { mkdtemp, readFile, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { EGRESS_PROXY_SCRIPT } from '../src/index.js';

async function getFreePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const server = net.createServer();
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const address = server.address();
      const port = typeof address === 'object' && address ? address.port : 0;
      server.close(() => resolve(port));
    });
  });
}

function waitForLog(logPath: string, needle: string, timeoutMs = 5000): Promise<void> {
  return new Promise((resolve, reject) => {
    const started = Date.now();
    const timer = setInterval(async () => {
      try {
        const content = await readFile(logPath, 'utf8');
        if (content.includes(needle)) {
          clearInterval(timer);
          resolve();
          return;
        }
      } catch {
        // File may not exist yet.
      }
      if (Date.now() - started > timeoutMs) {
        clearInterval(timer);
        reject(new Error(`Timed out waiting for "${needle}" in proxy log`));
      }
    }, 50);
  });
}

function proxyHttpRequest(
  proxyPort: number,
  absoluteUrl: string,
): Promise<{ statusCode?: number; body: string }> {
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        host: '127.0.0.1',
        port: proxyPort,
        method: 'GET',
        path: absoluteUrl,
        headers: { host: new URL(absoluteUrl).host },
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (chunk) => chunks.push(Buffer.from(chunk)));
        res.on('end', () =>
          resolve({
            statusCode: res.statusCode,
            body: Buffer.concat(chunks).toString('utf8'),
          }),
        );
      },
    );
    req.on('error', reject);
    req.end();
  });
}

describe('egress proxy sidecar script', () => {
  it('denies non-allowlisted hosts and private IP targets', async () => {
    const root = await mkdtemp(path.join(os.tmpdir(), 'airlock-proxy-test-'));
    const scriptPath = path.join(root, 'proxy.cjs');
    const logPath = path.join(root, 'egress.log');
    const proxyPort = await getFreePort();
    await writeFile(scriptPath, EGRESS_PROXY_SCRIPT, 'utf8');
    const child = spawn(process.execPath, [scriptPath], {
      env: {
        PATH: process.env.PATH ?? '',
        AIRLOCK_PROXY_ALLOW: 'example.com,127.0.0.1',
        AIRLOCK_PROXY_LOG: logPath,
        AIRLOCK_PROXY_PORT: String(proxyPort),
      },
      stdio: 'ignore',
    });
    try {
      await waitForLog(logPath, 'proxy_started');
      const deniedHost = await proxyHttpRequest(proxyPort, 'http://example.org/');
      expect(deniedHost.statusCode).toBe(403);
      expect(deniedHost.body).toContain('not in allowlist');
      // Private IP literals are blocked even if explicitly listed in the allowlist.
      const deniedPrivate = await proxyHttpRequest(proxyPort, 'http://127.0.0.1/');
      expect(deniedPrivate.statusCode).toBe(403);
      const log = await readFile(logPath, 'utf8');
      expect(log).toContain('"decision":"deny"');
      expect(log).toContain('example.org');
    } finally {
      child.kill('SIGKILL');
    }
  }, 15_000);
});

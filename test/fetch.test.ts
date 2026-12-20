import http from 'node:http';
import net from 'node:net';
import { describe, expect, it } from 'vitest';
import { createPinnedLookup, requestPinned } from '../src/index.js';

function listen(server: http.Server): Promise<number> {
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const address = server.address();
      resolve(typeof address === 'object' && address ? address.port : 0);
    });
  });
}

describe('pinned-IP URL fetching', () => {
  it('returns the validated IP and family from the lookup callback', async () => {
    const lookup = createPinnedLookup(['203.0.113.7']);
    const single = await new Promise<{ address: string | unknown; family?: number }>((resolve, reject) => {
      lookup('attacker.example', {}, (error, address, family) => {
        if (error) reject(error);
        else resolve({ address, family });
      });
    });
    expect(single).toEqual({ address: '203.0.113.7', family: 4 });

    const all = await new Promise<unknown>((resolve, reject) => {
      lookup('attacker.example', { all: true }, (error, addresses) => {
        if (error) reject(error);
        else resolve(addresses);
      });
    });
    expect(all).toEqual([{ address: '203.0.113.7', family: 4 }]);
  });

  it('rejects invalid pinned addresses', () => {
    expect(() => createPinnedLookup(['not-an-ip'])).toThrow();
    expect(() => createPinnedLookup([])).toThrow();
  });

  it('connects to the validated IP while keeping the URL host header', async () => {
    let seenHost = '';
    const server = http.createServer((request, response) => {
      seenHost = String(request.headers.host ?? '');
      response.writeHead(200, { 'content-type': 'text/plain' });
      response.end('pinned response body');
    });
    const port = await listen(server);
    try {
      const response = await requestPinned(
        new URL(`http://pinned.example.test:${port}/hello?x=1`),
        ['127.0.0.1'],
        {
          timeoutMs: 5000,
          headers: { accept: 'text/plain' },
        },
      );
      expect(response.status).toBe(200);
      expect(response.headers['content-type']).toBe('text/plain');
      const chunks: Buffer[] = [];
      for await (const chunk of response.stream) {
        chunks.push(Buffer.from(chunk as Uint8Array));
      }
      expect(Buffer.concat(chunks).toString('utf8')).toBe('pinned response body');
      expect(seenHost).toBe(`pinned.example.test:${port}`);
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });

  it('keeps family matching when both IPv4 and IPv6 addresses are pinned', async () => {
    const lookup = createPinnedLookup(['203.0.113.7', '2001:db8::7']);
    const v4 = await new Promise<unknown>((resolve, reject) => {
      lookup('example.test', { family: 4 }, (error, address, family) => {
        if (error) reject(error);
        else resolve({ address, family });
      });
    });
    const v6 = await new Promise<unknown>((resolve, reject) => {
      lookup('example.test', { family: 6 }, (error, address, family) => {
        if (error) reject(error);
        else resolve({ address, family });
      });
    });
    expect(v4).toEqual({ address: '203.0.113.7', family: 4 });
    expect(v6).toEqual({ address: '2001:db8::7', family: 6 });
    expect(net.isIP('2001:db8::7')).toBe(6);
  });
});

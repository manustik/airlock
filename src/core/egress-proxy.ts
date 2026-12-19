/**
 * Standalone Node.js forward proxy used by the Safe Runner egress sidecar.
 *
 * It runs inside a dedicated container attached to both an internal Docker
 * network (where the agent lives) and the default bridge network (for egress).
 * Agents have no route to the internet directly; they must use HTTP(S)_PROXY
 * pointing at this proxy. The proxy enforces an allowlist of host[:port]
 * entries (supporting *.example.com wildcards), blocks private/reserved IPs
 * and DNS responses resolving to them, and logs allow/deny decisions.
 */
export const EGRESS_PROXY_SCRIPT = String.raw`
const http = require('node:http');
const net = require('node:net');
const dns = require('node:dns');
const fs = require('node:fs');
const { URL } = require('node:url');

const allowRaw = process.env.AIRLOCK_PROXY_ALLOW || '';
const logPath = process.env.AIRLOCK_PROXY_LOG || '';
const port = Number(process.env.AIRLOCK_PROXY_PORT || 8080);

function log(event) {
  const line = JSON.stringify({ ts: new Date().toISOString(), ...event });
  if (logPath) {
    try {
      fs.appendFileSync(logPath, line + '\n');
    } catch {}
  }
  console.error(line);
}

function parseAllowlist(raw) {
  return raw
    .split(',')
    .map((entry) => entry.trim().toLowerCase())
    .filter(Boolean)
    .map((entry) => {
      let host = entry;
      let allowPort = null;
      const match = /^(\[[^\]]+\]|[^:]+)(?::(\d+))?$/.exec(entry);
      if (match) {
        host = match[1].replace(/^\[|\]$/g, '');
        allowPort = match[2] ? Number(match[2]) : null;
      }
      return { host, port: allowPort };
    });
}

const allowList = parseAllowlist(allowRaw);

function isPrivateIp(ip) {
  let addr = String(ip || '').toLowerCase().trim();
  if (addr.startsWith('[') && addr.endsWith(']')) addr = addr.slice(1, -1);
  if (addr.startsWith('::ffff:')) addr = addr.slice(7);
  if (net.isIPv4(addr)) {
    const parts = addr.split('.').map(Number);
    if (parts.some((part) => !Number.isFinite(part))) return true;
    const [a, b] = parts;
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    if (a >= 224) return true;
    return false;
  }
  if (net.isIPv6(addr)) {
    if (addr === '::' || addr === '::1') return true;
    if (/^(fc|fd|fe8|fe9|fea|feb|ff)/.test(addr)) return true;
    return false;
  }
  return true;
}

function isAllowed(host, targetPort) {
  const normalized = String(host || '').toLowerCase().replace(/\.$/, '');
  if (!normalized) return false;
  if (net.isIP(normalized) && isPrivateIp(normalized)) return false;
  return allowList.some((rule) => {
    if (rule.port !== null) {
      if (rule.port !== targetPort) return false;
    } else if (targetPort !== 80 && targetPort !== 443) {
      return false;
    }
    if (rule.host.startsWith('*.')) {
      const suffix = rule.host.slice(1);
      return normalized.endsWith(suffix) && normalized.length > suffix.length;
    }
    return normalized === rule.host;
  });
}

function resolveTarget(host, callback) {
  const normalized = String(host || '').toLowerCase().replace(/^\[|\]$/g, '');
  if (net.isIP(normalized)) {
    if (isPrivateIp(normalized)) {
      callback(new Error('target is a private/reserved IP address'));
      return;
    }
    callback(null, normalized);
    return;
  }
  dns.lookup(normalized, { all: true, verbatim: true }, (error, addresses) => {
    if (error || !Array.isArray(addresses) || addresses.length === 0) {
      callback(new Error('DNS resolution failed'));
      return;
    }
    for (const address of addresses) {
      if (isPrivateIp(address.address)) {
        callback(new Error('host resolves to a private/reserved IP address'));
        return;
      }
    }
    callback(null, addresses[0].address);
  });
}

function splitHostPort(value) {
  const raw = String(value || '').trim();
  const match = /^(\[[^\]]+\]|[^:]+):(\d+)$/.exec(raw);
  if (match) return [match[1], Number(match[2])];
  return [raw, 443];
}

function deny(socket, host, targetPort, reason) {
  log({ event: 'egress', decision: 'deny', host, port: targetPort, reason });
  try {
    socket.write(
      'HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nBlocked by Airlock egress policy: ' +
        reason +
        '\n',
    );
  } catch {}
  socket.destroy();
}

const server = http.createServer((req, res) => {
  let target;
  try {
    target = new URL(req.url);
  } catch {
    res.writeHead(400, { 'content-type': 'text/plain' });
    res.end('Invalid proxy request URL\n');
    return;
  }
  if (target.protocol !== 'http:') {
    res.writeHead(400, { 'content-type': 'text/plain' });
    res.end('Only plain HTTP requests and HTTPS CONNECT tunnels are supported\n');
    return;
  }
  const host = target.hostname.replace(/^\[|\]$/g, '').toLowerCase();
  const targetPort = Number(target.port || 80);
  if (!isAllowed(host, targetPort)) {
    log({ event: 'egress', decision: 'deny', host, port: targetPort, reason: 'not in allowlist' });
    res.writeHead(403, { 'content-type': 'text/plain' });
    res.end('Blocked by Airlock egress policy: host not in allowlist\n');
    return;
  }
  resolveTarget(host, (error, address) => {
    if (error) {
      log({ event: 'egress', decision: 'deny', host, port: targetPort, reason: error.message });
      res.writeHead(502, { 'content-type': 'text/plain' });
      res.end('Blocked by Airlock egress policy: ' + error.message + '\n');
      return;
    }
    const headers = { ...req.headers, host: target.host };
    const upstreamReq = http.request(
      {
        host: address,
        port: targetPort,
        method: req.method,
        path: target.pathname + target.search,
        headers,
      },
      (upstreamRes) => {
        log({ event: 'egress', decision: 'allow', host, port: targetPort, method: req.method });
        res.writeHead(upstreamRes.statusCode || 502, upstreamRes.headers);
        upstreamRes.pipe(res);
      },
    );
    upstreamReq.on('error', (err) => {
      log({ event: 'egress', decision: 'deny', host, port: targetPort, reason: err.message });
      if (!res.headersSent) res.writeHead(502, { 'content-type': 'text/plain' });
      res.end('Upstream error\n');
    });
    req.pipe(upstreamReq);
  });
});

server.on('connect', (req, clientSocket, head) => {
  const [rawHost, targetPort] = splitHostPort(req.url);
  const host = rawHost.replace(/^\[|\]$/g, '').toLowerCase();
  if (!isAllowed(host, targetPort)) {
    deny(clientSocket, host, targetPort, 'host not in allowlist');
    return;
  }
  resolveTarget(host, (error, address) => {
    if (error) {
      deny(clientSocket, host, targetPort, error.message);
      return;
    }
    const upstream = net.connect({ host: address, port: targetPort });
    upstream.setTimeout(30000, () => upstream.destroy());
    upstream.on('connect', () => {
      log({ event: 'egress', decision: 'allow', host, port: targetPort, method: 'CONNECT' });
      clientSocket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
      if (head && head.length > 0) upstream.write(head);
      upstream.pipe(clientSocket);
      clientSocket.pipe(upstream);
    });
    upstream.on('error', (err) => {
      deny(clientSocket, host, targetPort, err.message);
    });
    clientSocket.on('error', () => upstream.destroy());
  });
});

server.listen(port, '0.0.0.0', () => {
  log({ event: 'proxy_started', port, allowList });
});
`;

import { createHash } from 'node:crypto';
import { appendFile, mkdir, readFile, stat } from 'node:fs/promises';
import path from 'node:path';

export interface AuditEvent {
  seq: number;
  timestamp: string;
  type: string;
  data: Record<string, unknown>;
  prevHash: string;
  hash: string;
}

type AuditEventBody = Omit<AuditEvent, 'hash'>;

function stableStringify(value: unknown): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) {
    return `[${value.map((item) => stableStringify(item)).join(',')}]`;
  }
  const record = value as Record<string, unknown>;
  const keys = Object.keys(record).sort();
  return `{${keys
    .map((key) => `${JSON.stringify(key)}:${stableStringify(record[key])}`)
    .join(',')}}`;
}

export function computeAuditHash(event: AuditEventBody): string {
  return createHash('sha256')
    .update(
      `${event.seq}|${event.timestamp}|${event.type}|${event.prevHash}|${stableStringify(event.data)}`,
    )
    .digest('hex');
}

export async function readAuditLog(logPath: string): Promise<AuditEvent[]> {
  let raw = '';
  try {
    raw = await readFile(logPath, 'utf8');
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return [];
    throw error;
  }
  const events: AuditEvent[] = [];
  const lines = raw.split('\n').filter((line) => line.trim().length > 0);
  for (const [index, line] of lines.entries()) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(line);
    } catch (error) {
      throw new Error(
        `Audit log ${logPath} has invalid JSON on line ${index + 1}: ${(error as Error).message}`,
      );
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new Error(`Audit log ${logPath} has invalid event on line ${index + 1}`);
    }
    const event = parsed as AuditEvent;
    if (
      typeof event.seq !== 'number' ||
      typeof event.timestamp !== 'string' ||
      typeof event.type !== 'string' ||
      typeof event.prevHash !== 'string' ||
      typeof event.hash !== 'string' ||
      !event.data ||
      typeof event.data !== 'object'
    ) {
      throw new Error(`Audit log ${logPath} has malformed event on line ${index + 1}`);
    }
    events.push(event);
  }
  return events;
}

export async function appendAuditEvent(
  logPath: string,
  type: string,
  data: Record<string, unknown>,
): Promise<AuditEvent> {
  await mkdir(path.dirname(logPath), { recursive: true });
  let seq = 1;
  let prevHash = 'GENESIS';
  try {
    const info = await stat(logPath);
    if (info.size > 0) {
      const raw = await readFile(logPath, 'utf8');
      const lines = raw.split('\n').filter((line) => line.trim().length > 0);
      const lastLine = lines[lines.length - 1];
      if (lastLine) {
        const last = JSON.parse(lastLine) as AuditEvent;
        if (typeof last.seq !== 'number' || typeof last.hash !== 'string') {
          throw new Error(`Audit log ${logPath} has a malformed last event`);
        }
        seq = last.seq + 1;
        prevHash = last.hash;
      }
    }
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error;
  }
  const body: AuditEventBody = {
    seq,
    timestamp: new Date().toISOString(),
    type,
    data,
    prevHash,
  };
  const event: AuditEvent = { ...body, hash: computeAuditHash(body) };
  await appendFile(logPath, `${JSON.stringify(event)}\n`, { mode: 0o600 });
  return event;
}

export interface AuditVerification {
  valid: boolean;
  events: number;
  errors: string[];
}

export function verifyAuditLog(events: AuditEvent[]): AuditVerification {
  const errors: string[] = [];
  let expectedPrev = 'GENESIS';
  let expectedSeq = 1;
  for (const [index, event] of events.entries()) {
    if (event.seq !== expectedSeq) {
      errors.push(
        `Event ${index + 1}: expected seq ${expectedSeq}, got ${event.seq}`,
      );
    }
    if (event.prevHash !== expectedPrev) {
      errors.push(
        `Event ${event.seq} (${event.type}): prevHash does not match previous event hash`,
      );
    }
    const expectedHash = computeAuditHash({
      seq: event.seq,
      timestamp: event.timestamp,
      type: event.type,
      data: event.data,
      prevHash: event.prevHash,
    });
    if (event.hash !== expectedHash) {
      errors.push(`Event ${event.seq} (${event.type}): hash does not match content`);
    }
    expectedPrev = event.hash;
    expectedSeq = event.seq + 1;
  }
  return { valid: errors.length === 0, events: events.length, errors };
}

import { createHash } from 'node:crypto';
import { appendFile, mkdir, readdir, readFile, stat } from 'node:fs/promises';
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

export interface AuditRunSummary {
  runId: string;
  path: string;
  runDir: string;
  agent: string | null;
  profile: string | null;
  image: string | null;
  repoPath: string | null;
  createdAt: string | null;
  valid: boolean;
  events: number;
  eventTypes: string[];
  firstTimestamp: string | null;
  lastTimestamp: string | null;
  errors: string[];
}

export interface AuditRunList {
  schemaVersion: 1;
  generatedAt: string;
  root: string;
  count: number;
  runs: AuditRunSummary[];
}

async function findAuditLogs(rootDir: string): Promise<string[]> {
  const logs: string[] = [];
  const walk = async (directory: string): Promise<void> => {
    let entries;
    try {
      entries = await readdir(directory, { withFileTypes: true });
    } catch {
      return;
    }
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      if (entry.isSymbolicLink()) continue;
      const entryPath = path.join(directory, entry.name);
      if (entry.isDirectory()) {
        await walk(entryPath);
      } else if (entry.isFile() && entry.name === 'audit.jsonl') {
        logs.push(entryPath);
      }
    }
  };
  await walk(rootDir);
  return logs.sort((a, b) => a.localeCompare(b));
}

async function readRunMetadata(
  runDir: string,
): Promise<Record<string, unknown> | null> {
  try {
    const raw = await readFile(path.join(runDir, 'run.json'), 'utf8');
    const parsed = JSON.parse(raw) as unknown;
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : null;
  } catch {
    return null;
  }
}

function stringField(
  record: Record<string, unknown> | null,
  key: string,
): string | null {
  const value = record?.[key];
  return typeof value === 'string' && value.length > 0 ? value : null;
}

/** Collects summaries for every `audit.jsonl` under a state directory. */
export async function collectAuditRuns(
  rootPath: string,
): Promise<AuditRunSummary[]> {
  const root = path.resolve(rootPath);
  const logs = await findAuditLogs(root);
  const runs: AuditRunSummary[] = [];
  for (const logPath of logs) {
    const runDir = path.dirname(logPath);
    const metadata = await readRunMetadata(runDir);
    let valid = false;
    let events = 0;
    let eventTypes: string[] = [];
    let firstTimestamp: string | null = null;
    let lastTimestamp: string | null = null;
    let errors: string[] = [];
    let sessionData: Record<string, unknown> | null = null;
    try {
      const read = await readAuditLog(logPath);
      events = read.length;
      const verification = verifyAuditLog(read);
      valid = verification.valid;
      errors = verification.errors;
      eventTypes = [...new Set(read.map((event) => event.type))];
      firstTimestamp = read[0]?.timestamp ?? null;
      lastTimestamp = read[read.length - 1]?.timestamp ?? null;
      const session = read.find((event) => event.type === 'session_created');
      sessionData = session?.data ?? null;
    } catch (error) {
      errors = [error instanceof Error ? error.message : String(error)];
    }
    const runId =
      stringField(metadata, 'runId') ??
      stringField(sessionData, 'runId') ??
      path.basename(runDir);
    runs.push({
      runId,
      path: logPath,
      runDir,
      agent: stringField(metadata, 'agent') ?? stringField(sessionData, 'agent'),
      profile:
        stringField(metadata, 'profile') ?? stringField(sessionData, 'profile'),
      image: stringField(metadata, 'image') ?? stringField(sessionData, 'image'),
      repoPath:
        stringField(metadata, 'repoPath') ??
        stringField(sessionData, 'repoPath'),
      createdAt:
        stringField(metadata, 'createdAt') ??
        stringField(metadata, 'timestamp') ??
        firstTimestamp,
      valid,
      events,
      eventTypes,
      firstTimestamp,
      lastTimestamp,
      errors,
    });
  }
  return runs;
}

export function buildAuditRunList(
  rootPath: string,
  runs: AuditRunSummary[],
): AuditRunList {
  return {
    schemaVersion: 1,
    generatedAt: new Date().toISOString(),
    root: path.resolve(rootPath),
    count: runs.length,
    runs,
  };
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

import { generateAgentSbom } from './sbom.js';

export interface ConfigChangeSummary {
  added: string[];
  changed: string[];
  removed: string[];
}

export interface ConfigWatcherOptions {
  intervalMs?: number;
  onChange: (changes: ConfigChangeSummary) => void | Promise<void>;
}

export function hasConfigChanges(changes: ConfigChangeSummary): boolean {
  return (
    changes.added.length > 0 ||
    changes.changed.length > 0 ||
    changes.removed.length > 0
  );
}

export async function snapshotAgentConfig(
  rootPath: string,
): Promise<Map<string, string>> {
  const sbom = await generateAgentSbom(rootPath);
  return new Map(sbom.entries.map((entry) => [entry.path, entry.sha256]));
}

export function diffConfigSnapshots(
  baseline: Map<string, string>,
  current: Map<string, string>,
): ConfigChangeSummary {
  const added: string[] = [];
  const changed: string[] = [];
  const removed: string[] = [];
  for (const [filePath, sha256] of current) {
    const previous = baseline.get(filePath);
    if (previous === undefined) added.push(filePath);
    else if (previous !== sha256) changed.push(filePath);
  }
  for (const filePath of baseline.keys()) {
    if (!current.has(filePath)) removed.push(filePath);
  }
  added.sort();
  changed.sort();
  removed.sort();
  return { added, changed, removed };
}

/**
 * Poll the repository's agent surfaces and invoke `onChange` when a file is
 * added, changed or removed compared with the baseline snapshot. Polling
 * avoids platform-specific fs.watch behavior and works for copied workspaces.
 */
export function startConfigWatcher(
  rootPath: string,
  baseline: Map<string, string>,
  options: ConfigWatcherOptions,
): { stop(): Promise<void> } {
  const intervalMs = Math.max(10, options.intervalMs ?? 1000);
  let stopped = false;
  let timer: NodeJS.Timeout | undefined;
  let active: Promise<void> | undefined;
  let previous = new Map(baseline);

  const tick = (): void => {
    if (stopped) return;
    active = (async () => {
      try {
        const current = await snapshotAgentConfig(rootPath);
        const changes = diffConfigSnapshots(previous, current);
        if (hasConfigChanges(changes)) {
          previous = current;
          await options.onChange(changes);
        }
      } catch {
        // A transient read error is retried on the next poll.
      } finally {
        active = undefined;
        if (!stopped) timer = setTimeout(tick, intervalMs);
      }
    })();
  };

  timer = setTimeout(tick, intervalMs);
  return {
    async stop(): Promise<void> {
      stopped = true;
      if (timer !== undefined) {
        clearTimeout(timer);
        timer = undefined;
      }
      if (active) await active;
    },
  };
}

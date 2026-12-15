import fs from "node:fs";
import path from "node:path";

export interface AuditEntry {
  timestamp: string;
  tool: string;
  status: "ok" | "denied" | "error";
  target?: string;
  detail?: string;
}

export class AuditLogger {
  private readonly logPath?: string;

  constructor(logPath?: string) {
    this.logPath = logPath;
    if (this.logPath) {
      fs.mkdirSync(path.dirname(this.logPath), { recursive: true });
    }
  }

  log(entry: Omit<AuditEntry, "timestamp">): void {
    const record: AuditEntry = {
      timestamp: new Date().toISOString(),
      ...entry,
    };
    const line = JSON.stringify(record);

    if (this.logPath) {
      try {
        fs.appendFileSync(this.logPath, line + "\n", "utf8");
      } catch {
        // Never crash the MCP server if audit log write fails
      }
    }
  }
}

export interface AuditSummary {
  totalCalls: number;
  byStatus: { ok: number; denied: number; error: number };
  byTool: Record<string, number>;
  recentDenied: AuditEntry[];
  topTargets: Array<{ target: string; count: number }>;
}

export function summarizeAuditLog(logPath: string): AuditSummary {
  const raw = fs.readFileSync(logPath, "utf8");
  const lines = raw.split(/\r?\n/).filter((l) => l.trim().length > 0);

  const byStatus = { ok: 0, denied: 0, error: 0 };
  const byTool: Record<string, number> = {};
  const targetCounts = new Map<string, number>();
  const deniedEntries: AuditEntry[] = [];

  for (const line of lines) {
    let entry: AuditEntry;
    try {
      entry = JSON.parse(line) as AuditEntry;
    } catch {
      continue;
    }

    if (entry.status === "ok" || entry.status === "denied" || entry.status === "error") {
      byStatus[entry.status]++;
    }
    byTool[entry.tool] = (byTool[entry.tool] ?? 0) + 1;
    if (entry.target) {
      targetCounts.set(entry.target, (targetCounts.get(entry.target) ?? 0) + 1);
    }
    if (entry.status === "denied") {
      deniedEntries.push(entry);
    }
  }

  const topTargets = Array.from(targetCounts.entries())
    .sort((a, b) => b[1] - a[1])
    .slice(0, 10)
    .map(([target, count]) => ({ target, count }));

  return {
    totalCalls: byStatus.ok + byStatus.denied + byStatus.error,
    byStatus,
    byTool,
    recentDenied: deniedEntries.slice(-10),
    topTargets,
  };
}

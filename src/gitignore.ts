import fs from "node:fs";
import path from "node:path";

interface IgnoreRule {
  negated: boolean;
  dirOnly: boolean;
  regex: RegExp;
}

const IGNORE_FILENAMES = [".gitignore", ".safe-fs-ignore"] as const;

function patternToRegex(pattern: string, anchored: boolean): RegExp {
  let out = anchored ? "^" : "(^|/)";
  for (let i = 0; i < pattern.length; i++) {
    const ch = pattern[i];
    if (ch === "*") {
      if (pattern[i + 1] === "*") {
        out += ".*";
        i++;
        if (pattern[i + 1] === "/") i++;
      } else {
        out += "[^/]*";
      }
    } else if (ch === "?") {
      out += "[^/]";
    } else if (/[.+^${}()|[\]\\]/.test(ch)) {
      out += "\\" + ch;
    } else {
      out += ch;
    }
  }
  out += "(/|$)";
  return new RegExp(out, process.platform === "win32" ? "i" : "");
}

function parseIgnoreFile(filePath: string): IgnoreRule[] {
  if (!fs.existsSync(filePath)) return [];
  let raw: string;
  try {
    raw = fs.readFileSync(filePath, "utf8");
  } catch {
    return [];
  }

  const rules: IgnoreRule[] = [];
  for (const rawLine of raw.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;

    let negated = false;
    let pattern = line;
    if (pattern.startsWith("!")) {
      negated = true;
      pattern = pattern.slice(1);
    }

    let dirOnly = false;
    if (pattern.endsWith("/")) {
      dirOnly = true;
      pattern = pattern.slice(0, -1);
    }

    let anchored = false;
    if (pattern.startsWith("/")) {
      anchored = true;
      pattern = pattern.slice(1);
    } else if (pattern.includes("/")) {
      anchored = true;
    }

    if (!pattern) continue;
    rules.push({
      negated,
      dirOnly,
      regex: patternToRegex(pattern, anchored),
    });
  }
  return rules;
}

/**
 * Supports root and nested `.gitignore` and `.safe-fs-ignore` files.
 * Rules in a subdirectory apply only to paths beneath that subdirectory.
 */
export class GitignoreFilter {
  private readonly rootDir: string;
  private readonly enabled: boolean;
  private readonly dirRulesCache = new Map<string, IgnoreRule[]>();

  constructor(rootDir: string, enabled: boolean) {
    this.rootDir = rootDir;
    this.enabled = enabled;
    if (enabled) {
      this.loadDirRules("");
    }
  }

  private loadDirRules(relDirPosix: string): IgnoreRule[] {
    const cached = this.dirRulesCache.get(relDirPosix);
    if (cached) return cached;

    const absDir = relDirPosix ? path.join(this.rootDir, ...relDirPosix.split("/")) : this.rootDir;
    const combined: IgnoreRule[] = [];
    for (const filename of IGNORE_FILENAMES) {
      combined.push(...parseIgnoreFile(path.join(absDir, filename)));
    }
    this.dirRulesCache.set(relDirPosix, combined);
    return combined;
  }

  isIgnored(relativePosixPath: string, isDirectory: boolean): boolean {
    if (!this.enabled) return false;
    const clean = relativePosixPath.replace(/\\/g, "/").replace(/^\/+|\/+$/g, "");
    if (!clean || clean === ".") return false;

    const segments = clean.split("/");
    let ignored = false;

    // Evaluate rules from root ("") down through every parent directory of the target
    for (let depth = 0; depth < segments.length; depth++) {
      const scopeDir = depth === 0 ? "" : segments.slice(0, depth).join("/");
      const rules = this.loadDirRules(scopeDir);
      if (rules.length === 0) continue;

      const relToScope = depth === 0 ? clean : segments.slice(depth).join("/");
      for (const rule of rules) {
        if (rule.dirOnly && !isDirectory) {
          if (!rule.regex.test(relToScope + "/")) continue;
        } else if (!rule.regex.test(relToScope)) {
          continue;
        }
        ignored = !rule.negated;
      }
    }

    return ignored;
  }
}

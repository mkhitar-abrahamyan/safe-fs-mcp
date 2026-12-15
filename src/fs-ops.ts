import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { TRASH_DIR_NAME } from "./config.js";
import { GitignoreFilter } from "./gitignore.js";
import { redactSecretsText } from "./redact.js";
import { PathSandbox, SandboxError } from "./sandbox.js";

export interface DirectoryEntryInfo {
  name: string;
  path: string;
  type: "file" | "directory" | "symlink" | "other";
  size?: number;
}

export interface StatInfo {
  path: string;
  exists: boolean;
  type?: "file" | "directory" | "symlink" | "other";
  size?: number;
  modifiedAt?: string;
  createdAt?: string;
}

export interface TrashMetadata {
  id: string;
  originalRelativePath: string;
  deletedAt: string;
  type: "file" | "directory";
  sizeBytes?: number;
}

export interface DeleteResult {
  mode: "trash" | "permanent";
  path: string;
  trashId?: string;
  prunedTrashIds?: string[];
}

export interface SearchMatch {
  path: string;
  line?: number;
  snippet?: string;
  contextBefore?: string[];
  contextAfter?: string[];
}

export interface BatchReadItem {
  path: string;
  content?: string;
  totalLines?: number;
  sha256?: string;
  redactedCount?: number;
  error?: string;
}

export interface PatchEdit {
  oldText: string;
  newText: string;
  replaceAll?: boolean;
}

export interface ImageReadResult {
  path: string;
  mimeType: string;
  sizeBytes: number;
  base64: string;
}

const IMAGE_MIME_BY_EXT: Record<string, string> = {
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".jpeg": "image/jpeg",
  ".webp": "image/webp",
  ".gif": "image/gif",
};

const DEFAULT_IGNORE_DIRS = new Set(["node_modules", ".git", TRASH_DIR_NAME]);

function sha256Hex(content: string): string {
  return crypto.createHash("sha256").update(content, "utf8").digest("hex");
}

function assertExpectedHash(filePath: string, currentContent: string, expectedHash?: string): void {
  if (!expectedHash) return;
  const actual = sha256Hex(currentContent);
  const expected = expectedHash.trim().toLowerCase();
  if (expected.length < 8 || !actual.startsWith(expected)) {
    throw new SandboxError(
      "HASH_MISMATCH",
      `Conflict on "${filePath}": file has changed since last read (expected hash "${expectedHash}", actual "${actual.slice(0, 12)}..."). Re-read the file before editing.`
    );
  }
}

function buildCompactDiff(oldText: string, newText: string, relPath: string, maxLines = 80): string {
  const oldLines = oldText.split(/\r?\n/);
  const newLines = newText.split(/\r?\n/);

  let start = 0;
  while (start < oldLines.length && start < newLines.length && oldLines[start] === newLines[start]) {
    start++;
  }

  let oldEnd = oldLines.length - 1;
  let newEnd = newLines.length - 1;
  while (oldEnd >= start && newEnd >= start && oldLines[oldEnd] === newLines[newEnd]) {
    oldEnd--;
    newEnd--;
  }

  const ctxStart = Math.max(0, start - 2);
  const ctxOldEnd = Math.min(oldLines.length - 1, oldEnd + 2);
  const ctxNewEnd = Math.min(newLines.length - 1, newEnd + 2);

  const out: string[] = [
    `--- a/${relPath}`,
    `+++ b/${relPath}`,
    `@@ -${ctxStart + 1},${Math.max(0, ctxOldEnd - ctxStart + 1)} +${ctxStart + 1},${Math.max(0, ctxNewEnd - ctxStart + 1)} @@`,
  ];

  for (let i = ctxStart; i < start; i++) {
    out.push(` ${oldLines[i]}`);
  }
  for (let i = start; i <= oldEnd; i++) {
    out.push(`-${oldLines[i]}`);
  }
  for (let i = start; i <= newEnd; i++) {
    out.push(`+${newLines[i]}`);
  }
  for (let i = oldEnd + 1; i <= ctxOldEnd; i++) {
    out.push(` ${oldLines[i]}`);
  }

  if (out.length > maxLines) {
    return out.slice(0, maxLines).join("\n") + `\n... (${out.length - maxLines} more diff lines truncated)`;
  }
  return out.join("\n");
}

function computePathSizeBytes(targetPath: string): number {
  try {
    const stat = fs.lstatSync(targetPath);
    if (stat.isFile()) return stat.size;
    if (stat.isDirectory()) {
      let total = 0;
      for (const entry of fs.readdirSync(targetPath)) {
        total += computePathSizeBytes(path.join(targetPath, entry));
      }
      return total;
    }
    return 0;
  } catch {
    return 0;
  }
}

/**
 * Atomic file write: writes to a temporary file in the same directory and renames it into place.
 */
function writeAtomic(targetPath: string, content: string): void {
  const dir = path.dirname(targetPath);
  const tmpName = `.safe-fs-tmp-${process.pid}-${crypto.randomBytes(6).toString("hex")}`;
  const tmpPath = path.join(dir, tmpName);
  try {
    fs.writeFileSync(tmpPath, content, { encoding: "utf8", flag: "wx" });
    fs.renameSync(tmpPath, targetPath);
  } catch (err) {
    try {
      if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
    } catch {
      // ignore cleanup error
    }
    throw err;
  }
}

function simpleGlobMatch(fileNameOrRelPath: string, globPattern: string): boolean {
  const normalized = globPattern.replace(/\\/g, "/");
  let regexStr = "^";
  for (let i = 0; i < normalized.length; i++) {
    const ch = normalized[i];
    if (ch === "*") {
      if (normalized[i + 1] === "*") {
        regexStr += ".*";
        i++;
      } else {
        regexStr += "[^/]*";
      }
    } else if (ch === "?") {
      regexStr += "[^/]";
    } else if (/[.+^${}()|[\]\\]/.test(ch)) {
      regexStr += "\\" + ch;
    } else {
      regexStr += ch;
    }
  }
  regexStr += "$";
  const regex = new RegExp(regexStr, process.platform === "win32" ? "i" : "");
  const target = normalized.includes("/")
    ? fileNameOrRelPath.replace(/\\/g, "/")
    : path.basename(fileNameOrRelPath);
  return regex.test(target);
}

export function statPath(sandbox: PathSandbox, targetPath: string): StatInfo {
  const resolved = sandbox.resolvePath(targetPath, { allowRoot: true });
  const rel = sandbox.toRelativePath(resolved);
  if (!fs.existsSync(resolved)) {
    return { path: rel, exists: false };
  }
  const stat = fs.lstatSync(resolved);
  const type: StatInfo["type"] = stat.isSymbolicLink()
    ? "symlink"
    : stat.isDirectory()
      ? "directory"
      : stat.isFile()
        ? "file"
        : "other";
  return {
    path: rel,
    exists: true,
    type,
    size: stat.size,
    modifiedAt: stat.mtime.toISOString(),
    createdAt: stat.birthtime.toISOString(),
  };
}

export function listDirectory(sandbox: PathSandbox, targetPath = "."): DirectoryEntryInfo[] {
  const resolved = sandbox.resolvePath(targetPath, { allowRoot: true });
  const stat = fs.statSync(resolved);
  if (!stat.isDirectory()) {
    throw new Error(`Not a directory: "${targetPath}"`);
  }

  const entries = fs.readdirSync(resolved, { withFileTypes: true });
  const results: DirectoryEntryInfo[] = [];

  for (const entry of entries) {
    const absPath = path.join(resolved, entry.name);
    if (!sandbox.isEntrySafeToExpose(absPath)) {
      continue;
    }

    let type: DirectoryEntryInfo["type"] = "other";
    let size: number | undefined;
    if (entry.isSymbolicLink()) {
      type = "symlink";
    } else if (entry.isDirectory()) {
      type = "directory";
    } else if (entry.isFile()) {
      type = "file";
      try {
        size = fs.statSync(absPath).size;
      } catch {
        // ignore stat race
      }
    }

    results.push({
      name: entry.name,
      path: sandbox.toRelativePath(absPath),
      type,
      ...(size !== undefined ? { size } : {}),
    });
  }

  results.sort((a, b) => {
    if (a.type === "directory" && b.type !== "directory") return -1;
    if (a.type !== "directory" && b.type === "directory") return 1;
    return a.name.localeCompare(b.name);
  });

  return results;
}

export function directoryTree(
  sandbox: PathSandbox,
  targetPath = ".",
  maxDepth?: number,
  maxEntries = 500
): { tree: string; truncated: boolean } {
  const resolved = sandbox.resolvePath(targetPath, { allowRoot: true });
  const stat = fs.statSync(resolved);
  if (!stat.isDirectory()) {
    throw new Error(`Not a directory: "${targetPath}"`);
  }

  const gitignore = new GitignoreFilter(sandbox.rootRealPath, sandbox.config.respectGitignore);
  const effectiveMaxDepth = Math.min(maxDepth ?? sandbox.config.maxDepth, sandbox.config.maxDepth);
  const lines: string[] = [sandbox.toRelativePath(resolved)];
  let count = 0;
  let truncated = false;

  function walk(dir: string, depth: number, prefix: string): void {
    if (depth >= effectiveMaxDepth || truncated) return;

    const rawEntries = fs.readdirSync(dir, { withFileTypes: true });
    const visible = rawEntries.filter((entry) => {
      if (entry.isDirectory() && DEFAULT_IGNORE_DIRS.has(entry.name)) {
        return false;
      }
      const abs = path.join(dir, entry.name);
      if (!sandbox.isEntrySafeToExpose(abs)) return false;
      if (gitignore.isIgnored(sandbox.toRelativePath(abs), entry.isDirectory())) {
        return false;
      }
      return true;
    });

    visible.sort((a, b) => {
      if (a.isDirectory() && !b.isDirectory()) return -1;
      if (!a.isDirectory() && b.isDirectory()) return 1;
      return a.name.localeCompare(b.name);
    });

    for (let i = 0; i < visible.length; i++) {
      if (count >= maxEntries) {
        truncated = true;
        return;
      }
      const entry = visible[i];
      const isLast = i === visible.length - 1;
      const connector = isLast ? "└── " : "├── ";
      const suffix = entry.isDirectory() ? "/" : "";
      lines.push(`${prefix}${connector}${entry.name}${suffix}`);
      count++;

      // Never recurse into symlinks to avoid cycles or escapes
      if (entry.isDirectory() && !entry.isSymbolicLink()) {
        const nextPrefix = prefix + (isLast ? "    " : "│   ");
        walk(path.join(dir, entry.name), depth + 1, nextPrefix);
      }
    }
  }

  walk(resolved, 0, "");
  return { tree: lines.join("\n"), truncated };
}

export function readFileContent(
  sandbox: PathSandbox,
  targetPath: string,
  startLine?: number,
  endLine?: number
): {
  path: string;
  content: string;
  totalLines: number;
  startLine: number;
  endLine: number;
  sha256: string;
  redactedCount: number;
} {
  const resolved = sandbox.resolvePath(targetPath, { allowRoot: false });
  const stat = fs.statSync(resolved);
  if (!stat.isFile()) {
    throw new Error(`Not a file: "${targetPath}"`);
  }
  sandbox.assertFileSizeWithinLimit(stat.size, `File "${targetPath}"`);

  const raw = fs.readFileSync(resolved, "utf8");
  const lines = raw.split(/\r?\n/);
  const totalLines = lines.length;

  const s = Math.max(1, startLine ?? 1);
  const e = Math.min(totalLines, endLine ?? totalLines);
  if (s > e && totalLines > 0) {
    throw new Error(`Invalid line range: startLine (${s}) > endLine (${e}).`);
  }

  const sliced = lines.slice(s - 1, e).join("\n");
  const redacted = redactSecretsText(sliced, sandbox.config.redactSecrets);
  return {
    path: sandbox.toRelativePath(resolved),
    content: redacted.text,
    totalLines,
    startLine: s,
    endLine: e,
    sha256: sha256Hex(raw),
    redactedCount: redacted.redactedCount,
  };
}

export function readImageFile(sandbox: PathSandbox, targetPath: string): ImageReadResult {
  const resolved = sandbox.resolvePath(targetPath, { allowRoot: false });
  const stat = fs.statSync(resolved);
  if (!stat.isFile()) {
    throw new Error(`Not a file: "${targetPath}"`);
  }
  sandbox.assertFileSizeWithinLimit(stat.size, `Image "${targetPath}"`);

  const ext = path.extname(resolved).toLowerCase();
  const mimeType = IMAGE_MIME_BY_EXT[ext];
  if (!mimeType) {
    throw new Error(
      `Unsupported image extension "${ext}". Supported: ${Object.keys(IMAGE_MIME_BY_EXT).join(", ")}`
    );
  }

  const buf = fs.readFileSync(resolved);
  return {
    path: sandbox.toRelativePath(resolved),
    mimeType,
    sizeBytes: buf.length,
    base64: buf.toString("base64"),
  };
}

export function readMultipleFiles(sandbox: PathSandbox, paths: string[]): BatchReadItem[] {
  if (paths.length > 20) {
    throw new Error("read_multiple_files accepts at most 20 paths per call.");
  }
  return paths.map((p) => {
    try {
      const res = readFileContent(sandbox, p);
      return {
        path: res.path,
        content: res.content,
        totalLines: res.totalLines,
        sha256: res.sha256,
        ...(res.redactedCount > 0 ? { redactedCount: res.redactedCount } : {}),
      };
    } catch (err) {
      return {
        path: p,
        error:
          err instanceof SandboxError
            ? `[${err.code}] ${err.message}`
            : err instanceof Error
              ? err.message
              : String(err),
      };
    }
  });
}

export function writeFileContent(
  sandbox: PathSandbox,
  targetPath: string,
  content: string,
  createParents = true,
  dryRun = false,
  expectedHash?: string
): { path: string; bytesWritten: number; existed: boolean; dryRun: boolean; sha256: string } {
  const bytes = Buffer.byteLength(content, "utf8");
  sandbox.assertFileSizeWithinLimit(bytes, `Content for "${targetPath}"`);

  const resolved = sandbox.resolvePath(targetPath, { allowRoot: false, mutating: true });
  const parentDir = path.dirname(resolved);
  sandbox.resolvePath(parentDir, { allowRoot: true, mutating: true });

  const existed = fs.existsSync(resolved);
  if (existed) {
    sandbox.assertNotHardlinked(resolved);
    if (expectedHash) {
      const current = fs.readFileSync(resolved, "utf8");
      assertExpectedHash(sandbox.toRelativePath(resolved), current, expectedHash);
    }
  } else if (expectedHash) {
    throw new SandboxError(
      "HASH_MISMATCH",
      `Expected hash "${expectedHash}" for "${targetPath}", but the file does not exist.`
    );
  }

  const newHash = sha256Hex(content);
  if (dryRun) {
    return {
      path: sandbox.toRelativePath(resolved),
      bytesWritten: bytes,
      existed,
      dryRun: true,
      sha256: newHash,
    };
  }

  sandbox.consumeWriteQuota();

  if (createParents) {
    fs.mkdirSync(parentDir, { recursive: true });
  }

  writeAtomic(resolved, content);
  return {
    path: sandbox.toRelativePath(resolved),
    bytesWritten: bytes,
    existed,
    dryRun: false,
    sha256: newHash,
  };
}

export function editFileContent(
  sandbox: PathSandbox,
  targetPath: string,
  oldText: string,
  newText: string,
  replaceAll = false,
  dryRun = false,
  expectedHash?: string
): { path: string; replacements: number; dryRun: boolean; sha256: string; diff: string } {
  if (oldText.length === 0) {
    throw new Error("oldText must not be empty.");
  }

  const resolved = sandbox.resolvePath(targetPath, { allowRoot: false, mutating: true });
  sandbox.assertNotHardlinked(resolved);
  const stat = fs.statSync(resolved);
  if (!stat.isFile()) {
    throw new Error(`Not a file: "${targetPath}"`);
  }
  sandbox.assertFileSizeWithinLimit(stat.size, `File "${targetPath}"`);

  const current = fs.readFileSync(resolved, "utf8");
  const relPath = sandbox.toRelativePath(resolved);
  assertExpectedHash(relPath, current, expectedHash);

  const occurrences = current.split(oldText).length - 1;
  if (occurrences === 0) {
    throw new Error(`Target text not found in "${targetPath}".`);
  }
  if (!replaceAll && occurrences > 1) {
    throw new Error(
      `Target text matched ${occurrences} times in "${targetPath}". Provide more context or set replaceAll=true.`
    );
  }

  const updated = replaceAll ? current.split(oldText).join(newText) : current.replace(oldText, newText);
  sandbox.assertFileSizeWithinLimit(Buffer.byteLength(updated, "utf8"), `Updated "${targetPath}"`);

  const replacements = replaceAll ? occurrences : 1;
  const newHash = sha256Hex(updated);
  const diff = buildCompactDiff(current, updated, relPath);

  if (dryRun) {
    return {
      path: relPath,
      replacements,
      dryRun: true,
      sha256: newHash,
      diff,
    };
  }

  sandbox.consumeWriteQuota();
  writeAtomic(resolved, updated);
  return {
    path: relPath,
    replacements,
    dryRun: false,
    sha256: newHash,
    diff,
  };
}

export function patchFileContent(
  sandbox: PathSandbox,
  targetPath: string,
  edits: PatchEdit[],
  dryRun = false,
  expectedHash?: string
): {
  path: string;
  editsApplied: number;
  totalReplacements: number;
  dryRun: boolean;
  sha256: string;
  diff: string;
} {
  if (edits.length === 0) {
    throw new Error("edits array must not be empty.");
  }

  const resolved = sandbox.resolvePath(targetPath, { allowRoot: false, mutating: true });
  sandbox.assertNotHardlinked(resolved);
  const stat = fs.statSync(resolved);
  if (!stat.isFile()) {
    throw new Error(`Not a file: "${targetPath}"`);
  }
  sandbox.assertFileSizeWithinLimit(stat.size, `File "${targetPath}"`);

  const original = fs.readFileSync(resolved, "utf8");
  const relPath = sandbox.toRelativePath(resolved);
  assertExpectedHash(relPath, original, expectedHash);

  let working = original;
  let totalReplacements = 0;

  for (let i = 0; i < edits.length; i++) {
    const { oldText, newText, replaceAll = false } = edits[i];
    if (!oldText) {
      throw new Error(`Edit #${i + 1}: oldText must not be empty.`);
    }
    const occurrences = working.split(oldText).length - 1;
    if (occurrences === 0) {
      throw new Error(`Edit #${i + 1}: target text not found in "${targetPath}". No changes were written.`);
    }
    if (!replaceAll && occurrences > 1) {
      throw new Error(
        `Edit #${i + 1}: target text matched ${occurrences} times in "${targetPath}". Provide more context or set replaceAll=true. No changes were written.`
      );
    }
    working = replaceAll ? working.split(oldText).join(newText) : working.replace(oldText, newText);
    totalReplacements += replaceAll ? occurrences : 1;
  }

  sandbox.assertFileSizeWithinLimit(Buffer.byteLength(working, "utf8"), `Patched "${targetPath}"`);

  const newHash = sha256Hex(working);
  const diff = buildCompactDiff(original, working, relPath);

  if (dryRun) {
    return {
      path: relPath,
      editsApplied: edits.length,
      totalReplacements,
      dryRun: true,
      sha256: newHash,
      diff,
    };
  }

  sandbox.consumeWriteQuota();
  writeAtomic(resolved, working);
  return {
    path: relPath,
    editsApplied: edits.length,
    totalReplacements,
    dryRun: false,
    sha256: newHash,
    diff,
  };
}

export function createDirectory(sandbox: PathSandbox, targetPath: string): { path: string } {
  const resolved = sandbox.resolvePath(targetPath, { allowRoot: false, mutating: true });
  fs.mkdirSync(resolved, { recursive: true });
  return { path: sandbox.toRelativePath(resolved) };
}

export function movePath(
  sandbox: PathSandbox,
  sourcePath: string,
  destinationPath: string
): { from: string; to: string } {
  const resolvedSrc = sandbox.resolvePath(sourcePath, { allowRoot: false, mutating: true });
  const resolvedDst = sandbox.resolvePath(destinationPath, { allowRoot: false, mutating: true });

  if (!fs.existsSync(resolvedSrc)) {
    throw new Error(`Source does not exist: "${sourcePath}"`);
  }
  if (fs.existsSync(resolvedDst)) {
    throw new Error(`Destination already exists: "${destinationPath}"`);
  }

  // Prevent moving a directory into itself
  const relCheck = path.relative(resolvedSrc, resolvedDst);
  if (relCheck && !relCheck.startsWith("..") && !path.isAbsolute(relCheck)) {
    throw new Error("Cannot move a directory inside itself.");
  }

  fs.mkdirSync(path.dirname(resolvedDst), { recursive: true });
  fs.renameSync(resolvedSrc, resolvedDst);

  return {
    from: sandbox.toRelativePath(resolvedSrc),
    to: sandbox.toRelativePath(resolvedDst),
  };
}

export interface SearchOptions {
  targetPath?: string;
  searchContent?: boolean;
  isRegex?: boolean;
  include?: string;
  contextLines?: number;
  maxResults?: number;
}

export function searchFiles(
  sandbox: PathSandbox,
  query: string,
  options: SearchOptions = {}
): { matches: SearchMatch[]; truncated: boolean } {
  if (!query) {
    throw new Error("Search query must not be empty.");
  }
  const {
    targetPath = ".",
    searchContent = false,
    isRegex = false,
    include,
    contextLines = 0,
    maxResults = 100,
  } = options;

  let matcher: (text: string) => boolean;
  if (isRegex) {
    let regex: RegExp;
    try {
      regex = new RegExp(query, "i");
    } catch (err) {
      throw new Error(`Invalid regex pattern "${query}": ${err instanceof Error ? err.message : String(err)}`);
    }
    matcher = (text: string) => regex.test(text);
  } else {
    const queryLower = query.toLowerCase();
    matcher = (text: string) => text.toLowerCase().includes(queryLower);
  }

  const resolved = sandbox.resolvePath(targetPath, { allowRoot: true });
  const gitignore = new GitignoreFilter(sandbox.rootRealPath, sandbox.config.respectGitignore);
  const clampedContext = Math.max(0, Math.min(5, contextLines));
  const matches: SearchMatch[] = [];
  let truncated = false;

  function walk(dir: string, depth: number): void {
    if (depth > sandbox.config.maxDepth || truncated) return;
    const entries = fs.readdirSync(dir, { withFileTypes: true });

    for (const entry of entries) {
      if (matches.length >= maxResults) {
        truncated = true;
        return;
      }
      if (entry.isDirectory() && DEFAULT_IGNORE_DIRS.has(entry.name)) {
        continue;
      }
      const absPath = path.join(dir, entry.name);
      if (!sandbox.isEntrySafeToExpose(absPath)) {
        continue;
      }
      if (entry.isSymbolicLink()) {
        continue;
      }

      const relPath = sandbox.toRelativePath(absPath);
      if (gitignore.isIgnored(relPath, entry.isDirectory())) {
        continue;
      }

      if (entry.isDirectory()) {
        if (!searchContent && !include && matcher(entry.name)) {
          matches.push({ path: relPath });
        }
        walk(absPath, depth + 1);
      } else if (entry.isFile()) {
        if (include && !simpleGlobMatch(relPath, include)) {
          continue;
        }
        if (!searchContent) {
          if (matcher(entry.name) || matcher(relPath)) {
            matches.push({ path: relPath });
          }
        } else {
          try {
            const stat = fs.statSync(absPath);
            if (stat.size > sandbox.config.maxFileSizeBytes) continue;
            const text = fs.readFileSync(absPath, "utf8");
            if (text.includes("\0")) continue; // skip binary files
            const lines = text.split(/\r?\n/);
            for (let i = 0; i < lines.length; i++) {
              if (matcher(lines[i])) {
                const safeSnippet = redactSecretsText(lines[i].trim().slice(0, 200), sandbox.config.redactSecrets).text;
                const match: SearchMatch = {
                  path: relPath,
                  line: i + 1,
                  snippet: safeSnippet,
                };
                if (clampedContext > 0) {
                  match.contextBefore = lines
                    .slice(Math.max(0, i - clampedContext), i)
                    .map((l) => redactSecretsText(l, sandbox.config.redactSecrets).text);
                  match.contextAfter = lines
                    .slice(i + 1, i + 1 + clampedContext)
                    .map((l) => redactSecretsText(l, sandbox.config.redactSecrets).text);
                }
                matches.push(match);
                if (matches.length >= maxResults) {
                  truncated = true;
                  return;
                }
              }
            }
          } catch {
            // skip unreadable files
          }
        }
      }
    }
  }

  walk(resolved, 0);
  return { matches, truncated };
}

function getTrashRoot(sandbox: PathSandbox): string {
  return path.join(sandbox.rootRealPath, TRASH_DIR_NAME);
}

export function deletePath(sandbox: PathSandbox, targetPath: string): DeleteResult {
  sandbox.assertNotReadOnly("delete_path");

  if (sandbox.config.deleteMode === "deny") {
    throw new SandboxError(
      "DELETE_DISABLED",
      "Deletion is disabled by sandbox policy (deleteMode=deny)."
    );
  }

  // allowRoot: false guarantees the root directory can NEVER be deleted
  const resolved = sandbox.resolvePath(targetPath, { allowRoot: false, mutating: true });
  const stat = fs.lstatSync(resolved);
  const relPath = sandbox.toRelativePath(resolved);

  sandbox.consumeDeleteQuota();

  if (sandbox.config.deleteMode === "permanent") {
    fs.rmSync(resolved, { recursive: true, force: false });
    return { mode: "permanent", path: relPath };
  }

  // Soft-delete into .safe-fs-trash/<id>/
  const trashRoot = getTrashRoot(sandbox);
  fs.mkdirSync(trashRoot, { recursive: true });

  const id = `${Date.now()}_${crypto.randomBytes(4).toString("hex")}`;
  const entryDir = path.join(trashRoot, id);
  fs.mkdirSync(entryDir, { recursive: true });

  const storedItemPath = path.join(entryDir, "item");
  fs.renameSync(resolved, storedItemPath);
  const sizeBytes = computePathSizeBytes(storedItemPath);

  const meta: TrashMetadata = {
    id,
    originalRelativePath: relPath,
    deletedAt: new Date().toISOString(),
    type: stat.isDirectory() ? "directory" : "file",
    sizeBytes,
  };
  writeAtomic(path.join(entryDir, "meta.json"), JSON.stringify(meta, null, 2));

  const prunedTrashIds = pruneTrashIfNeeded(sandbox, id);

  return {
    mode: "trash",
    path: relPath,
    trashId: id,
    ...(prunedTrashIds.length > 0 ? { prunedTrashIds } : {}),
  };
}

function pruneTrashIfNeeded(sandbox: PathSandbox, keepId: string): string[] {
  const maxBytes = sandbox.config.maxTrashBytes;
  if (maxBytes <= 0) return [];

  const trashRoot = getTrashRoot(sandbox);
  const items = listTrash(sandbox);
  // Sort oldest first for eviction
  items.sort((a, b) => a.deletedAt.localeCompare(b.deletedAt));

  let totalBytes = 0;
  const sizes = new Map<string, number>();
  for (const item of items) {
    const entryDir = path.join(trashRoot, item.id);
    const sz = item.sizeBytes ?? computePathSizeBytes(entryDir);
    sizes.set(item.id, sz);
    totalBytes += sz;
  }

  const pruned: string[] = [];
  for (const item of items) {
    if (totalBytes <= maxBytes) break;
    if (item.id === keepId) continue;
    const entryDir = path.join(trashRoot, item.id);
    try {
      fs.rmSync(entryDir, { recursive: true, force: true });
      totalBytes -= sizes.get(item.id) ?? 0;
      pruned.push(item.id);
    } catch {
      // ignore cleanup failure
    }
  }
  return pruned;
}

export function listTrash(sandbox: PathSandbox): TrashMetadata[] {
  const trashRoot = getTrashRoot(sandbox);
  if (!fs.existsSync(trashRoot)) return [];

  const entries = fs.readdirSync(trashRoot, { withFileTypes: true });
  const items: TrashMetadata[] = [];

  for (const entry of entries) {
    if (!entry.isDirectory()) continue;
    const metaPath = path.join(trashRoot, entry.name, "meta.json");
    if (!fs.existsSync(metaPath)) continue;
    try {
      const meta = JSON.parse(fs.readFileSync(metaPath, "utf8")) as TrashMetadata;
      items.push(meta);
    } catch {
      // skip corrupt metadata
    }
  }

  items.sort((a, b) => b.deletedAt.localeCompare(a.deletedAt));
  return items;
}

export function restoreFromTrash(sandbox: PathSandbox, trashId: string): { restoredPath: string } {
  sandbox.assertNotReadOnly("restore_from_trash");

  if (!/^[a-zA-Z0-9_-]+$/.test(trashId)) {
    throw new SandboxError("INVALID_PATH", `Invalid trashId: "${trashId}"`);
  }

  const entryDir = path.join(getTrashRoot(sandbox), trashId);
  const metaPath = path.join(entryDir, "meta.json");
  const storedItemPath = path.join(entryDir, "item");

  if (!fs.existsSync(metaPath) || !fs.existsSync(storedItemPath)) {
    throw new Error(`Trash entry not found: "${trashId}"`);
  }

  const meta = JSON.parse(fs.readFileSync(metaPath, "utf8")) as TrashMetadata;
  const destination = sandbox.resolvePath(meta.originalRelativePath, { allowRoot: false, mutating: true });

  if (fs.existsSync(destination)) {
    throw new Error(`Cannot restore: destination already exists at "${meta.originalRelativePath}".`);
  }

  fs.mkdirSync(path.dirname(destination), { recursive: true });
  fs.renameSync(storedItemPath, destination);
  fs.rmSync(entryDir, { recursive: true, force: true });

  return { restoredPath: sandbox.toRelativePath(destination) };
}

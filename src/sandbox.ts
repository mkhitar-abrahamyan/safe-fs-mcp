import fs from "node:fs";
import path from "node:path";
import { SandboxConfig, TRASH_DIR_NAME } from "./config.js";

export type SandboxErrorCode =
  | "INVALID_PATH"
  | "OUTSIDE_ROOT"
  | "SYMLINK_ESCAPE"
  | "HARDLINK_BLOCKED"
  | "ROOT_PROTECTED"
  | "SENSITIVE_PATH"
  | "TRASH_PROTECTED"
  | "READ_ONLY"
  | "DELETE_DISABLED"
  | "FILE_TOO_LARGE"
  | "QUOTA_EXCEEDED"
  | "HASH_MISMATCH";

export class SandboxError extends Error {
  readonly code: SandboxErrorCode;

  constructor(code: SandboxErrorCode, message: string) {
    super(message);
    this.name = "SandboxError";
    this.code = code;
  }
}

export interface ResolveOptions {
  /** Allow resolving to the root directory itself (default: true for read/list, MUST be false for write/move/delete) */
  allowRoot?: boolean;
  /** Allow accessing inside .safe-fs-trash (only for internal trash/restore operations) */
  allowTrashInternal?: boolean;
  /** Require that the operation is permitted under readOnly mode */
  mutating?: boolean;
}

const IS_WINDOWS = process.platform === "win32";

function normalizeForCompare(p: string): string {
  const resolved = path.resolve(p);
  return IS_WINDOWS ? resolved.toLowerCase() : resolved;
}

function isFilesystemRoot(p: string): boolean {
  const parsed = path.parse(path.resolve(p));
  return normalizeForCompare(parsed.root) === normalizeForCompare(p);
}

/**
 * Simple glob matcher supporting `*` (any chars except `/`) and `**` (any chars including `/`).
 */
function globToRegExp(pattern: string): RegExp {
  const normalized = pattern.replace(/\\/g, "/");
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
  return new RegExp(regexStr, IS_WINDOWS ? "i" : "");
}

export class PathSandbox {
  readonly rootRealPath: string;
  readonly rootConfiguredPath: string;
  readonly config: SandboxConfig;
  private readonly normalizedRoot: string;
  private readonly normalizedRootWithSep: string;
  private readonly normalizedConfiguredRoot: string;
  private readonly normalizedConfiguredRootWithSep: string;
  private readonly denyMatchers: Array<{ pattern: string; regex: RegExp; hasSlash: boolean }>;
  private writeCount = 0;
  private deleteCount = 0;

  constructor(config: SandboxConfig) {
    if (!fs.existsSync(config.rootDir)) {
      throw new Error(`Sandbox root directory does not exist: ${config.rootDir}`);
    }
    const stat = fs.lstatSync(config.rootDir);
    if (!stat.isDirectory()) {
      throw new Error(`Sandbox root path is not a directory: ${config.rootDir}`);
    }

    const configuredRoot = path.resolve(config.rootDir);
    const realRoot = fs.realpathSync(configuredRoot);
    if (isFilesystemRoot(realRoot)) {
      throw new Error(
        `Refusing to use filesystem root "${realRoot}" as sandbox root. Point to a specific project folder instead.`
      );
    }

    this.rootConfiguredPath = configuredRoot;
    this.rootRealPath = realRoot;
    this.config = config;
    this.normalizedRoot = normalizeForCompare(realRoot);
    this.normalizedRootWithSep = this.normalizedRoot.endsWith(path.sep)
      ? this.normalizedRoot
      : this.normalizedRoot + path.sep;
    this.normalizedConfiguredRoot = normalizeForCompare(configuredRoot);
    this.normalizedConfiguredRootWithSep = this.normalizedConfiguredRoot.endsWith(path.sep)
      ? this.normalizedConfiguredRoot
      : this.normalizedConfiguredRoot + path.sep;

    this.denyMatchers = config.denyPatterns.map((pattern) => ({
      pattern,
      regex: globToRegExp(pattern),
      hasSlash: pattern.includes("/") || pattern.includes("\\"),
    }));
  }

  /**
   * Separator-aware check: prevents C:\proj from matching C:\proj-other.
   */
  isInsideRoot(absolutePath: string): boolean {
    const norm = normalizeForCompare(absolutePath);
    return norm === this.normalizedRoot || norm.startsWith(this.normalizedRootWithSep);
  }

  isRoot(absolutePath: string): boolean {
    return normalizeForCompare(absolutePath) === this.normalizedRoot;
  }

  toRelativePath(absolutePath: string): string {
    const rel = path.relative(this.rootRealPath, absolutePath);
    return rel === "" ? "." : rel.replace(/\\/g, "/");
  }

  assertNotReadOnly(action: string): void {
    if (this.config.readOnly) {
      throw new SandboxError("READ_ONLY", `Operation "${action}" is blocked because the sandbox is in read-only mode.`);
    }
  }

  /**
   * Validates raw user-supplied path input against null bytes, control chars,
   * UNC paths, Windows device prefixes, and drive-relative paths.
   */
  private validateRawInput(inputPath: string): void {
    if (typeof inputPath !== "string") {
      throw new SandboxError("INVALID_PATH", "Path must be a string.");
    }
    if (/[\x00-\x1f]/.test(inputPath)) {
      throw new SandboxError("INVALID_PATH", "Path contains illegal control characters or null bytes.");
    }
    // Block Windows UNC paths (\\server\share or //server/share) and device paths (\\?\ or \\.\)
    if (/^(\\\\|\/\/)/.test(inputPath)) {
      throw new SandboxError("INVALID_PATH", `UNC and device paths are not allowed: "${inputPath}"`);
    }
    // Block Windows drive-relative paths like "C:foo" (missing slash after colon)
    if (/^[a-zA-Z]:(?![\\/]|$)/.test(inputPath)) {
      throw new SandboxError("INVALID_PATH", `Drive-relative paths are not allowed: "${inputPath}"`);
    }
  }

  /**
   * Resolves a path strictly within rootRealPath, checking both lexical boundaries
   * and realpath/symlink boundaries for existing ancestors and symlink targets.
   */
  resolvePath(inputPath: string, options: ResolveOptions = {}): string {
    const { allowRoot = true, allowTrashInternal = false, mutating = false } = options;

    if (mutating) {
      this.assertNotReadOnly("write/modify");
    }

    this.validateRawInput(inputPath);

    const trimmed = inputPath.trim();
    let candidate: string;
    if (trimmed === "" || trimmed === ".") {
      candidate = this.rootRealPath;
    } else if (path.isAbsolute(trimmed)) {
      const resolvedAbs = path.resolve(trimmed);
      const normAbs = normalizeForCompare(resolvedAbs);
      // Handle symlinked root aliases (e.g. macOS /var/folders -> /private/var/folders)
      if (normAbs === this.normalizedConfiguredRoot) {
        candidate = this.rootRealPath;
      } else if (normAbs.startsWith(this.normalizedConfiguredRootWithSep)) {
        const relFromConfigured = path.relative(this.rootConfiguredPath, resolvedAbs);
        candidate = path.resolve(this.rootRealPath, relFromConfigured);
      } else {
        candidate = resolvedAbs;
      }
    } else {
      candidate = path.resolve(this.rootRealPath, trimmed);
    }

    // 1. Lexical containment check
    if (!this.isInsideRoot(candidate)) {
      throw new SandboxError(
        "OUTSIDE_ROOT",
        `Access denied: "${inputPath}" resolves outside the allowed root directory.`
      );
    }

    // 2. Realpath / symlink escape check
    const resolvedReal = this.resolveWithSymlinkCheck(candidate, inputPath);

    // 3. Root protection check
    if (!allowRoot && this.isRoot(resolvedReal)) {
      throw new SandboxError(
        "ROOT_PROTECTED",
        "Access denied: this operation cannot target the sandbox root directory itself."
      );
    }

    // 4. Trash directory protection
    const relPosix = this.toRelativePath(resolvedReal);
    if (!allowTrashInternal && (relPosix === TRASH_DIR_NAME || relPosix.startsWith(`${TRASH_DIR_NAME}/`))) {
      throw new SandboxError(
        "TRASH_PROTECTED",
        `Access denied: direct access to "${TRASH_DIR_NAME}" is restricted. Use restore_from_trash instead.`
      );
    }

    // 5. Sensitive file / deny pattern check
    if (relPosix !== "." && this.isDeniedPath(relPosix)) {
      throw new SandboxError(
        "SENSITIVE_PATH",
        `Access denied: "${relPosix}" matches a protected/sensitive file pattern.`
      );
    }

    return resolvedReal;
  }

  private resolveWithSymlinkCheck(candidate: string, originalInput: string): string {
    // Walk up until we find the deepest existing entry (using lstatSync so dangling symlinks are caught too)
    const missingSegments: string[] = [];
    let current = candidate;

    while (true) {
      try {
        const stat = fs.lstatSync(current);
        if (stat.isSymbolicLink()) {
          // Resolve symlink target; if dangling, still verify link target stays inside root
          let realTarget: string;
          try {
            realTarget = fs.realpathSync(current);
          } catch {
            const rawTarget = fs.readlinkSync(current);
            realTarget = path.resolve(path.dirname(current), rawTarget);
          }
          if (!this.isInsideRoot(realTarget)) {
            throw new SandboxError(
              "SYMLINK_ESCAPE",
              `Access denied: "${originalInput}" follows a symlink pointing outside the sandbox root.`
            );
          }
          const finalPath = missingSegments.length > 0 ? path.join(realTarget, ...missingSegments) : realTarget;
          if (!this.isInsideRoot(finalPath)) {
            throw new SandboxError(
              "SYMLINK_ESCAPE",
              `Access denied: "${originalInput}" escapes the sandbox root via symlink.`
            );
          }
          return finalPath;
        }

        // Existing non-symlink entry: resolve its canonical realpath to catch parent symlinks/junctions
        const realExisting = fs.realpathSync(current);
        if (!this.isInsideRoot(realExisting)) {
          throw new SandboxError(
            "SYMLINK_ESCAPE",
            `Access denied: "${originalInput}" traverses a symlink/junction pointing outside the sandbox root.`
          );
        }

        const finalPath = missingSegments.length > 0 ? path.join(realExisting, ...missingSegments) : realExisting;
        if (!this.isInsideRoot(finalPath)) {
          throw new SandboxError(
            "OUTSIDE_ROOT",
            `Access denied: "${originalInput}" resolves outside the sandbox root.`
          );
        }
        return finalPath;
      } catch (err) {
        if (err instanceof SandboxError) throw err;
        const code = (err as NodeJS.ErrnoException).code;
        if (code !== "ENOENT" && code !== "ENOTDIR") {
          throw err;
        }
        const parent = path.dirname(current);
        if (parent === current) {
          throw new SandboxError("OUTSIDE_ROOT", `Access denied: "${originalInput}" is outside the sandbox root.`);
        }
        missingSegments.unshift(path.basename(current));
        current = parent;
      }
    }
  }

  isDeniedPath(relativePosixPath: string): boolean {
    if (relativePosixPath === "." || relativePosixPath === "") return false;
    const segments = relativePosixPath.split("/");
    for (const { regex, hasSlash } of this.denyMatchers) {
      if (hasSlash) {
        if (regex.test(relativePosixPath)) return true;
        // Also check prefixes (e.g., denying ".git/hooks" also denies ".git/hooks/pre-commit")
        let acc = "";
        for (const seg of segments) {
          acc = acc ? `${acc}/${seg}` : seg;
          if (regex.test(acc)) return true;
        }
      } else {
        for (const seg of segments) {
          if (regex.test(seg)) return true;
        }
      }
    }
    return false;
  }

  /**
   * Checks whether a directory entry (already inside root) is safe to expose in listings/searches.
   */
  isEntrySafeToExpose(entryAbsolutePath: string): boolean {
    const rel = this.toRelativePath(entryAbsolutePath);
    if (rel === TRASH_DIR_NAME || rel.startsWith(`${TRASH_DIR_NAME}/`)) {
      return false;
    }
    if (this.isDeniedPath(rel)) {
      return false;
    }
    try {
      const stat = fs.lstatSync(entryAbsolutePath);
      if (stat.isSymbolicLink()) {
        const realTarget = fs.realpathSync(entryAbsolutePath);
        return this.isInsideRoot(realTarget);
      }
      return true;
    } catch {
      return false;
    }
  }

  assertFileSizeWithinLimit(sizeBytes: number, label: string): void {
    if (sizeBytes > this.config.maxFileSizeBytes) {
      throw new SandboxError(
        "FILE_TOO_LARGE",
        `${label} (${sizeBytes} bytes) exceeds maximum allowed size (${this.config.maxFileSizeBytes} bytes).`
      );
    }
  }

  consumeWriteQuota(): void {
    const limit = this.config.maxWritesPerSession;
    if (limit > 0 && this.writeCount >= limit) {
      throw new SandboxError(
        "QUOTA_EXCEEDED",
        `Write quota exceeded (${limit} writes per session). Restart server or raise maxWritesPerSession.`
      );
    }
    this.writeCount++;
  }

  consumeDeleteQuota(): void {
    const limit = this.config.maxDeletesPerSession;
    if (limit > 0 && this.deleteCount >= limit) {
      throw new SandboxError(
        "QUOTA_EXCEEDED",
        `Delete quota exceeded (${limit} deletes per session). Restart server or raise maxDeletesPerSession.`
      );
    }
    this.deleteCount++;
  }

  assertNotHardlinked(absolutePath: string): void {
    if (!this.config.blockHardlinks) return;
    if (!fs.existsSync(absolutePath)) return;
    const stat = fs.lstatSync(absolutePath);
    if (stat.isFile() && stat.nlink > 1) {
      throw new SandboxError(
        "HARDLINK_BLOCKED",
        `Refusing to modify "${this.toRelativePath(absolutePath)}" because it has ${stat.nlink} hardlinks (blockHardlinks=true).`
      );
    }
  }

  getSessionStats(): { writes: number; deletes: number } {
    return { writes: this.writeCount, deletes: this.deleteCount };
  }
}

export class SandboxRegistry {
  readonly defaultRootName: string;
  private readonly sandboxes = new Map<string, PathSandbox>();

  constructor(config: SandboxConfig) {
    if (config.roots && Object.keys(config.roots).length > 0) {
      const entries = Object.entries(config.roots);
      this.defaultRootName = entries[0][0];
      for (const [name, rootCfg] of entries) {
        if (!/^[a-zA-Z0-9_-]+$/.test(name)) {
          throw new Error(`Invalid root name "${name}". Use only letters, numbers, '-' and '_'.`);
        }
        const rootSandboxConfig: SandboxConfig = {
          ...config,
          rootDir: rootCfg.path,
          readOnly: rootCfg.readOnly ?? config.readOnly,
          deleteMode: rootCfg.deleteMode ?? config.deleteMode,
        };
        this.sandboxes.set(name, new PathSandbox(rootSandboxConfig));
      }
    } else {
      this.defaultRootName = "default";
      this.sandboxes.set("default", new PathSandbox(config));
    }
  }

  get(rootName?: string): PathSandbox {
    const key = rootName ?? this.defaultRootName;
    const sb = this.sandboxes.get(key);
    if (!sb) {
      const available = Array.from(this.sandboxes.keys()).join(", ");
      throw new SandboxError("INVALID_PATH", `Unknown root "${key}". Available roots: ${available}`);
    }
    return sb;
  }

  listRoots(): Array<{
    name: string;
    isDefault: boolean;
    rootDir: string;
    readOnly: boolean;
    deleteMode: string;
    sessionStats: { writes: number; deletes: number };
  }> {
    return Array.from(this.sandboxes.entries()).map(([name, sb]) => ({
      name,
      isDefault: name === this.defaultRootName,
      rootDir: sb.rootRealPath,
      readOnly: sb.config.readOnly,
      deleteMode: sb.config.deleteMode,
      sessionStats: sb.getSessionStats(),
    }));
  }
}

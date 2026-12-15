import { spawn } from "node:child_process";
import path from "node:path";
import { AllowedActionConfig, DockerActionConfig } from "./config.js";
import { PathSandbox, SandboxError } from "./sandbox.js";

const DEFAULT_EXTRA_ARG_PATTERN = /^[a-zA-Z0-9._/@:-]+$/;
const MAX_OUTPUT_BYTES = 64 * 1024;
const DEFAULT_TIMEOUT_MS = 30_000;

/**
 * Minimal safe environment variable allowlist passed to child processes.
 * Prevents leaking host secrets (API keys, cloud creds, tokens) to actions.
 */
const SAFE_BASE_ENV_KEYS = new Set([
  "PATH",
  "PATHEXT",
  "SYSTEMROOT",
  "COMSPEC",
  "WINDIR",
  "TEMP",
  "TMP",
  "HOME",
  "USERPROFILE",
  "HOMEDRIVE",
  "HOMEPATH",
  "LANG",
  "LC_ALL",
  "TERM",
  "COLORTERM",
  "NODE_ENV",
  "CI",
]);

export function buildScrubbedEnv(
  sandboxRoot: string,
  actionConfig: AllowedActionConfig,
  hostEnv: NodeJS.ProcessEnv = process.env
): NodeJS.ProcessEnv {
  const scrubbed: NodeJS.ProcessEnv = {};
  const extraAllowed = new Set((actionConfig.passEnv ?? []).map((k) => k.toUpperCase()));

  for (const [key, value] of Object.entries(hostEnv)) {
    if (value === undefined) continue;
    const upper = key.toUpperCase();
    if (SAFE_BASE_ENV_KEYS.has(upper) || extraAllowed.has(upper)) {
      scrubbed[key] = value;
    }
  }

  if (actionConfig.env) {
    for (const [key, value] of Object.entries(actionConfig.env)) {
      scrubbed[key] = value;
    }
  }

  scrubbed["SAFE_FS_ROOT"] = sandboxRoot;
  return scrubbed;
}

export interface ActionResult {
  action: string;
  backend: "host" | "docker";
  exitCode: number | null;
  timedOut: boolean;
  stdout: string;
  stderr: string;
  truncated: boolean;
}

export function buildDockerArgs(
  sandboxRoot: string,
  relCwdPosix: string,
  actionConfig: AllowedActionConfig,
  docker: DockerActionConfig,
  extraArgs: string[]
): string[] {
  if (!/^[a-zA-Z0-9._/@:-]+$/.test(docker.image)) {
    throw new SandboxError("INVALID_PATH", `Invalid Docker image name: "${docker.image}"`);
  }

  const workdir = relCwdPosix && relCwdPosix !== "." ? `/workspace/${relCwdPosix}` : "/workspace";
  const dockerArgs: string[] = [
    "run",
    "--rm",
    "--network",
    docker.network ?? "none",
    "-v",
    `${sandboxRoot}:/workspace`,
    "-w",
    workdir,
  ];

  if (docker.readOnlyRootfs) {
    dockerArgs.push("--read-only");
  }
  if (docker.memory) {
    dockerArgs.push("--memory", docker.memory);
  }
  if (docker.cpus) {
    dockerArgs.push("--cpus", docker.cpus);
  }
  if (actionConfig.env) {
    for (const [k, v] of Object.entries(actionConfig.env)) {
      dockerArgs.push("-e", `${k}=${v}`);
    }
  }

  dockerArgs.push(docker.image, actionConfig.command, ...(actionConfig.args ?? []), ...extraArgs);
  return dockerArgs;
}

function validateExtraArgs(extraArgs: string[], config: AllowedActionConfig): void {
  if (extraArgs.length === 0) return;
  if (!config.allowExtraArgs) {
    throw new SandboxError(
      "INVALID_PATH",
      "This action does not accept extra arguments."
    );
  }
  const regex = config.extraArgPattern
    ? new RegExp(config.extraArgPattern)
    : DEFAULT_EXTRA_ARG_PATTERN;

  for (const arg of extraArgs) {
    if (arg.includes("..") || /^([/\\]|[a-zA-Z]:)/.test(arg) || /[\x00-\x1f]/.test(arg)) {
      throw new SandboxError(
        "OUTSIDE_ROOT",
        `Extra argument "${arg}" is rejected because it looks like a path traversal or absolute path.`
      );
    }
    if (!regex.test(arg)) {
      throw new SandboxError(
        "INVALID_PATH",
        `Extra argument "${arg}" does not match allowed pattern ${regex.toString()}.`
      );
    }
  }
}

export async function runAllowedAction(
  sandbox: PathSandbox,
  actionName: string,
  extraArgs: string[] = []
): Promise<ActionResult> {
  const actionConfig = sandbox.config.allowedActions[actionName];
  if (!actionConfig) {
    const available = Object.keys(sandbox.config.allowedActions);
    const hint =
      available.length > 0
        ? `Available actions: ${available.join(", ")}`
        : "No actions are configured. Add allowedActions in your safe-fs config file.";
    throw new Error(`Unknown action "${actionName}". ${hint}`);
  }

  validateExtraArgs(extraArgs, actionConfig);

  const cwd = actionConfig.cwd
    ? sandbox.resolvePath(actionConfig.cwd, { allowRoot: true })
    : sandbox.rootRealPath;

  const isDocker = Boolean(actionConfig.docker);
  const spawnCmd = isDocker ? "docker" : actionConfig.command;
  const spawnArgs = isDocker
    ? buildDockerArgs(
        sandbox.rootRealPath,
        path.relative(sandbox.rootRealPath, cwd).replace(/\\/g, "/"),
        actionConfig,
        actionConfig.docker!,
        extraArgs
      )
    : [...(actionConfig.args ?? []), ...extraArgs];
  const timeoutMs = actionConfig.timeoutMs ?? DEFAULT_TIMEOUT_MS;

  return new Promise<ActionResult>((resolve, reject) => {
    const child = spawn(spawnCmd, spawnArgs, {
      cwd,
      shell: false,
      windowsHide: true,
      env: buildScrubbedEnv(sandbox.rootRealPath, actionConfig),
    });

    let stdout = "";
    let stderr = "";
    let truncated = false;
    let timedOut = false;

    const timer = setTimeout(() => {
      timedOut = true;
      child.kill();
    }, timeoutMs);

    child.stdout.on("data", (chunk: Buffer) => {
      if (Buffer.byteLength(stdout, "utf8") < MAX_OUTPUT_BYTES) {
        stdout += chunk.toString("utf8");
        if (Buffer.byteLength(stdout, "utf8") > MAX_OUTPUT_BYTES) {
          stdout = stdout.slice(0, MAX_OUTPUT_BYTES);
          truncated = true;
        }
      } else {
        truncated = true;
      }
    });

    child.stderr.on("data", (chunk: Buffer) => {
      if (Buffer.byteLength(stderr, "utf8") < MAX_OUTPUT_BYTES) {
        stderr += chunk.toString("utf8");
        if (Buffer.byteLength(stderr, "utf8") > MAX_OUTPUT_BYTES) {
          stderr = stderr.slice(0, MAX_OUTPUT_BYTES);
          truncated = true;
        }
      } else {
        truncated = true;
      }
    });

    child.on("error", (err) => {
      clearTimeout(timer);
      reject(new Error(`Failed to execute action "${actionName}": ${err.message}`));
    });

    child.on("close", (exitCode) => {
      clearTimeout(timer);
      resolve({
        action: actionName,
        backend: isDocker ? "docker" : "host",
        exitCode,
        timedOut,
        stdout,
        stderr,
        truncated,
      });
    });
  });
}

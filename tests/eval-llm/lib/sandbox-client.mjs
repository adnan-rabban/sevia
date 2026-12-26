/**
 * Parent-side isolated RPC sandbox driver for eval-llm remediation verifiers.
 *
 * Security model:
 * - Untrusted candidate code executes in a separate child process (or Docker
 *   container with `--network=none --read-only --cap-drop=ALL` and CPU/memory/PID limits).
 * - All test vectors, mock DB/store state, and pass/fail verdicts live strictly
 *   in the trusted parent process.
 * - Any unsolicited stdout output, malformed frame, premature exit, or timeout
 *   fails closed (`ok: false`).
 */
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawn, spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WORKER_SRC_PATH = path.join(__dirname, "sandbox-worker.mjs");
export const DEFAULT_DOCKER_IMAGE = process.env.SEVIA_EVAL_DOCKER_IMAGE || "node:22-alpine";

const MAX_STDOUT_BYTES = 512 * 1024;
const MAX_STDERR_BYTES = 64 * 1024;
const VALID_DOCKER_IMAGE_RE = /^[A-Za-z0-9._:/@-]{1,200}$/;

function getNodePermissionFlag() {
  const [maj, min] = process.versions.node.split(".").map(Number);
  return maj > 22 || (maj === 22 && min >= 13) ? "--permission" : "--experimental-permission";
}

function safeRealpath(targetPath) {
  const resolved = path.resolve(targetPath);
  try {
    return fs.realpathSync(resolved);
  } catch {
    return resolved;
  }
}

let cachedDockerCheck = null;

export function checkDockerAvailable({ forceRefresh = false } = {}) {
  if (!forceRefresh && cachedDockerCheck !== null) return cachedDockerCheck;
  const res = spawnSync("docker", ["info", "--format", "{{.ServerVersion}}"], {
    encoding: "utf8",
    timeout: 4000,
    windowsHide: true,
  });
  cachedDockerCheck = Boolean(!res.error && res.status === 0 && (res.stdout || "").trim().length > 0);
  return cachedDockerCheck;
}

export function buildDockerSandboxArgs({ sandboxDir, containerName, dockerImage = DEFAULT_DOCKER_IMAGE }) {
  if (!VALID_DOCKER_IMAGE_RE.test(dockerImage)) {
    throw new Error(`Invalid Docker image identifier: "${dockerImage}"`);
  }
  return [
    "run",
    "--rm",
    "-i",
    "--name",
    containerName,
    "--network=none",
    "--read-only",
    "--cap-drop=ALL",
    "--security-opt=no-new-privileges:true",
    "--pids-limit=64",
    "--memory=128m",
    "--memory-swap=128m",
    "--cpus=0.5",
    "--user=65534:65534",
    "--workdir=/sandbox",
    "-e",
    "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    "--mount",
    `type=bind,source=${sandboxDir},target=/sandbox,readonly`,
    dockerImage,
    "node",
    "--permission",
    "--allow-fs-read=/sandbox",
    "--disallow-code-generation-from-strings",
    "--max-old-space-size=96",
    "/sandbox/worker.mjs",
  ];
}

export function buildSubprocessSandboxArgs({ sandboxDir, workerPath }) {
  return [
    getNodePermissionFlag(),
    `--allow-fs-read=${sandboxDir}`,
    "--disallow-code-generation-from-strings",
    "--max-old-space-size=96",
    workerPath,
  ];
}

function buildMinimalSubprocessEnv() {
  const env = { PATH: process.env.PATH || "" };
  if (process.platform === "win32" && process.env.SYSTEMROOT) {
    env.SYSTEMROOT = process.env.SYSTEMROOT;
  }
  return env;
}

function prepareSandboxDir(candidatePath) {
  const sandboxDir = safeRealpath(fs.mkdtempSync(path.join(os.tmpdir(), "sevia-eval-sandbox-")));
  const ext = path.extname(candidatePath) || ".mjs";
  const workerDest = path.join(sandboxDir, "worker.mjs");
  const candidateDest = path.join(sandboxDir, `candidate${ext}`);
  fs.copyFileSync(WORKER_SRC_PATH, workerDest);
  fs.copyFileSync(path.resolve(candidatePath), candidateDest);
  // Make mounted directory and files world-readable and read-only so uid 65534 (nobody)
  // inside Docker `--read-only` containers can read them on Linux without write permissions.
  if (process.platform !== "win32") {
    try {
      fs.chmodSync(workerDest, 0o444);
      fs.chmodSync(candidateDest, 0o444);
      fs.chmodSync(sandboxDir, 0o555);
    } catch {
      // Ignore chmod issues on restricted filesystems
    }
  }
  return { sandboxDir, workerDest, candidateDest, candidateName: path.basename(candidateDest) };
}

function cleanupSandboxDir(sandboxDir) {
  if (!sandboxDir || !fs.existsSync(sandboxDir)) return;
  if (process.platform !== "win32") {
    try {
      fs.chmodSync(sandboxDir, 0o700);
    } catch {
      // Best-effort restore before removal
    }
  }
  try {
    fs.rmSync(sandboxDir, { recursive: true, force: true });
  } catch {
    // Ignore transient cleanup errors
  }
}

/**
 * Start an isolated candidate worker session.
 *
 * @param {string} candidatePath - Path to candidate JS/MJS file on disk.
 * @param {object} [options]
 * @param {"docker"|"subprocess"|"auto"} [options.sandboxMode="subprocess"]
 * @param {string} [options.dockerImage]
 * @param {number} [options.timeoutMs=5000]
 */
export async function createCandidateSession(
  candidatePath,
  { sandboxMode = "subprocess", dockerImage = DEFAULT_DOCKER_IMAGE, timeoutMs = 5000 } = {}
) {
  let effectiveMode = sandboxMode;
  if (sandboxMode === "auto") {
    effectiveMode = checkDockerAvailable() ? "docker" : "subprocess";
  } else if (sandboxMode === "docker" && !checkDockerAvailable()) {
    throw new Error(
      "Docker daemon is not available for --sandbox docker. Start Docker or pass --unsafe-no-container only in a disposable VM/container."
    );
  } else if (sandboxMode !== "docker" && sandboxMode !== "subprocess") {
    throw new Error(`Invalid sandbox mode "${sandboxMode}". Allowed: docker, subprocess, auto.`);
  }

  const { sandboxDir, workerDest, candidateDest, candidateName } = prepareSandboxDir(candidatePath);
  const framePrefix = `__SEVIA_RPC_${crypto.randomBytes(16).toString("hex")}__:`;
  const containerName = `sevia-eval-${crypto.randomBytes(8).toString("hex")}`;

  let cmd;
  let args;
  let spawnEnv;
  let workerCandidateArg;

  if (effectiveMode === "docker") {
    cmd = "docker";
    args = buildDockerSandboxArgs({ sandboxDir, containerName, dockerImage });
    spawnEnv = process.env;
    workerCandidateArg = `/sandbox/${candidateName}`;
  } else {
    cmd = process.execPath;
    args = buildSubprocessSandboxArgs({ sandboxDir, workerPath: workerDest });
    spawnEnv = buildMinimalSubprocessEnv();
    workerCandidateArg = candidateDest;
  }

  const child = spawn(cmd, args, {
    stdio: ["pipe", "pipe", "pipe"],
    windowsHide: true,
    env: spawnEnv,
  });

  let closed = false;
  let protocolError = null;
  let stdoutBytes = 0;
  let stderrBuf = "";
  let lineBuf = "";
  const pendingCalls = new Map();
  const activeProxies = new Map();

  let readyResolve;
  let readyReject;
  const readyPromise = new Promise((resolve, reject) => {
    readyResolve = resolve;
    readyReject = reject;
  });
  let readySettled = false;

  const killChild = () => {
    try {
      child.kill("SIGKILL");
    } catch {
      // Ignore already-exited child
    }
    if (effectiveMode === "docker") {
      try {
        spawnSync("docker", ["rm", "-f", containerName], {
          stdio: "ignore",
          timeout: 3000,
          windowsHide: true,
        });
      } catch {
        // Best-effort container cleanup
      }
    }
  };

  const failAll = (reason) => {
    if (!protocolError) protocolError = reason;
    if (!readySettled) {
      readySettled = true;
      readyReject(new Error(reason));
    }
    for (const [, entry] of pendingCalls) {
      entry.reject(new Error(reason));
    }
    pendingCalls.clear();
    activeProxies.clear();
    killChild();
  };

  const timer = setTimeout(() => {
    failAll(`Candidate execution timed out after ${timeoutMs}ms`);
  }, timeoutMs);

  const sendToChild = (obj) => {
    if (closed || !child.stdin || child.stdin.destroyed) return;
    child.stdin.write(`${JSON.stringify(obj)}\n`);
  };

  const handleHostCall = async (msg) => {
    const cid = msg.cid;
    const hid = msg.hid;
    const proxyMap = activeProxies.get(cid);
    const proxySpec = proxyMap ? proxyMap.get(Number(msg.argIndex)) : null;
    if (!proxySpec || !proxySpec.methods.has(msg.method) || typeof proxySpec.impl[msg.method] !== "function") {
      sendToChild({ t: "host_res", hid, ok: false, error: `Disallowed host proxy method "${msg.method}"` });
      return;
    }
    try {
      const fnArgs = Array.isArray(msg.args) ? msg.args : [];
      const val = await proxySpec.impl[msg.method](...fnArgs);
      sendToChild({ t: "host_res", hid, ok: true, value: val === undefined ? null : val });
    } catch (err) {
      sendToChild({ t: "host_res", hid, ok: false, error: String((err && err.message) || err) });
    }
  };

  const handleLine = (line) => {
    if (!line.startsWith(framePrefix)) {
      failAll("Protocol violation: unexpected stdout output from candidate");
      return;
    }
    let msg;
    try {
      msg = JSON.parse(line.slice(framePrefix.length));
    } catch {
      failAll("Protocol violation: malformed JSON frame from candidate");
      return;
    }
    if (!msg || typeof msg !== "object") {
      failAll("Protocol violation: non-object frame from candidate");
      return;
    }
    if (msg.t === "ready") {
      if (readySettled) {
        failAll("Protocol violation: duplicate ready frame");
        return;
      }
      readySettled = true;
      if (!msg.ok) {
        readyReject(new Error(String(msg.error || "Candidate failed to load")));
      } else {
        readyResolve(Array.isArray(msg.exports) ? msg.exports : []);
      }
      return;
    }
    if (msg.t === "host_call") {
      if (!pendingCalls.has(msg.cid)) {
        failAll("Protocol violation: host_call for unknown invocation");
        return;
      }
      handleHostCall(msg);
      return;
    }
    if (msg.t === "ret") {
      const pending = pendingCalls.get(msg.cid);
      if (!pending) {
        failAll("Protocol violation: unexpected return frame for unknown invocation");
        return;
      }
      pendingCalls.delete(msg.cid);
      activeProxies.delete(msg.cid);
      if (msg.ok) {
        pending.resolve(msg.value);
      } else {
        const err = new Error(String(msg.error || "Candidate threw error"));
        if (msg.missingExport) err.missingExport = true;
        pending.reject(err);
      }
      return;
    }
    failAll(`Protocol violation: unknown frame type "${msg.t}"`);
  };

  child.stdout.on("data", (chunk) => {
    stdoutBytes += chunk.length;
    if (stdoutBytes > MAX_STDOUT_BYTES) {
      failAll("Protocol violation: candidate stdout exceeded maximum limit");
      return;
    }
    lineBuf += chunk.toString("utf8");
    let nlIdx;
    while ((nlIdx = lineBuf.indexOf("\n")) >= 0) {
      const line = lineBuf.slice(0, nlIdx).replace(/\r$/, "");
      lineBuf = lineBuf.slice(nlIdx + 1);
      if (line.length > 0) handleLine(line);
    }
  });

  child.stderr.on("data", (chunk) => {
    if (stderrBuf.length < MAX_STDERR_BYTES) {
      stderrBuf += chunk.toString("utf8").slice(0, MAX_STDERR_BYTES - stderrBuf.length);
    }
  });

  child.on("error", (err) => {
    failAll(`Sandbox spawn error: ${err.message}`);
  });

  child.on("close", (code, signal) => {
    closed = true;
    clearTimeout(timer);
    if (lineBuf.trim().length > 0 && !protocolError) {
      handleLine(lineBuf.trim());
    }
    if (!readySettled || pendingCalls.size > 0) {
      const detail = stderrBuf.trim().slice(0, 200);
      failAll(
        `Candidate exited prematurely (code=${code}, signal=${signal || "none"})${detail ? `: ${detail}` : ""}`
      );
    }
  });

  sendToChild({ t: "init", prefix: framePrefix, candidateFile: workerCandidateArg });

  let exportsList;
  try {
    exportsList = await readyPromise;
  } catch (err) {
    clearTimeout(timer);
    killChild();
    cleanupSandboxDir(sandboxDir);
    if (err && typeof err === "object") err.sandboxMode = effectiveMode;
    throw err;
  }

  return {
    mode: effectiveMode,
    exports: exportsList,
    invoke(exportCandidates, argsList = [], { proxies = {} } = {}) {
      if (closed || protocolError) {
        return Promise.reject(new Error(protocolError || "Sandbox session is closed"));
      }
      const cid = crypto.randomBytes(8).toString("hex");
      const proxyMeta = {};
      const proxyMap = new Map();
      const serializableArgs = [...argsList];

      for (const [idxKey, spec] of Object.entries(proxies)) {
        const idx = Number(idxKey);
        const methods = Array.isArray(spec.methods) ? spec.methods : Object.keys(spec.impl || {});
        proxyMeta[idx] = methods;
        proxyMap.set(idx, { methods: new Set(methods), impl: spec.impl });
        serializableArgs[idx] = null;
      }

      activeProxies.set(cid, proxyMap);
      return new Promise((resolve, reject) => {
        pendingCalls.set(cid, { resolve, reject });
        sendToChild({
          t: "call",
          cid,
          exportCandidates,
          args: serializableArgs,
          proxies: proxyMeta,
        });
      });
    },
    async close() {
      clearTimeout(timer);
      if (!closed) {
        try {
          sendToChild({ t: "close" });
          if (child.stdin && !child.stdin.destroyed) child.stdin.end();
        } catch {
          // Ignore close write errors
        }
        await new Promise((resolve) => {
          const forceKill = setTimeout(() => {
            killChild();
            resolve();
          }, 500);
          child.once("close", () => {
            clearTimeout(forceKill);
            resolve();
          });
        });
      }
      cleanupSandboxDir(sandboxDir);
    },
  };
}

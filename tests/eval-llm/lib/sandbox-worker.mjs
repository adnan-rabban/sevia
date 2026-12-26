/**
 * Isolated RPC candidate worker for eval-llm remediation verification.
 * Executes untrusted candidate code only after locking down globals, stdin/stdout,
 * console, prototypes, and ESM imports. Never computes or emits pass/fail verdicts;
 * only forwards raw function calls and parent-hosted proxy calls over a framed channel.
 */
import fs from "node:fs";
import Module from "node:module";
import path from "node:path";
import readline from "node:readline";
import { pathToFileURL } from "node:url";

// Capture pristine built-in references before untrusted candidate code is imported.
const realWriteSync = fs.writeSync.bind(fs);
const realJsonStringify = JSON.stringify;
const realJsonParse = JSON.parse;
const realObjectKeys = Object.keys;
const realObjectCreate = Object.create;
const realObjectFreeze = Object.freeze;
const realObjectDefineProperty = Object.defineProperty;
const realArrayIsArray = Array.isArray;
const realMap = Map;
const realPromise = Promise;
const realPathResolve = path.resolve;
const realPathToFileURL = pathToFileURL;
const realRegisterHooks = typeof Module.registerHooks === "function" ? Module.registerHooks.bind(Module) : null;
const realExit = process.exit.bind(process);

const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });

let framePrefix = null;
let candidateMod = null;
let initialized = false;
let hostCallSeq = 0;
const pendingHostCalls = new realMap();

function sendFrame(payload) {
  if (!framePrefix) return;
  const line = `${framePrefix}${realJsonStringify(payload)}\n`;
  realWriteSync(1, line);
}

function lockDownRuntime(allowedCandidateHref) {
  if (realRegisterHooks) {
    realRegisterHooks({
      resolve(specifier, context, nextResolve) {
        if (specifier === allowedCandidateHref) {
          return nextResolve(specifier, context);
        }
        throw new Error(`Disallowed module import in sandboxed candidate: ${specifier}`);
      },
    });
  }

  // Silence console into a disconnected decoy object so candidate console.log or
  // console.log = () => {} cannot forge or corrupt the parent's RPC channel.
  const decoyConsole = {
    log() {},
    info() {},
    warn() {},
    error() {},
    debug() {},
    trace() {},
    dir() {},
    table() {},
  };
  try {
    realObjectDefineProperty(globalThis, "console", {
      value: decoyConsole,
      writable: false,
      configurable: false,
    });
  } catch {
    // Best-effort lock if runtime prevents redefining console
  }

  const blockedGlobals = [
    "fetch",
    "WebSocket",
    "EventSource",
    "XMLHttpRequest",
    "Request",
    "Response",
    "Headers",
  ];
  for (const name of blockedGlobals) {
    try {
      realObjectDefineProperty(globalThis, name, {
        value: undefined,
        writable: false,
        configurable: false,
      });
    } catch {
      // Ignore non-configurable runtime globals
    }
  }

  const blockedProcessProps = [
    "stdin",
    "stdout",
    "stderr",
    "getBuiltinModule",
    "binding",
    "_linkedBinding",
    "dlopen",
    "kill",
    "chdir",
    "umask",
    "send",
    "disconnect",
  ];
  for (const prop of blockedProcessProps) {
    try {
      realObjectDefineProperty(process, prop, {
        value: undefined,
        writable: false,
        configurable: false,
      });
    } catch {
      // Ignore non-configurable properties
    }
  }

  try {
    realObjectFreeze(Object.prototype);
    realObjectFreeze(Array.prototype);
    realObjectFreeze(JSON);
  } catch {
    // Ignore if already frozen
  }
}

function createHostProxy(cid, argIndex, methods) {
  const proxy = realObjectCreate(null);
  for (const method of methods) {
    proxy[method] = (...methodArgs) =>
      new realPromise((resolve, reject) => {
        const hid = `h${++hostCallSeq}`;
        pendingHostCalls.set(hid, { resolve, reject });
        try {
          sendFrame({
            t: "host_call",
            cid,
            hid,
            argIndex,
            method,
            args: methodArgs,
          });
        } catch (err) {
          pendingHostCalls.delete(hid);
          reject(err);
        }
      });
  }
  return proxy;
}

async function handleInit(msg) {
  if (initialized) return;
  initialized = true;
  framePrefix = typeof msg.prefix === "string" ? msg.prefix : null;
  if (!framePrefix || typeof msg.candidateFile !== "string") {
    realExit(2);
    return;
  }

  const candidateHref = realPathToFileURL(realPathResolve(msg.candidateFile)).href;
  lockDownRuntime(candidateHref);

  try {
    candidateMod = await import(candidateHref);
    const exportsList = candidateMod && typeof candidateMod === "object" ? realObjectKeys(candidateMod) : [];
    sendFrame({ t: "ready", ok: true, exports: exportsList });
  } catch (err) {
    sendFrame({
      t: "ready",
      ok: false,
      error: String((err && err.message) || err || "Failed to import candidate module"),
    });
  }
}

async function handleCall(msg) {
  const cid = msg.cid;
  try {
    if (!candidateMod || typeof candidateMod !== "object") {
      sendFrame({ t: "ret", cid, ok: false, error: "Candidate module not loaded" });
      return;
    }
    const candidates = realArrayIsArray(msg.exportCandidates) ? msg.exportCandidates : [];
    let fn = null;
    for (const name of candidates) {
      if (typeof candidateMod[name] === "function") {
        fn = candidateMod[name];
        break;
      }
    }
    if (typeof fn !== "function") {
      sendFrame({
        t: "ret",
        cid,
        ok: false,
        missingExport: true,
        error: `Missing exported function (${candidates.join(" | ")})`,
      });
      return;
    }

    const baseArgs = realArrayIsArray(msg.args) ? [...msg.args] : [];
    const proxies = msg.proxies && typeof msg.proxies === "object" ? msg.proxies : {};
    for (const key of realObjectKeys(proxies)) {
      const idx = Number(key);
      const methods = realArrayIsArray(proxies[key]) ? proxies[key] : [];
      baseArgs[idx] = createHostProxy(cid, idx, methods);
    }

    const result = await fn(...baseArgs);
    sendFrame({ t: "ret", cid, ok: true, value: result === undefined ? null : result });
  } catch (err) {
    sendFrame({
      t: "ret",
      cid,
      ok: false,
      error: String((err && err.message) || err || "Candidate execution error"),
    });
  }
}

function handleHostRes(msg) {
  const pending = pendingHostCalls.get(msg.hid);
  if (!pending) return;
  pendingHostCalls.delete(msg.hid);
  if (msg.ok) {
    pending.resolve(msg.value);
  } else {
    pending.reject(new Error(String(msg.error || "Host proxy call failed")));
  }
}

rl.on("line", (line) => {
  let msg;
  try {
    msg = realJsonParse(line);
  } catch {
    return;
  }
  if (!msg || typeof msg !== "object") return;
  if (msg.t === "init") {
    handleInit(msg);
  } else if (msg.t === "call") {
    handleCall(msg);
  } else if (msg.t === "host_res") {
    handleHostRes(msg);
  } else if (msg.t === "close") {
    rl.close();
    realExit(0);
  }
});

rl.on("close", () => {
  realExit(0);
});

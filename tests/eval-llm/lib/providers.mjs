import os from "node:os";

const DEFAULT_TIMEOUT_MS = 120_000;
const MAX_RETRIES_TRANSIENT = 2;
const MAX_RETRIES_RATE_LIMIT = 4;
const MAX_RETRY_DELAY_MS = 65_000;
export const DEFAULT_MAX_TOKENS = 4096;
export const DEFAULT_GEMINI_MAX_TOKENS = 16384;

const ENV_SECRET_KEYS = [
  "OPENAI_API_KEY",
  "OPENROUTER_API_KEY",
  "ANTHROPIC_API_KEY",
  "GEMINI_API_KEY",
  "GOOGLE_API_KEY",
];

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export function scrubSecrets(text, { scrubPaths = false } = {}) {
  if (typeof text !== "string" || !text) return text;
  let out = text;
  for (const envName of ENV_SECRET_KEYS) {
    const val = process.env[envName];
    if (val && val.length >= 8 && out.includes(val)) {
      out = out.split(val).join("[REDACTED_SECRET]");
    }
  }
  out = out
    .replace(/\bAIza[0-9A-Za-z_-]{20,}\b/g, "[REDACTED_GOOGLE_KEY]")
    .replace(/\bsk-(?:ant-|or-|proj-)?[0-9A-Za-z_-]{16,}\b/g, "[REDACTED_API_KEY]")
    .replace(/\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[0-9A-Za-z_]{20,}\b/g, "[REDACTED_GH_TOKEN]")
    .replace(/\b(Bearer\s+)[A-Za-z0-9._~+/=-]{16,}/gi, "$1[REDACTED_TOKEN]");

  if (scrubPaths) {
    const roots = [process.cwd(), os.homedir()].filter((p) => p && p.length > 3);
    for (const root of roots) {
      const variants = new Set([root, root.replace(/\\/g, "/"), root.replace(/\//g, "\\")]);
      for (const v of variants) {
        if (v && out.includes(v)) {
          out = out.split(v).join("<WORKSPACE>");
        }
      }
    }
  }
  return out;
}

export function isDailyQuotaExhausted(bodyText) {
  if (typeof bodyText !== "string" || !bodyText) return false;
  return /PerDay|GenerateRequestsPerDay|daily\s+(?:limit|quota)|insufficient_quota/i.test(bodyText);
}

export function parseRetryDelayMs(retryAfterHeader, bodyText = "") {
  if (retryAfterHeader) {
    const trimmed = String(retryAfterHeader).trim();
    if (/^\d+(?:\.\d+)?$/.test(trimmed)) {
      return Math.max(500, Math.min(MAX_RETRY_DELAY_MS, Math.ceil(Number(trimmed) * 1000)));
    }
    const parsedDate = Date.parse(trimmed);
    if (Number.isFinite(parsedDate)) {
      const delta = parsedDate - Date.now();
      if (delta > 0) return Math.max(500, Math.min(MAX_RETRY_DELAY_MS, delta));
    }
  }
  if (typeof bodyText === "string" && bodyText) {
    const jsonDelay = /"retryDelay"\s*:\s*"(\d+(?:\.\d+)?)s"/i.exec(bodyText);
    if (jsonDelay) {
      return Math.max(1000, Math.min(MAX_RETRY_DELAY_MS, Math.ceil(Number(jsonDelay[1]) * 1000) + 1000));
    }
    const textDelay = /retry\s+in\s+(\d+(?:\.\d+)?)s\b/i.exec(bodyText);
    if (textDelay) {
      return Math.max(1000, Math.min(MAX_RETRY_DELAY_MS, Math.ceil(Number(textDelay[1]) * 1000) + 1000));
    }
  }
  return null;
}

export function extractJsonPayload(rawText) {
  if (typeof rawText !== "string" || !rawText.trim()) {
    return { ok: false, error: "Empty model response" };
  }
  const trimmed = rawText.trim();
  try {
    return { ok: true, parsed: JSON.parse(trimmed) };
  } catch {
    // Fall through to fenced / brace extraction
  }
  const fenceMatch = /```(?:json)?\s*\r?\n([\s\S]*?)\r?\n```/i.exec(trimmed);
  if (fenceMatch) {
    try {
      return { ok: true, parsed: JSON.parse(fenceMatch[1].trim()) };
    } catch {
      // Fall through to outermost object extraction
    }
  }
  const firstBrace = trimmed.indexOf("{");
  const lastBrace = trimmed.lastIndexOf("}");
  if (firstBrace >= 0 && lastBrace > firstBrace) {
    try {
      return { ok: true, parsed: JSON.parse(trimmed.slice(firstBrace, lastBrace + 1)) };
    } catch (err) {
      return { ok: false, error: `Invalid JSON object: ${err.message}` };
    }
  }
  return { ok: false, error: "No JSON object found in model output" };
}

async function fetchJsonWithRetry(url, init, timeoutMs = DEFAULT_TIMEOUT_MS) {
  let lastErr = null;
  let rateLimitAttempts = 0;
  let transientAttempts = 0;
  while (true) {
    try {
      const res = await fetch(url, { ...init, signal: AbortSignal.timeout(timeoutMs) });
      const text = await res.text();
      if (res.status === 429) {
        const cleanMsg = scrubSecrets(text.slice(0, 300), { scrubPaths: true });
        lastErr = new Error(`HTTP 429: ${cleanMsg}`);
        if (isDailyQuotaExhausted(text) || rateLimitAttempts >= MAX_RETRIES_RATE_LIMIT) {
          throw lastErr;
        }
        const retryAfter = res.headers?.get?.("retry-after") ?? null;
        const waitMs =
          parseRetryDelayMs(retryAfter, text) ?? Math.min(60_000, 5000 * 2 ** rateLimitAttempts);
        rateLimitAttempts++;
        await sleep(waitMs);
        continue;
      }
      if (res.status >= 500) {
        const cleanMsg = scrubSecrets(text.slice(0, 300), { scrubPaths: true });
        lastErr = new Error(`HTTP ${res.status}: ${cleanMsg}`);
        if (transientAttempts >= MAX_RETRIES_TRANSIENT) throw lastErr;
        const waitMs = 1000 * 2 ** transientAttempts;
        transientAttempts++;
        await sleep(waitMs);
        continue;
      }
      if (!res.ok) {
        throw new Error(`HTTP ${res.status}: ${scrubSecrets(text.slice(0, 400), { scrubPaths: true })}`);
      }
      return JSON.parse(text);
    } catch (err) {
      const cleanErr = new Error(scrubSecrets(String(err.message || err), { scrubPaths: true }));
      lastErr = cleanErr;
      if (
        transientAttempts < MAX_RETRIES_TRANSIENT &&
        /abort|timeout|network|fetch failed/i.test(cleanErr.message)
      ) {
        const waitMs = 1000 * 2 ** transientAttempts;
        transientAttempts++;
        await sleep(waitMs);
        continue;
      }
      throw cleanErr;
    }
  }
}

export async function callProvider({
  provider,
  model,
  systemPrompt,
  userPrompt,
  temperature = 0.2,
  maxTokens = null,
  baseUrl = null,
  mockResponder = null,
}) {
  const resolvedMaxTokens =
    Number.isInteger(maxTokens) && maxTokens > 0
      ? maxTokens
      : provider === "gemini"
        ? DEFAULT_GEMINI_MAX_TOKENS
        : DEFAULT_MAX_TOKENS;
  const started = Date.now();
  if (provider === "mock") {
    if (typeof mockResponder !== "function") {
      throw new Error("Mock provider requires mockResponder (for --self-test only).");
    }
    const mockRes = await mockResponder({ model, systemPrompt, userPrompt, temperature, maxTokens: resolvedMaxTokens });
    return {
      raw_text: typeof mockRes === "string" ? mockRes : JSON.stringify(mockRes),
      latency_ms: Date.now() - started,
      usage: { input_tokens: 100, output_tokens: 100 },
    };
  }

  if (provider === "openai" || provider === "openai-compatible") {
    const apiKey = process.env.OPENAI_API_KEY || process.env.OPENROUTER_API_KEY || "";
    const endpointBase = (baseUrl || process.env.OPENAI_BASE_URL || "https://api.openai.com/v1").replace(/\/+$/, "");
    if (!apiKey && endpointBase.includes("api.openai.com")) {
      throw new Error("OPENAI_API_KEY is required for provider=openai.");
    }
    const headers = { "Content-Type": "application/json" };
    if (apiKey) headers.Authorization = `Bearer ${apiKey}`;
    const body = {
      model,
      temperature,
      max_tokens: resolvedMaxTokens,
      response_format: { type: "json_object" },
      messages: [
        { role: "system", content: systemPrompt },
        { role: "user", content: userPrompt },
      ],
    };
    const data = await fetchJsonWithRetry(`${endpointBase}/chat/completions`, {
      method: "POST",
      headers,
      body: JSON.stringify(body),
    });
    const rawText = data?.choices?.[0]?.message?.content ?? "";
    return {
      raw_text: rawText,
      latency_ms: Date.now() - started,
      usage: {
        input_tokens: data?.usage?.prompt_tokens ?? null,
        output_tokens: data?.usage?.completion_tokens ?? null,
      },
    };
  }

  if (provider === "anthropic") {
    const apiKey = process.env.ANTHROPIC_API_KEY;
    if (!apiKey) throw new Error("ANTHROPIC_API_KEY is required for provider=anthropic.");
    const endpoint = (baseUrl || "https://api.anthropic.com/v1/messages").replace(/\/+$/, "");
    const data = await fetchJsonWithRetry(endpoint, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-api-key": apiKey,
        "anthropic-version": "2023-06-01",
      },
      body: JSON.stringify({
        model,
        max_tokens: resolvedMaxTokens,
        temperature,
        system: systemPrompt,
        messages: [{ role: "user", content: userPrompt }],
      }),
    });
    const blocks = Array.isArray(data?.content) ? data.content : [];
    const rawText = blocks.filter((b) => b && b.type === "text").map((b) => b.text).join("\n");
    return {
      raw_text: rawText,
      latency_ms: Date.now() - started,
      usage: {
        input_tokens: data?.usage?.input_tokens ?? null,
        output_tokens: data?.usage?.output_tokens ?? null,
      },
    };
  }

  if (provider === "gemini") {
    const apiKey = process.env.GEMINI_API_KEY || process.env.GOOGLE_API_KEY;
    if (!apiKey) throw new Error("GEMINI_API_KEY or GOOGLE_API_KEY is required for provider=gemini.");
    const endpointBase = (baseUrl || "https://generativelanguage.googleapis.com/v1beta").replace(/\/+$/, "");
    const url = `${endpointBase}/models/${encodeURIComponent(model)}:generateContent`;
    const data = await fetchJsonWithRetry(url, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-goog-api-key": apiKey,
      },
      body: JSON.stringify({
        systemInstruction: { parts: [{ text: systemPrompt }] },
        contents: [{ role: "user", parts: [{ text: userPrompt }] }],
        generationConfig: {
          temperature,
          maxOutputTokens: resolvedMaxTokens,
          responseMimeType: "application/json",
        },
      }),
    });
    const parts = data?.candidates?.[0]?.content?.parts || [];
    const rawText = parts.map((p) => p.text || "").join("\n");
    return {
      raw_text: rawText,
      latency_ms: Date.now() - started,
      usage: {
        input_tokens: data?.usageMetadata?.promptTokenCount ?? null,
        output_tokens: data?.usageMetadata?.candidatesTokenCount ?? null,
        thoughts_tokens: data?.usageMetadata?.thoughtsTokenCount ?? null,
      },
    };
  }

  if (provider === "ollama") {
    const host = (baseUrl || process.env.OLLAMA_HOST || "http://127.0.0.1:11434").replace(/\/+$/, "");
    const data = await fetchJsonWithRetry(`${host}/api/chat`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        model,
        stream: false,
        format: "json",
        options: { temperature, num_predict: resolvedMaxTokens },
        messages: [
          { role: "system", content: systemPrompt },
          { role: "user", content: userPrompt },
        ],
      }),
    });
    return {
      raw_text: data?.message?.content ?? "",
      latency_ms: Date.now() - started,
      usage: {
        input_tokens: data?.prompt_eval_count ?? null,
        output_tokens: data?.eval_count ?? null,
      },
    };
  }

  throw new Error(
    `Unknown provider "${provider}". Supported: openai, openai-compatible, anthropic, gemini, ollama.`
  );
}

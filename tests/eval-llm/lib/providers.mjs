const DEFAULT_TIMEOUT_MS = 120_000;
const MAX_RETRIES = 2;

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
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
  for (let attempt = 0; attempt <= MAX_RETRIES; attempt++) {
    try {
      const res = await fetch(url, { ...init, signal: AbortSignal.timeout(timeoutMs) });
      const text = await res.text();
      if (res.status === 429 || res.status >= 500) {
        lastErr = new Error(`HTTP ${res.status}: ${text.slice(0, 300)}`);
        if (attempt < MAX_RETRIES) {
          await sleep(1000 * 2 ** attempt);
          continue;
        }
        throw lastErr;
      }
      if (!res.ok) {
        throw new Error(`HTTP ${res.status}: ${text.slice(0, 400)}`);
      }
      return JSON.parse(text);
    } catch (err) {
      lastErr = err;
      if (attempt < MAX_RETRIES && /abort|timeout|network|fetch failed/i.test(String(err.message || err))) {
        await sleep(1000 * 2 ** attempt);
        continue;
      }
      throw err;
    }
  }
  throw lastErr;
}

export async function callProvider({
  provider,
  model,
  systemPrompt,
  userPrompt,
  temperature = 0.2,
  maxTokens = 4096,
  baseUrl = null,
  mockResponder = null,
}) {
  const started = Date.now();
  if (provider === "mock") {
    if (typeof mockResponder !== "function") {
      throw new Error("Mock provider requires mockResponder (for --self-test only).");
    }
    const mockRes = await mockResponder({ model, systemPrompt, userPrompt, temperature });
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
      max_tokens: maxTokens,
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
        max_tokens: maxTokens,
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
          maxOutputTokens: maxTokens,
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
        options: { temperature, num_predict: maxTokens },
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

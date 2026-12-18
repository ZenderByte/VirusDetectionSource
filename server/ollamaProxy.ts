import dns from 'node:dns/promises';
import net from 'node:net';
import { MODEL_NAME_PATTERN } from '../src/shared/ollamaUtils.ts';
import {
  isBlockedResolvedIp,
  validateOllamaBaseUrl,
} from '../src/shared/systemParsers.ts';
import type {
  OllamaChatMessage,
  OllamaModelInfo,
  OllamaModelsResponse,
  OllamaScanBatchResponse,
} from '../src/shared/types.ts';

const MODELS_TIMEOUT_MS = 10_000;
const STREAM_IDLE_TIMEOUT_MS = 120_000;
const STREAM_TOTAL_TIMEOUT_MS = 480_000;
const MAX_STREAM_CHARS = 2 * 1024 * 1024;
const MAX_ERROR_BODY_CHARS = 8_192;
const DEFAULT_NUM_PREDICT = 2_048;

function readAllowlistOptions() {
  const allowedHosts = (process.env.OLLAMA_ALLOWED_HOSTS ?? '')
    .split(',')
    .map((item) => item.trim())
    .filter(Boolean);
  const allowedPorts = (process.env.OLLAMA_ALLOWED_PORTS ?? '')
    .split(',')
    .map((item) => Number.parseInt(item.trim(), 10))
    .filter((n) => Number.isInteger(n) && n >= 1 && n <= 65535);
  return { allowedHosts, allowedPorts };
}

export class OllamaProxyError extends Error {
  statusCode: number;
  constructor(statusCode: number, message: string) {
    super(message);
    this.statusCode = statusCode;
  }
}

interface ValidatedTarget {
  baseUrl: string;
  hostname: string;
  isLoopback: boolean;
}

async function resolveAndValidateTarget(rawBaseUrl: unknown): Promise<ValidatedTarget> {
  if (typeof rawBaseUrl !== 'string') {
    throw new OllamaProxyError(400, 'Ollama server URL must be a string.');
  }
  const validation = validateOllamaBaseUrl(rawBaseUrl, readAllowlistOptions());
  if (!validation.ok || !validation.normalizedUrl || !validation.hostname) {
    throw new OllamaProxyError(400, validation.error ?? 'Invalid Ollama server URL.');
  }

  const host = validation.hostname;
  const allowLoopback = Boolean(validation.isLoopback);
  const allowPrivate = Boolean(validation.isExplicitlyAllowlisted);

  if (net.isIP(host)) {
    if (isBlockedResolvedIp(host, allowLoopback, allowPrivate)) {
      throw new OllamaProxyError(403, 'Target IP address is blocked by network policy.');
    }
    return { baseUrl: validation.normalizedUrl, hostname: host, isLoopback: allowLoopback };
  }

  try {
    const records = await dns.lookup(host, { all: true });
    if (records.length === 0) {
      throw new OllamaProxyError(502, `Could not resolve hostname "${host}".`);
    }
    for (const rec of records) {
      if (isBlockedResolvedIp(rec.address, allowLoopback, allowPrivate)) {
        throw new OllamaProxyError(
          403,
          `Hostname "${host}" resolved to a blocked address (${rec.address}).`
        );
      }
    }
  } catch (err) {
    if (err instanceof OllamaProxyError) throw err;
    throw new OllamaProxyError(502, `Could not resolve Ollama host "${host}".`);
  }

  return { baseUrl: validation.normalizedUrl, hostname: host, isLoopback: allowLoopback };
}

function collectErrorCodes(err: unknown, depth = 0, out = new Set<string>()): Set<string> {
  if (!err || typeof err !== 'object' || depth > 4) return out;
  const rec = err as { code?: unknown; cause?: unknown; errors?: unknown };
  if (typeof rec.code === 'string' && rec.code) {
    out.add(rec.code);
  }
  if (rec.cause) {
    collectErrorCodes(rec.cause, depth + 1, out);
  }
  if (Array.isArray(rec.errors)) {
    for (const nested of rec.errors) {
      collectErrorCodes(nested, depth + 1, out);
    }
  }
  return out;
}

function mapFetchError(
  err: unknown,
  baseUrl: string,
  timeoutSeconds: number,
  clientSignal?: AbortSignal
): OllamaProxyError {
  if (err instanceof OllamaProxyError) return err;
  if (clientSignal?.aborted) {
    return new OllamaProxyError(499, 'Scan request was cancelled.');
  }
  const e = err as { name?: string; message?: string };
  const codes = collectErrorCodes(err);
  if (
    e?.name === 'TimeoutError' ||
    e?.name === 'AbortError' ||
    codes.has('ETIMEDOUT') ||
    codes.has('UND_ERR_CONNECT_TIMEOUT') ||
    codes.has('UND_ERR_HEADERS_TIMEOUT') ||
    codes.has('UND_ERR_BODY_TIMEOUT')
  ) {
    return new OllamaProxyError(
      504,
      `Timed out waiting for Ollama at ${baseUrl} after ${timeoutSeconds}s. Try a smaller batch size or faster model in Settings.`
    );
  }
  if (codes.has('ECONNREFUSED')) {
    return new OllamaProxyError(
      502,
      `Could not connect to Ollama at ${baseUrl}. Start Ollama on your machine (ollama serve) or update the URL in Settings.`
    );
  }
  if (codes.has('ENOTFOUND') || codes.has('EAI_AGAIN')) {
    return new OllamaProxyError(502, `Could not find Ollama host at ${baseUrl}.`);
  }
  if (codes.has('ECONNRESET') || codes.has('UND_ERR_SOCKET')) {
    return new OllamaProxyError(
      502,
      `Ollama closed the connection at ${baseUrl} before finishing. Check that the model fits in memory and Ollama is still running.`
    );
  }
  return new OllamaProxyError(
    502,
    `Failed to reach Ollama at ${baseUrl}. Verify Ollama is running and accessible.`
  );
}

function createLinkedSignal(
  timeoutMs: number,
  clientSignal?: AbortSignal
): { signal: AbortSignal; cleanup: () => void; wasTimedOut: () => boolean } {
  const controller = new AbortController();
  let timedOut = false;

  const onClientAbort = () => {
    controller.abort(clientSignal?.reason ?? new Error('Client aborted'));
  };

  if (clientSignal?.aborted) {
    onClientAbort();
    return { signal: controller.signal, cleanup: () => {}, wasTimedOut: () => false };
  }

  clientSignal?.addEventListener('abort', onClientAbort, { once: true });

  const timer = setTimeout(() => {
    timedOut = true;
    controller.abort(new Error('Request timed out'));
  }, timeoutMs);

  const cleanup = () => {
    clearTimeout(timer);
    clientSignal?.removeEventListener('abort', onClientAbort);
  };

  return { signal: controller.signal, cleanup, wasTimedOut: () => timedOut };
}

function buildIpv4LoopbackFallbackUrl(target: ValidatedTarget): string | null {
  if (!target.isLoopback || target.hostname.toLowerCase() !== 'localhost') {
    return null;
  }
  try {
    const parsed = new URL(target.baseUrl);
    if (parsed.hostname.toLowerCase() !== 'localhost') return null;
    parsed.hostname = '127.0.0.1';
    return parsed.toString().replace(/\/+$/, '');
  } catch {
    return null;
  }
}

async function fetchWithLocalhostFallback(
  target: ValidatedTarget,
  pathSuffix: string,
  init: Omit<RequestInit, 'redirect'>
): Promise<Response> {
  try {
    return await fetch(`${target.baseUrl}${pathSuffix}`, {
      ...init,
      redirect: 'error',
    });
  } catch (err) {
    if (init.signal?.aborted) throw err;
    const codes = collectErrorCodes(err);
    const shouldRetryIpv4 =
      codes.has('ECONNREFUSED') ||
      codes.has('ETIMEDOUT') ||
      codes.has('UND_ERR_CONNECT_TIMEOUT');
    const fallbackBase = shouldRetryIpv4 ? buildIpv4LoopbackFallbackUrl(target) : null;
    if (!fallbackBase) throw err;
    return await fetch(`${fallbackBase}${pathSuffix}`, {
      ...init,
      redirect: 'error',
    });
  }
}

async function cancelBodyQuietly(response: Response): Promise<void> {
  try {
    await response.body?.cancel();
  } catch {
    // Ignore cancellation errors on already closed bodies.
  }
}

async function readBoundedText(response: Response, maxChars: number): Promise<string> {
  if (!response.body) return '';
  const reader = response.body.getReader();
  const decoder = new TextDecoder('utf-8');
  let out = '';
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      out += decoder.decode(value, { stream: true });
      if (out.length >= maxChars) {
        out = out.slice(0, maxChars);
        await reader.cancel().catch(() => {});
        break;
      }
    }
    out += decoder.decode();
    return out;
  } finally {
    reader.releaseLock();
  }
}

function isAcceptedJsonContentType(contentType: string): boolean {
  const lowered = contentType.toLowerCase();
  if (!lowered) return true;
  return (
    lowered.includes('application/json') ||
    lowered.includes('application/x-ndjson') ||
    lowered.includes('application/ndjson') ||
    lowered.includes('text/plain') ||
    lowered.includes('+json')
  );
}

export function computeNumCtx(totalChars: number): number {
  const safeChars = Number.isFinite(totalChars) && totalChars > 0 ? totalChars : 0;
  // Local tokenizers average ~3-3.5 chars/token on dense tasklist lines; use 2.8 plus output headroom.
  const estimatedTokens = Math.ceil(safeChars / 2.8) + 2_560;
  const rounded = Math.ceil(estimatedTokens / 1_024) * 1_024;
  return Math.min(32_768, Math.max(4_096, rounded));
}

export interface ParsedOllamaStream {
  content: string;
  thinking: string;
  durationMs: number | null;
  doneReason: string | null;
}

interface RawOllamaChunk {
  error?: unknown;
  message?: {
    content?: unknown;
    thinking?: unknown;
  };
  response?: unknown;
  thinking?: unknown;
  total_duration?: unknown;
  done_reason?: unknown;
  done?: unknown;
}

function applyOllamaChunk(
  chunk: RawOllamaChunk,
  acc: {
    content: string;
    thinking: string;
    durationMs: number | null;
    doneReason: string | null;
    totalChars: number;
  },
  model: string
): void {
  if (typeof chunk.error === 'string' && chunk.error.trim()) {
    throw new OllamaProxyError(502, formatOllamaErrorDetail(chunk.error, model));
  }
  const contentPiece =
    typeof chunk.message?.content === 'string'
      ? chunk.message.content
      : typeof chunk.response === 'string'
        ? chunk.response
        : '';
  const thinkingPiece =
    typeof chunk.message?.thinking === 'string'
      ? chunk.message.thinking
      : typeof chunk.thinking === 'string'
        ? chunk.thinking
        : '';

  acc.totalChars += contentPiece.length + thinkingPiece.length;
  if (acc.totalChars > MAX_STREAM_CHARS) {
    throw new OllamaProxyError(
      502,
      `Model "${model}" exceeded the maximum response size. Try a smaller batch size or another model in Settings.`
    );
  }
  if (contentPiece) acc.content += contentPiece;
  if (thinkingPiece) acc.thinking += thinkingPiece;

  if (typeof chunk.total_duration === 'number' && Number.isFinite(chunk.total_duration)) {
    acc.durationMs = Math.round(chunk.total_duration / 1_000_000);
  }
  if (typeof chunk.done_reason === 'string' && chunk.done_reason.trim()) {
    acc.doneReason = chunk.done_reason.trim();
  }
}

export async function readOllamaStream(
  body: ReadableStream<Uint8Array>,
  options: {
    model: string;
    baseUrl: string;
    contentType?: string;
    idleTimeoutMs?: number;
    totalTimeoutMs?: number;
    clientSignal?: AbortSignal;
  }
): Promise<ParsedOllamaStream> {
  const idleTimeoutMs = options.idleTimeoutMs ?? STREAM_IDLE_TIMEOUT_MS;
  const totalTimeoutMs = options.totalTimeoutMs ?? STREAM_TOTAL_TIMEOUT_MS;
  const isSingleJsonHint =
    Boolean(options.contentType) &&
    options.contentType!.toLowerCase().includes('application/json') &&
    !options.contentType!.toLowerCase().includes('ndjson');

  const reader = body.getReader();
  const decoder = new TextDecoder('utf-8');
  const startedAt = Date.now();

  const acc = {
    content: '',
    thinking: '',
    durationMs: null as number | null,
    doneReason: null as string | null,
    totalChars: 0,
  };

  let lineBuffer = '';
  let rawBytesRead = 0;
  let fullJsonFallback = '';
  let parsedChunkCount = 0;

  const consumeLine = (line: string) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    try {
      const parsed = JSON.parse(trimmed) as RawOllamaChunk;
      if (parsed && typeof parsed === 'object') {
        applyOllamaChunk(parsed, acc, options.model);
        parsedChunkCount += 1;
      }
    } catch (err) {
      if (err instanceof OllamaProxyError) throw err;
      // If the upstream sent pretty-printed single JSON, it will be parsed after EOF.
    }
  };

  const readNextWithTimeout = async (): Promise<ReadableStreamReadResult<Uint8Array>> => {
    const elapsed = Date.now() - startedAt;
    const remainingTotal = totalTimeoutMs - elapsed;
    if (remainingTotal <= 0) {
      throw new OllamaProxyError(
        504,
        `Timed out waiting for Ollama at ${options.baseUrl} to finish after ${Math.round(totalTimeoutMs / 1000)}s.`
      );
    }
    const waitMs = Math.min(idleTimeoutMs, remainingTotal);

    return await new Promise<ReadableStreamReadResult<Uint8Array>>((resolve, reject) => {
      let settled = false;
      const onAbort = () => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        void reader.cancel().catch(() => {});
        reject(new OllamaProxyError(499, 'Scan request was cancelled.'));
      };
      if (options.clientSignal?.aborted) {
        onAbort();
        return;
      }
      options.clientSignal?.addEventListener('abort', onAbort, { once: true });

      const timer = setTimeout(() => {
        if (settled) return;
        settled = true;
        options.clientSignal?.removeEventListener('abort', onAbort);
        void reader.cancel().catch(() => {});
        reject(
          new OllamaProxyError(
            504,
            `Timed out waiting for the next response chunk from Ollama at ${options.baseUrl} after ${Math.round(waitMs / 1000)}s.`
          )
        );
      }, waitMs);

      reader.read().then(
        (res) => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          options.clientSignal?.removeEventListener('abort', onAbort);
          resolve(res);
        },
        (err) => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          options.clientSignal?.removeEventListener('abort', onAbort);
          reject(err);
        }
      );
    });
  };

  try {
    while (true) {
      const { value, done } = await readNextWithTimeout();
      if (done) break;
      if (value) {
        rawBytesRead += value.byteLength;
        if (rawBytesRead > MAX_STREAM_CHARS * 2) {
          await reader.cancel().catch(() => {});
          throw new OllamaProxyError(
            502,
            `Model "${options.model}" returned an unexpectedly large stream.`
          );
        }
        const decoded = decoder.decode(value, { stream: true });
        if (isSingleJsonHint && parsedChunkCount === 0 && fullJsonFallback.length < MAX_STREAM_CHARS) {
          fullJsonFallback += decoded;
        }
        lineBuffer += decoded;
        let newlineIdx = lineBuffer.indexOf('\n');
        while (newlineIdx !== -1) {
          const line = lineBuffer.slice(0, newlineIdx);
          lineBuffer = lineBuffer.slice(newlineIdx + 1);
          consumeLine(line);
          newlineIdx = lineBuffer.indexOf('\n');
        }
      }
    }

    const tail = decoder.decode();
    if (tail) {
      lineBuffer += tail;
      if (isSingleJsonHint && parsedChunkCount === 0 && fullJsonFallback.length < MAX_STREAM_CHARS) {
        fullJsonFallback += tail;
      }
    }
    if (lineBuffer.trim()) {
      consumeLine(lineBuffer);
    }

    if (parsedChunkCount === 0 && fullJsonFallback.trim()) {
      try {
        const single = JSON.parse(fullJsonFallback.trim()) as RawOllamaChunk;
        if (single && typeof single === 'object') {
          applyOllamaChunk(single, acc, options.model);
          parsedChunkCount += 1;
        }
      } catch (err) {
        if (err instanceof OllamaProxyError) throw err;
      }
    }

    if (parsedChunkCount === 0 && rawBytesRead > 0) {
      throw new OllamaProxyError(
        502,
        `Ollama at ${options.baseUrl} returned an unreadable response format.`
      );
    }

    return {
      content: acc.content,
      thinking: acc.thinking,
      durationMs: acc.durationMs,
      doneReason: acc.doneReason,
    };
  } catch (err) {
    await reader.cancel().catch(() => {});
    throw err;
  } finally {
    reader.releaseLock();
  }
}

interface RawOllamaTag {
  name?: string;
  model?: string;
  size?: number;
  modified_at?: string;
  details?: {
    parameter_size?: string;
    quantization_level?: string;
  };
}

export async function fetchOllamaModels(
  rawBaseUrl: unknown,
  signal?: AbortSignal
): Promise<OllamaModelsResponse> {
  const target = await resolveAndValidateTarget(rawBaseUrl);
  const linked = createLinkedSignal(MODELS_TIMEOUT_MS, signal);

  let response: Response;
  try {
    response = await fetchWithLocalhostFallback(target, '/api/tags', {
      method: 'GET',
      headers: { Accept: 'application/json' },
      signal: linked.signal,
    });
  } catch (err) {
    linked.cleanup();
    throw mapFetchError(err, target.baseUrl, Math.round(MODELS_TIMEOUT_MS / 1000), signal);
  }

  try {
    const contentType = response.headers.get('content-type') ?? '';
    if (!response.ok) {
      await cancelBodyQuietly(response);
      throw new OllamaProxyError(
        502,
        `Ollama at ${target.baseUrl} returned HTTP ${response.status} while listing models.`
      );
    }
    if (!isAcceptedJsonContentType(contentType)) {
      await cancelBodyQuietly(response);
      throw new OllamaProxyError(
        502,
        `The server at ${target.baseUrl} did not return a valid Ollama JSON response.`
      );
    }

    const rawText = await readBoundedText(response, MAX_STREAM_CHARS);
    let data: { models?: RawOllamaTag[] };
    try {
      data = JSON.parse(rawText) as { models?: RawOllamaTag[] };
    } catch {
      throw new OllamaProxyError(
        502,
        `The server at ${target.baseUrl} returned invalid JSON while listing models.`
      );
    }

    const rawModels = Array.isArray(data.models) ? data.models : [];

    const models: OllamaModelInfo[] = rawModels
      .map((m) => {
        const name = (m.name || m.model || '').trim();
        return {
          name,
          size: typeof m.size === 'number' ? m.size : null,
          parameterSize: m.details?.parameter_size ?? null,
          quantizationLevel: m.details?.quantization_level ?? null,
          modifiedAt: m.modified_at ?? null,
        };
      })
      .filter((m) => m.name.length > 0)
      .sort((a, b) => a.name.localeCompare(b.name));

    return { models, baseUrl: target.baseUrl };
  } catch (err) {
    if (err instanceof OllamaProxyError) throw err;
    throw mapFetchError(err, target.baseUrl, Math.round(MODELS_TIMEOUT_MS / 1000), signal);
  } finally {
    linked.cleanup();
  }
}

function validateMessages(raw: unknown): { messages: OllamaChatMessage[]; totalChars: number } {
  if (!Array.isArray(raw) || raw.length === 0 || raw.length > 4) {
    throw new OllamaProxyError(400, 'Invalid prompt payload.');
  }
  let totalChars = 0;
  const cleaned: OllamaChatMessage[] = [];
  for (const item of raw) {
    if (!item || typeof item !== 'object') {
      throw new OllamaProxyError(400, 'Invalid message entry.');
    }
    const rec = item as Record<string, unknown>;
    if (rec.role !== 'system' && rec.role !== 'user' && rec.role !== 'assistant') {
      throw new OllamaProxyError(400, 'Unsupported message role.');
    }
    if (typeof rec.content !== 'string' || !rec.content.trim()) {
      throw new OllamaProxyError(400, 'Message content cannot be empty.');
    }
    totalChars += rec.content.length;
    if (totalChars > 260_000) {
      throw new OllamaProxyError(
        413,
        'Batch payload is too large. Lower the batch size in Settings.'
      );
    }
    cleaned.push({ role: rec.role, content: rec.content });
  }
  return { messages: cleaned, totalChars };
}

function flattenMessagesForGenerate(messages: OllamaChatMessage[]): string {
  const systemParts: string[] = [];
  const otherParts: string[] = [];
  for (const msg of messages) {
    if (msg.role === 'system') {
      systemParts.push(msg.content);
    } else if (msg.role === 'assistant') {
      otherParts.push(`Assistant:\n${msg.content}`);
    } else {
      otherParts.push(msg.content);
    }
  }
  return [...systemParts, ...otherParts].join('\n\n');
}

function isModelNotFoundResponse(status: number, rawBody: string): boolean {
  if (status !== 404 && status !== 400) return false;
  if (/404 page not found/i.test(rawBody) && !/model/i.test(rawBody)) {
    return false;
  }
  try {
    const parsed = JSON.parse(rawBody) as { error?: string };
    if (typeof parsed.error === 'string' && /not found/i.test(parsed.error)) {
      return true;
    }
  } catch {
    // Ignore parse error
  }
  return status === 404 && /model/i.test(rawBody);
}

interface ChatAttemptOptions {
  endpoint: '/api/chat' | '/api/generate';
  useJsonFormat: boolean;
  think?: boolean;
}

export async function runOllamaScanBatch(params: {
  baseUrl: unknown;
  model: unknown;
  messages: unknown;
  signal?: AbortSignal;
}): Promise<OllamaScanBatchResponse> {
  const target = await resolveAndValidateTarget(params.baseUrl);
  if (typeof params.model !== 'string' || !MODEL_NAME_PATTERN.test(params.model.trim())) {
    throw new OllamaProxyError(400, 'Provide a valid Ollama model name in Settings.');
  }
  const model = params.model.trim();
  const { messages, totalChars } = validateMessages(params.messages);
  const numCtx = computeNumCtx(totalChars);
  const batchStartedAt = Date.now();

  const executeAttempt = async (
    opts: ChatAttemptOptions
  ): Promise<
    | { ok: true; stream: ParsedOllamaStream }
    | { ok: false; status: number; errText: string }
  > => {
    const remainingMs = STREAM_TOTAL_TIMEOUT_MS - (Date.now() - batchStartedAt);
    if (remainingMs <= 1_000) {
      throw new OllamaProxyError(
        504,
        `Timed out waiting for Ollama at ${target.baseUrl}. Try a smaller batch size in Settings.`
      );
    }

    const body: Record<string, unknown> =
      opts.endpoint === '/api/chat'
        ? {
            model,
            stream: true,
            messages,
            options: {
              temperature: 0.1,
              num_ctx: numCtx,
              num_predict: DEFAULT_NUM_PREDICT,
            },
          }
        : {
            model,
            stream: true,
            prompt: flattenMessagesForGenerate(messages),
            options: {
              temperature: 0.1,
              num_ctx: numCtx,
              num_predict: DEFAULT_NUM_PREDICT,
            },
          };

    if (opts.useJsonFormat) {
      body.format = 'json';
    }
    if (opts.think === false) {
      body.think = false;
    }

    const linked = createLinkedSignal(remainingMs, params.signal);
    let response: Response;
    try {
      response = await fetchWithLocalhostFallback(target, opts.endpoint, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/x-ndjson, application/json',
        },
        body: JSON.stringify(body),
        signal: linked.signal,
      });
    } catch (err) {
      linked.cleanup();
      throw mapFetchError(
        err,
        target.baseUrl,
        Math.round(remainingMs / 1000),
        params.signal
      );
    }

    try {
      if (!response.ok) {
        const errText = await readBoundedText(response, MAX_ERROR_BODY_CHARS).catch(() => '');
        return { ok: false, status: response.status, errText };
      }

      const contentType = response.headers.get('content-type') ?? '';
      if (!isAcceptedJsonContentType(contentType)) {
        await cancelBodyQuietly(response);
        throw new OllamaProxyError(
          502,
          `Ollama at ${target.baseUrl} returned an unexpected non-JSON response.`
        );
      }

      if (!response.body) {
        throw new OllamaProxyError(502, `Model "${model}" returned an empty response.`);
      }

      const stream = await readOllamaStream(response.body, {
        model,
        baseUrl: target.baseUrl,
        contentType,
        idleTimeoutMs: STREAM_IDLE_TIMEOUT_MS,
        totalTimeoutMs: remainingMs,
        clientSignal: params.signal,
      });
      return { ok: true, stream };
    } catch (err) {
      if (err instanceof OllamaProxyError) throw err;
      throw mapFetchError(
        err,
        target.baseUrl,
        Math.round(remainingMs / 1000),
        params.signal
      );
    } finally {
      linked.cleanup();
    }
  };

  let endpoint: '/api/chat' | '/api/generate' = '/api/chat';
  let attempt = await executeAttempt({ endpoint, useJsonFormat: true });

  // Fall back to /api/generate for very old Ollama servers that lack /api/chat.
  if (
    !attempt.ok &&
    (attempt.status === 405 ||
      (attempt.status === 404 && !isModelNotFoundResponse(attempt.status, attempt.errText)))
  ) {
    endpoint = '/api/generate';
    attempt = await executeAttempt({ endpoint, useJsonFormat: true });
  }

  // Some models reject or fail with strict format: "json"; retry without it.
  if (
    !attempt.ok &&
    (attempt.status === 400 || attempt.status === 500) &&
    /format|grammar|json schema/i.test(attempt.errText)
  ) {
    attempt = await executeAttempt({ endpoint, useJsonFormat: false });
  }

  if (!attempt.ok) {
    const status = isModelNotFoundResponse(attempt.status, attempt.errText)
      ? 404
      : attempt.status === 400
        ? 400
        : attempt.status === 404
          ? 404
          : 502;
    throw new OllamaProxyError(
      status,
      extractOllamaErrorMessage(attempt.errText, model, attempt.status)
    );
  }

  let bestStream = attempt.stream;

  // Handle reasoning models (qwen3, deepseek-r1, gpt-oss) or format:"json" quirks returning empty content.
  if (!bestStream.content.trim()) {
    const hadThinking = bestStream.thinking.trim().length > 0;
    const retryWithNoThink = await executeAttempt({
      endpoint,
      useJsonFormat: false,
      think: false,
    });

    if (retryWithNoThink.ok) {
      if (retryWithNoThink.stream.content.trim()) {
        bestStream = retryWithNoThink.stream;
      } else if (!hadThinking && retryWithNoThink.stream.thinking.trim()) {
        bestStream = retryWithNoThink.stream;
      }
    } else if (
      retryWithNoThink.status === 400 &&
      /think|unknown field|invalid/i.test(retryWithNoThink.errText)
    ) {
      const retryPlain = await executeAttempt({
        endpoint,
        useJsonFormat: false,
      });
      if (retryPlain.ok && retryPlain.stream.content.trim()) {
        bestStream = retryPlain.stream;
      } else if (retryPlain.ok && !hadThinking && retryPlain.stream.thinking.trim()) {
        bestStream = retryPlain.stream;
      }
    }
  }

  const rawContent = bestStream.content.trim()
    ? bestStream.content
    : bestStream.thinking.trim()
      ? bestStream.thinking
      : '';

  if (!rawContent) {
    throw new OllamaProxyError(
      502,
      `Model "${model}" returned an empty response. Try another model or smaller batch size in Settings.`
    );
  }

  return { rawContent, model, durationMs: bestStream.durationMs };
}

function formatOllamaErrorDetail(detail: string, model: string): string {
  const trimmed = detail.trim();
  if (/not found/i.test(trimmed)) {
    return `Model "${model}" is not installed in Ollama. Pull it with "ollama pull ${model}" or choose another model in Settings.`;
  }
  return trimmed.slice(0, 260);
}

function extractOllamaErrorMessage(rawBody: string, model: string, status: number): string {
  try {
    const parsed = JSON.parse(rawBody) as { error?: string };
    if (typeof parsed.error === 'string' && parsed.error.trim()) {
      return formatOllamaErrorDetail(parsed.error, model);
    }
  } catch {
    // Ignore parse error
  }
  if (status === 404) {
    return `Model "${model}" was not found in Ollama. Run "ollama pull ${model}" or pick an installed model in Settings.`;
  }
  return `Ollama returned HTTP ${status} while analyzing this batch.`;
}

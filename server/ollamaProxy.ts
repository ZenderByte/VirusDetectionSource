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

async function resolveAndValidateTarget(rawBaseUrl: unknown): Promise<string> {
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
    return validation.normalizedUrl;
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

  return validation.normalizedUrl;
}

function mapFetchError(err: unknown, baseUrl: string, timeoutSeconds: number): OllamaProxyError {
  if (err instanceof OllamaProxyError) return err;
  const e = err as { name?: string; message?: string; cause?: { code?: string } };
  const code = e?.cause?.code ?? '';
  if (e?.name === 'TimeoutError' || e?.name === 'AbortError') {
    return new OllamaProxyError(
      504,
      `Timed out waiting for Ollama at ${baseUrl} after ${timeoutSeconds}s.`
    );
  }
  if (code === 'ECONNREFUSED') {
    return new OllamaProxyError(
      502,
      `Could not connect to Ollama at ${baseUrl}. Start Ollama on your machine (ollama serve) or update the URL in Settings.`
    );
  }
  if (code === 'ENOTFOUND' || code === 'EAI_AGAIN') {
    return new OllamaProxyError(502, `Could not find Ollama host at ${baseUrl}.`);
  }
  return new OllamaProxyError(
    502,
    `Failed to reach Ollama at ${baseUrl}. Verify Ollama is running and accessible.`
  );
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

export async function fetchOllamaModels(rawBaseUrl: unknown): Promise<OllamaModelsResponse> {
  const baseUrl = await resolveAndValidateTarget(rawBaseUrl);
  const endpoint = `${baseUrl}/api/tags`;

  let response: Response;
  try {
    response = await fetch(endpoint, {
      method: 'GET',
      headers: { Accept: 'application/json' },
      redirect: 'error',
      signal: AbortSignal.timeout(10_000),
    });
  } catch (err) {
    throw mapFetchError(err, baseUrl, 10);
  }

  const contentType = response.headers.get('content-type') ?? '';
  if (!response.ok) {
    throw new OllamaProxyError(
      502,
      `Ollama at ${baseUrl} returned HTTP ${response.status} while listing models.`
    );
  }
  if (!contentType.includes('application/json')) {
    throw new OllamaProxyError(
      502,
      `The server at ${baseUrl} did not return a valid Ollama JSON response.`
    );
  }

  const data = (await response.json()) as { models?: RawOllamaTag[] };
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

  return { models, baseUrl };
}

function validateMessages(raw: unknown): OllamaChatMessage[] {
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
      throw new OllamaProxyError(413, 'Batch payload is too large. Lower the batch size in Settings.');
    }
    cleaned.push({ role: rec.role, content: rec.content });
  }
  return cleaned;
}

export async function runOllamaScanBatch(params: {
  baseUrl: unknown;
  model: unknown;
  messages: unknown;
}): Promise<OllamaScanBatchResponse> {
  const baseUrl = await resolveAndValidateTarget(params.baseUrl);
  if (typeof params.model !== 'string' || !MODEL_NAME_PATTERN.test(params.model.trim())) {
    throw new OllamaProxyError(400, 'Provide a valid Ollama model name in Settings.');
  }
  const model = params.model.trim();
  const messages = validateMessages(params.messages);
  const endpoint = `${baseUrl}/api/chat`;

  const callOllama = async (useJsonFormat: boolean): Promise<Response> => {
    const body: Record<string, unknown> = {
      model,
      stream: false,
      messages,
      options: {
        temperature: 0.1,
      },
    };
    if (useJsonFormat) {
      body.format = 'json';
    }
    return fetch(endpoint, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json',
      },
      body: JSON.stringify(body),
      redirect: 'error',
      signal: AbortSignal.timeout(180_000),
    });
  };

  let response: Response;
  try {
    response = await callOllama(true);
    if (response.status === 400) {
      const errText = await response.text();
      if (/format/i.test(errText)) {
        response = await callOllama(false);
      } else {
        throw new OllamaProxyError(
          400,
          extractOllamaErrorMessage(errText, model, response.status)
        );
      }
    }
  } catch (err) {
    throw mapFetchError(err, baseUrl, 180);
  }

  if (!response.ok) {
    const errText = await response.text().catch(() => '');
    throw new OllamaProxyError(
      response.status === 404 ? 404 : 502,
      extractOllamaErrorMessage(errText, model, response.status)
    );
  }

  const contentType = response.headers.get('content-type') ?? '';
  if (!contentType.includes('application/json')) {
    throw new OllamaProxyError(
      502,
      `Ollama at ${baseUrl} returned an unexpected non-JSON response.`
    );
  }

  const data = (await response.json()) as {
    message?: { content?: string };
    response?: string;
    total_duration?: number;
  };
  const rawContent =
    typeof data.message?.content === 'string'
      ? data.message.content
      : typeof data.response === 'string'
        ? data.response
        : '';

  if (!rawContent.trim()) {
    throw new OllamaProxyError(502, `Model "${model}" returned an empty response.`);
  }

  const durationMs =
    typeof data.total_duration === 'number' && Number.isFinite(data.total_duration)
      ? Math.round(data.total_duration / 1_000_000)
      : null;

  return { rawContent, model, durationMs };
}

function extractOllamaErrorMessage(rawBody: string, model: string, status: number): string {
  try {
    const parsed = JSON.parse(rawBody) as { error?: string };
    if (typeof parsed.error === 'string' && parsed.error.trim()) {
      if (/not found/i.test(parsed.error)) {
        return `Model "${model}" is not installed in Ollama. Pull it with "ollama pull ${model}" or choose another model in Settings.`;
      }
      return parsed.error.trim().slice(0, 260);
    }
  } catch {
    // Ignore parse error
  }
  if (status === 404) {
    return `Model "${model}" was not found in Ollama. Run "ollama pull ${model}" or pick an installed model in Settings.`;
  }
  return `Ollama returned HTTP ${status} while analyzing this batch.`;
}

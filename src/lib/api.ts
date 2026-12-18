import type {
  KillResult,
  LaunchToolResult,
  OllamaChatMessage,
  OllamaModelsResponse,
  OllamaScanBatchResponse,
  OpenPathResult,
  SystemSnapshot,
} from '../shared/types';
import type { WindowsToolId } from '../shared/windowsTools';

const JSON_HEADERS: Record<string, string> = {
  'Content-Type': 'application/json',
  'X-ZenderByte-Client': '1',
};

const QUICK_ACTION_TIMEOUT_MS = 15_000;
const LAUNCH_TOOL_TIMEOUT_MS = 130_000;

export class ApiError extends Error {
  status: number;
  constructor(message: string, status: number) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
  }
}

function isTimeoutError(err: unknown): boolean {
  return err instanceof Error && (err.name === 'TimeoutError' || err.name === 'AbortError');
}

function createTimeoutSignal(ms: number): AbortSignal | undefined {
  if (typeof AbortSignal !== 'undefined' && typeof AbortSignal.timeout === 'function') {
    return AbortSignal.timeout(ms);
  }
  return undefined;
}

async function parseErrorMessage(res: Response, fallback: string): Promise<string> {
  try {
    const data = (await res.json()) as { error?: string; message?: string };
    if (typeof data.error === 'string' && data.error.trim()) return data.error.trim();
    if (typeof data.message === 'string' && data.message.trim()) return data.message.trim();
  } catch {
    // Ignore non-JSON body
  }
  return fallback;
}

export async function fetchSystemSnapshot(signal?: AbortSignal): Promise<SystemSnapshot> {
  const res = await fetch('/api/system/snapshot', {
    method: 'GET',
    headers: { Accept: 'application/json' },
    signal,
  });
  if (!res.ok) {
    throw new ApiError(await parseErrorMessage(res, 'Could not load the active tasklist.'), res.status);
  }
  return (await res.json()) as SystemSnapshot;
}

export async function requestForceKill(pid: number): Promise<KillResult> {
  try {
    const res = await fetch('/api/system/kill', {
      method: 'POST',
      headers: JSON_HEADERS,
      body: JSON.stringify({ pid }),
      signal: createTimeoutSignal(QUICK_ACTION_TIMEOUT_MS),
    });
    const data = (await res.json().catch(() => null)) as KillResult | null;
    if (!data) {
      return { ok: false, pid, message: 'Failed to communicate with the host server.' };
    }
    return data;
  } catch (err) {
    return {
      ok: false,
      pid,
      message: isTimeoutError(err)
        ? 'Timed out waiting for the host server to terminate the process.'
        : 'Network error while contacting the host server.',
    };
  }
}

export async function requestOpenPath(targetPath: string): Promise<OpenPathResult> {
  try {
    const res = await fetch('/api/system/open-path', {
      method: 'POST',
      headers: JSON_HEADERS,
      body: JSON.stringify({ path: targetPath }),
      signal: createTimeoutSignal(QUICK_ACTION_TIMEOUT_MS),
    });
    const data = (await res.json().catch(() => null)) as OpenPathResult | null;
    if (!data) {
      return {
        ok: false,
        opened: false,
        resolvedPath: targetPath,
        directory: targetPath,
        message: 'Failed to communicate with the host server.',
      };
    }
    return data;
  } catch (err) {
    return {
      ok: false,
      opened: false,
      resolvedPath: targetPath,
      directory: targetPath,
      message: isTimeoutError(err)
        ? 'Timed out waiting for the file manager to open.'
        : 'Network error while contacting the host server.',
    };
  }
}

export async function requestLaunchTool(toolId: WindowsToolId): Promise<LaunchToolResult> {
  try {
    const res = await fetch('/api/system/launch-tool', {
      method: 'POST',
      headers: JSON_HEADERS,
      body: JSON.stringify({ toolId }),
      signal: createTimeoutSignal(LAUNCH_TOOL_TIMEOUT_MS),
    });
    const data = (await res.json().catch(() => null)) as LaunchToolResult | null;
    if (!data) {
      return {
        ok: false,
        launched: false,
        toolId,
        command: '',
        message: 'Failed to communicate with the host server.',
      };
    }
    return data;
  } catch (err) {
    return {
      ok: false,
      launched: false,
      toolId,
      command: '',
      message: isTimeoutError(err)
        ? 'Timed out waiting for the Windows tool or administrator prompt.'
        : 'Network error while contacting the host server.',
    };
  }
}

export async function fetchInstalledOllamaModels(
  baseUrl: string,
  signal?: AbortSignal
): Promise<OllamaModelsResponse> {
  const res = await fetch('/api/ollama/models', {
    method: 'POST',
    headers: JSON_HEADERS,
    body: JSON.stringify({ baseUrl }),
    signal,
  });
  if (!res.ok) {
    throw new ApiError(await parseErrorMessage(res, 'Could not load models from Ollama.'), res.status);
  }
  return (await res.json()) as OllamaModelsResponse;
}

export async function runOllamaBatch(
  payload: { baseUrl: string; model: string; messages: OllamaChatMessage[] },
  signal?: AbortSignal
): Promise<OllamaScanBatchResponse> {
  const res = await fetch('/api/ollama/scan', {
    method: 'POST',
    headers: JSON_HEADERS,
    body: JSON.stringify(payload),
    signal,
  });
  if (!res.ok) {
    throw new ApiError(await parseErrorMessage(res, 'Ollama scan batch failed.'), res.status);
  }
  return (await res.json()) as OllamaScanBatchResponse;
}

export async function fetchLegalNotice(
  signal?: AbortSignal
): Promise<{ notice: string; licenseName: string }> {
  const res = await fetch('/api/legal', { method: 'GET', signal });
  if (!res.ok) {
    throw new ApiError('Could not load NOTICE file.', res.status);
  }
  return (await res.json()) as { notice: string; licenseName: string };
}

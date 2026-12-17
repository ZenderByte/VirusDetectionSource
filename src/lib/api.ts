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
    throw new Error(await parseErrorMessage(res, 'Could not load the active tasklist.'));
  }
  return (await res.json()) as SystemSnapshot;
}

export async function requestForceKill(pid: number): Promise<KillResult> {
  const res = await fetch('/api/system/kill', {
    method: 'POST',
    headers: JSON_HEADERS,
    body: JSON.stringify({ pid }),
  });
  const data = (await res.json().catch(() => null)) as KillResult | null;
  if (!data) {
    return { ok: false, pid, message: 'Failed to communicate with the host server.' };
  }
  return data;
}

export async function requestOpenPath(targetPath: string): Promise<OpenPathResult> {
  const res = await fetch('/api/system/open-path', {
    method: 'POST',
    headers: JSON_HEADERS,
    body: JSON.stringify({ path: targetPath }),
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
}

export async function requestLaunchTool(toolId: WindowsToolId): Promise<LaunchToolResult> {
  const res = await fetch('/api/system/launch-tool', {
    method: 'POST',
    headers: JSON_HEADERS,
    body: JSON.stringify({ toolId }),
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
    throw new Error(await parseErrorMessage(res, 'Could not load models from Ollama.'));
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
    throw new Error(await parseErrorMessage(res, 'Ollama scan batch failed.'));
  }
  return (await res.json()) as OllamaScanBatchResponse;
}

export async function fetchLegalNotice(): Promise<{ notice: string; licenseName: string }> {
  const res = await fetch('/api/legal', { method: 'GET' });
  if (!res.ok) {
    throw new Error('Could not load NOTICE file.');
  }
  return (await res.json()) as { notice: string; licenseName: string };
}

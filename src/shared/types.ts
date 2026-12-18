export type EntryKind = 'process' | 'service';
export type RiskLevel = 'high' | 'medium' | 'low';
export type FindingSource = 'ollama' | 'manual';
export type SearchEngineId = 'google' | 'duckduckgo' | 'bing' | 'brave';
export type HostPlatform = 'win32' | 'linux' | 'darwin' | 'other';

export interface ProcessEntry {
  kind: 'process';
  id: string;
  pid: number;
  ppid: number | null;
  name: string;
  user: string | null;
  status: string | null;
  memoryBytes: number | null;
  executablePath: string | null;
  commandLine: string | null;
  hostedServices: string[];
}

export interface ServiceEntry {
  kind: 'service';
  id: string;
  name: string;
  displayName: string;
  pid: number | null;
  status: string;
  startMode: string | null;
  user: string | null;
  executablePath: string | null;
  rawPathName: string | null;
  description: string | null;
}

export interface SystemSnapshot {
  platform: HostPlatform;
  platformLabel: string;
  hostname: string;
  isElevated: boolean;
  capturedAt: string;
  processes: ProcessEntry[];
  services: ServiceEntry[];
  warnings: string[];
  serverPid: number;
  serverParentPid: number;
}

export interface OllamaModelInfo {
  name: string;
  size: number | null;
  parameterSize: string | null;
  quantizationLevel: string | null;
  modifiedAt: string | null;
}

export interface AppSettings {
  ollamaUrl: string;
  model: string;
  includeStoppedServices: boolean;
  batchSize: 15 | 25 | 50 | 100 | 150;
  searchEngine: SearchEngineId;
  customInstructions: string;
}

export interface ScanCandidate {
  ref: string;
  kind: EntryKind;
  name: string;
  displayName?: string;
  pids: number[];
  status: string | null;
  startMode?: string | null;
  user: string | null;
  hostedServices: string[];
  executablePath: string | null;
  commandExcerpt: string | null;
  description?: string | null;
  sourceIds: string[];
}

export interface ScanFinding {
  id: string;
  kind: EntryKind;
  name: string;
  displayName: string | null;
  pid: number | null;
  risk: RiskLevel;
  reason: string;
  executablePath: string | null;
  commandLine: string | null;
  user: string | null;
  memoryBytes: number | null;
  status: string | null;
  hostedServices: string[];
  matchedInSnapshot: boolean;
  sourceId: string | null;
  source: FindingSource;
}

export interface OllamaChatMessage {
  role: 'system' | 'user' | 'assistant';
  content: string;
}

export interface OllamaModelsResponse {
  models: OllamaModelInfo[];
  baseUrl: string;
}

export interface OllamaScanBatchResponse {
  rawContent: string;
  model: string;
  durationMs: number | null;
}

export interface KillResult {
  ok: boolean;
  pid: number;
  message: string;
  alreadyExited?: boolean;
}

export interface OpenPathResult {
  ok: boolean;
  opened: boolean;
  headless?: boolean;
  resolvedPath: string;
  directory: string;
  message: string;
}

export interface LaunchToolResult {
  ok: boolean;
  launched: boolean;
  unsupportedOs?: boolean;
  toolId: string;
  command: string;
  message: string;
}

export interface SettingsValidationErrors {
  ollamaUrl?: string;
  model?: string;
  batchSize?: string;
  searchEngine?: string;
  customInstructions?: string;
}

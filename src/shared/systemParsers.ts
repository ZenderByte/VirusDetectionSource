import type { HostPlatform, ProcessEntry, ServiceEntry } from './types.ts';

export function parseWindowsCsvLine(line: string): string[] {
  const fields: string[] = [];
  let current = '';
  let inQuotes = false;

  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (ch === '"') {
      if (inQuotes && line[i + 1] === '"') {
        current += '"';
        i++;
      } else {
        inQuotes = !inQuotes;
      }
    } else if (ch === ',' && !inQuotes) {
      fields.push(current);
      current = '';
    } else {
      current += ch;
    }
  }
  fields.push(current);
  return fields;
}

export function parseWindowsMemoryToBytes(value: string | undefined): number | null {
  if (!value) return null;
  const digits = value.replace(/[^\d]/g, '');
  if (!digits) return null;
  const num = Number.parseInt(digits, 10);
  if (!Number.isFinite(num)) return null;
  const upper = value.toUpperCase();
  if (upper.includes('M')) return num * 1024 * 1024;
  if (upper.includes('G')) return num * 1024 * 1024 * 1024;
  return num * 1024;
}

export function parseWindowsTasklistSvcCsv(csvText: string): Map<number, string[]> {
  const map = new Map<number, string[]>();
  const lines = csvText.split(/\r?\n/).filter((l) => l.trim().length > 0);
  if (lines.length === 0) return map;

  for (const line of lines) {
    const cols = parseWindowsCsvLine(line);
    if (cols.length < 3) continue;
    const pid = Number.parseInt(cols[1].trim(), 10);
    if (!Number.isInteger(pid) || pid <= 0) continue;
    const rawServices = cols[2].trim();
    if (!rawServices || rawServices.toUpperCase() === 'N/A') continue;
    const services = rawServices
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    if (services.length > 0) {
      map.set(pid, services);
    }
  }
  return map;
}

export function parseWindowsTasklistCsv(
  csvText: string,
  svcByPid: Map<number, string[]> = new Map()
): ProcessEntry[] {
  const processes: ProcessEntry[] = [];
  const lines = csvText.split(/\r?\n/).filter((l) => l.trim().length > 0);
  for (const line of lines) {
    const cols = parseWindowsCsvLine(line);
    if (cols.length < 5) continue;
    const pid = Number.parseInt(cols[1].trim(), 10);
    if (!Number.isInteger(pid) || pid < 0) continue;
    const name = cols[0].trim();
    if (!name) continue;
    const memoryBytes = parseWindowsMemoryToBytes(cols[4]);
    const status = cols[5]?.trim() || 'Running';
    const userRaw = cols[6]?.trim() || null;
    const user = userRaw && userRaw.toUpperCase() !== 'N/A' ? userRaw : null;

    processes.push({
      kind: 'process',
      id: `proc-${pid}`,
      pid,
      ppid: null,
      name,
      user,
      status,
      memoryBytes,
      executablePath: null,
      commandLine: null,
      hostedServices: svcByPid.get(pid) ?? [],
    });
  }
  return processes;
}

export function extractExecutableFromPathName(
  rawPathName: string | null | undefined,
  systemRoot = 'C:\\Windows'
): string | null {
  if (!rawPathName) return null;
  const trimmed = rawPathName.trim();
  if (!trimmed) return null;

  let candidate = '';
  if (trimmed.startsWith('"')) {
    const endQuote = trimmed.indexOf('"', 1);
    if (endQuote > 1) {
      candidate = trimmed.slice(1, endQuote);
    } else {
      candidate = trimmed.slice(1);
    }
  } else {
    const exeMatch = trimmed.match(/^(.+?\.(?:exe|sys|dll|com|bat|cmd|ps1))(?:\s|$)/i);
    if (exeMatch && exeMatch[1]) {
      candidate = exeMatch[1];
    } else {
      candidate = trimmed.split(/\s+/)[0] ?? '';
    }
  }

  candidate = candidate.trim();
  if (!candidate) return null;
  const normalizedRoot = systemRoot.replace(/\\+$/, '');
  candidate = candidate.replace(/^\\\?\?\\/, '');
  candidate = candidate.replace(/^\\SystemRoot\\/i, `${normalizedRoot}\\`);
  candidate = candidate.replace(/^%SystemRoot%\\/i, `${normalizedRoot}\\`);
  candidate = candidate.replace(/^system32\\/i, `${normalizedRoot}\\System32\\`);
  return candidate;
}

export function parseWindowsScQuery(output: string): ServiceEntry[] {
  const services: ServiceEntry[] = [];
  const blocks = output.split(/\r?\n\r?\n+/);
  for (const block of blocks) {
    const nameMatch = block.match(/SERVICE_NAME:\s*(.+)/i);
    if (!nameMatch) continue;
    const name = nameMatch[1].trim();
    const displayMatch = block.match(/DISPLAY_NAME:\s*(.+)/i);
    const stateMatch = block.match(/STATE\s*:\s*\d+\s+([A-Z_]+)/i);
    const pidMatch = block.match(/PID\s*:\s*(\d+)/i);
    const pidNum = pidMatch ? Number.parseInt(pidMatch[1], 10) : 0;
    const rawState = stateMatch?.[1] ?? 'UNKNOWN';
    const status =
      rawState === 'RUNNING'
        ? 'Running'
        : rawState === 'STOPPED'
          ? 'Stopped'
          : rawState.charAt(0) + rawState.slice(1).toLowerCase().replace(/_/g, ' ');

    services.push({
      kind: 'service',
      id: `svc-${name}`,
      name,
      displayName: displayMatch ? displayMatch[1].trim() : name,
      pid: pidNum > 0 ? pidNum : null,
      status,
      startMode: null,
      user: null,
      executablePath: null,
      rawPathName: null,
      description: null,
    });
  }
  return services;
}

export function parseLinuxPsOutput(output: string): ProcessEntry[] {
  const processes: ProcessEntry[] = [];
  const lines = output.split(/\r?\n/);
  const pattern = /^\s*(\d+)\s+(\d+)\s+(\S+)\s+(\S+)\s+(\d+)\s+(.+?)\s{2,}(.+)$/;
  const fallbackPattern = /^\s*(\d+)\s+(\d+)\s+(\S+)\s+(\S+)\s+(\d+)\s+(\S+)(?:\s+(.*))?$/;

  for (const line of lines) {
    if (!line.trim()) continue;
    const match = line.match(pattern) ?? line.match(fallbackPattern);
    if (!match) continue;
    const pid = Number.parseInt(match[1], 10);
    const ppid = Number.parseInt(match[2], 10);
    const user = match[3].trim();
    const stat = match[4].trim();
    const rssKb = Number.parseInt(match[5], 10);
    const comm = match[6].trim();
    const args = (match[7] ?? '').trim();

    if (!Number.isInteger(pid) || pid <= 0 || !comm) continue;

    const statusLabel = stat.startsWith('R')
      ? 'Running'
      : stat.startsWith('S') || stat.startsWith('I')
        ? 'Sleeping'
        : stat.startsWith('Z')
          ? 'Zombie'
          : stat.startsWith('T')
            ? 'Stopped'
            : stat.startsWith('D')
              ? 'Waiting'
              : stat;

    let inferredPath: string | null = null;
    if (args.startsWith('/')) {
      const firstToken = args.split(/\s+/)[0];
      if (firstToken && firstToken.length > 1) {
        inferredPath = firstToken;
      }
    }

    processes.push({
      kind: 'process',
      id: `proc-${pid}`,
      pid,
      ppid: Number.isInteger(ppid) ? ppid : null,
      name: comm,
      user,
      status: statusLabel,
      memoryBytes: Number.isFinite(rssKb) ? rssKb * 1024 : null,
      executablePath: inferredPath,
      commandLine: args || comm,
      hostedServices: [],
    });
  }
  return processes;
}

export function parseSystemctlServices(output: string): ServiceEntry[] {
  const services: ServiceEntry[] = [];
  const lines = output.split(/\r?\n/);
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const match = trimmed.match(/^(\S+\.service)\s+(\S+)\s+(\S+)\s+(\S+)\s*(.*)$/);
    if (!match) continue;
    const unit = match[1];
    const active = match[3];
    const sub = match[4];
    const description = match[5]?.trim() || null;
    const status =
      sub === 'running' || active === 'active'
        ? 'Running'
        : active === 'failed'
          ? 'Failed'
          : 'Stopped';

    services.push({
      kind: 'service',
      id: `svc-${unit}`,
      name: unit.replace(/\.service$/, ''),
      displayName: unit,
      pid: null,
      status,
      startMode: null,
      user: null,
      executablePath: null,
      rawPathName: null,
      description,
    });
  }
  return services;
}

export function parseMacLaunchctl(output: string): ServiceEntry[] {
  const services: ServiceEntry[] = [];
  const lines = output.split(/\r?\n/);
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('PID')) continue;
    const parts = trimmed.split(/\s+/);
    if (parts.length < 3) continue;
    const pidRaw = parts[0];
    const label = parts.slice(2).join(' ');
    const pid = /^\d+$/.test(pidRaw) ? Number.parseInt(pidRaw, 10) : null;
    services.push({
      kind: 'service',
      id: `svc-${label}`,
      name: label,
      displayName: label,
      pid: pid && pid > 0 ? pid : null,
      status: pid && pid > 0 ? 'Running' : 'Stopped',
      startMode: null,
      user: null,
      executablePath: null,
      rawPathName: null,
      description: null,
    });
  }
  return services;
}

export interface OllamaUrlValidationOptions {
  allowedHosts?: string[];
  allowedPorts?: number[];
}

export interface OllamaUrlValidationResult {
  ok: boolean;
  normalizedUrl?: string;
  hostname?: string;
  port?: number;
  isLoopback?: boolean;
  isExplicitlyAllowlisted?: boolean;
  error?: string;
}

const METADATA_HOSTNAMES = new Set([
  'metadata',
  'metadata.google.internal',
  'metadata.goog',
  'instance-data',
]);

function parseIpv4Octets(host: string): number[] | null {
  const parts = host.split('.');
  if (parts.length !== 4) return null;
  const octets: number[] = [];
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    if (part.length > 1 && part.startsWith('0')) return null;
    const n = Number.parseInt(part, 10);
    if (n < 0 || n > 255) return null;
    octets.push(n);
  }
  return octets;
}

function hasObfuscatedNumericIp(host: string): boolean {
  if (/^\d+$/.test(host)) return true;
  if (/^0x[0-9a-f]+$/i.test(host)) return true;
  const parts = host.split('.');
  if (parts.length >= 2 && parts.length <= 4 && parts.every((p) => /^(0x[0-9a-f]+|\d+)$/i.test(p))) {
    if (parts.length !== 4) return true;
    if (parts.some((p) => /^0x/i.test(p) || (p.length > 1 && p.startsWith('0')))) return true;
  }
  return false;
}

export function extractMappedIpv4FromIpv6(ip: string): string | null {
  const lower = ip.toLowerCase().replace(/^\[|\]$/g, '');
  const dottedMatch = lower.match(/^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/);
  if (dottedMatch) return dottedMatch[1];
  const hexMatch = lower.match(/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
  if (hexMatch) {
    const hi = Number.parseInt(hexMatch[1], 16);
    const lo = Number.parseInt(hexMatch[2], 16);
    return `${(hi >> 8) & 255}.${hi & 255}.${(lo >> 8) & 255}.${lo & 255}`;
  }
  return null;
}

export function classifyIpAddress(
  rawIp: string
): 'metadata' | 'unspecified' | 'loopback' | 'private' | 'public' {
  const ip = rawIp.toLowerCase().replace(/^\[|\]$/g, '').split('%')[0];
  const mapped = extractMappedIpv4FromIpv6(ip);
  if (mapped) {
    return classifyIpAddress(mapped);
  }

  const v4 = parseIpv4Octets(ip);
  if (v4) {
    const [a, b, c, d] = v4;
    if (a === 0) return 'unspecified';
    if (a === 169 && b === 254) return 'metadata';
    if (a === 100 && b === 100 && c === 100 && d === 200) return 'metadata';
    if (a === 127) return 'loopback';
    if (a === 10) return 'private';
    if (a === 172 && b >= 16 && b <= 31) return 'private';
    if (a === 192 && b === 168) return 'private';
    if (a === 100 && b >= 64 && b <= 127) return 'private';
    if (a >= 224) return 'unspecified';
    return 'public';
  }

  if (ip === '::' || ip === '0:0:0:0:0:0:0:0') return 'unspecified';
  if (ip === '::1' || ip === '0:0:0:0:0:0:0:1') return 'loopback';
  if (ip.startsWith('fe8') || ip.startsWith('fe9') || ip.startsWith('fea') || ip.startsWith('feb')) {
    return 'metadata';
  }
  if (ip === 'fd00:ec2::254') return 'metadata';
  if (ip.startsWith('fc') || ip.startsWith('fd')) return 'private';
  if (ip.startsWith('ff')) return 'unspecified';
  return 'public';
}

export function isBlockedResolvedIp(
  ip: string,
  allowLoopback: boolean,
  allowPrivate: boolean
): boolean {
  const kind = classifyIpAddress(ip);
  if (kind === 'metadata' || kind === 'unspecified') return true;
  if (kind === 'loopback') return !allowLoopback;
  if (kind === 'private') return !allowPrivate;
  return false;
}

export function validateOllamaBaseUrl(
  rawUrl: string,
  options: OllamaUrlValidationOptions = {}
): OllamaUrlValidationResult {
  if (typeof rawUrl !== 'string' || !rawUrl.trim()) {
    return { ok: false, error: 'Ollama server URL is required.' };
  }

  const trimmed = rawUrl.trim();
  if (/[\s\u0000-\u001f]/.test(trimmed)) {
    return { ok: false, error: 'Ollama server URL must not contain whitespace or control characters.' };
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { ok: false, error: 'Enter a valid Ollama URL (for example http://127.0.0.1:11434).' };
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return { ok: false, error: 'Only http:// and https:// URLs are supported for Ollama.' };
  }
  if (parsed.username || parsed.password) {
    return { ok: false, error: 'Embedded credentials in the Ollama URL are not permitted.' };
  }
  if (parsed.search || parsed.hash) {
    return { ok: false, error: 'Ollama URL must not include query strings or fragments.' };
  }
  if (parsed.pathname && parsed.pathname !== '/') {
    return { ok: false, error: 'Ollama URL must be a base origin with no path.' };
  }

  const rawAuthority = trimmed.slice(`${parsed.protocol}//`.length).split('/')[0];
  const rawHostOnly = rawAuthority.startsWith('[')
    ? rawAuthority.slice(1, rawAuthority.indexOf(']') === -1 ? undefined : rawAuthority.indexOf(']'))
    : rawAuthority.split(':')[0];

  const hostname = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (!hostname) {
    return { ok: false, error: 'Ollama URL is missing a hostname.' };
  }

  if (hasObfuscatedNumericIp(rawHostOnly) || hasObfuscatedNumericIp(hostname)) {
    return { ok: false, error: 'Obfuscated numeric IP addresses are not permitted.' };
  }

  if (METADATA_HOSTNAMES.has(hostname) || hostname.endsWith('.internal')) {
    const allowSetCheck = new Set(
      (options.allowedHosts ?? []).map((h) => h.trim().toLowerCase()).filter(Boolean)
    );
    if (METADATA_HOSTNAMES.has(hostname) || !allowSetCheck.has(hostname)) {
      return { ok: false, error: 'This internal metadata host cannot be used as an Ollama server.' };
    }
  }

  const ipClass =
    hostname.includes(':') || parseIpv4Octets(hostname) ? classifyIpAddress(hostname) : null;
  if (ipClass === 'metadata' || ipClass === 'unspecified') {
    return { ok: false, error: 'This reserved or link-local IP address cannot be used.' };
  }

  const port = parsed.port
    ? Number.parseInt(parsed.port, 10)
    : parsed.protocol === 'https:'
      ? 443
      : 80;

  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    return { ok: false, error: 'Ollama URL has an invalid port number.' };
  }

  const allowedPorts = new Set<number>([11434, ...(options.allowedPorts ?? [])]);
  const allowedHosts = new Set<string>(
    (options.allowedHosts ?? []).map((h) => h.trim().toLowerCase()).filter(Boolean)
  );

  const isLoopback = hostname === 'localhost' || ipClass === 'loopback';
  const hostPortKey = `${hostname}:${port}`;
  const isExplicitlyAllowlisted = allowedHosts.has(hostname) || allowedHosts.has(hostPortKey);

  if (isLoopback) {
    if (!allowedPorts.has(port) && !allowedHosts.has(hostPortKey)) {
      return {
        ok: false,
        error: `Local Ollama port ${port} is not allowed. Use port 11434 or add ${port} to OLLAMA_ALLOWED_PORTS in .env.`,
      };
    }
    return {
      ok: true,
      normalizedUrl: `${parsed.protocol}//${parsed.host}`,
      hostname,
      port,
      isLoopback: true,
      isExplicitlyAllowlisted,
    };
  }

  if (isExplicitlyAllowlisted) {
    if (!allowedPorts.has(port) && port !== 80 && port !== 443 && !allowedHosts.has(hostPortKey)) {
      return {
        ok: false,
        error: `Port ${port} is not allowed for ${hostname}. Add it to OLLAMA_ALLOWED_PORTS in .env.`,
      };
    }
    return {
      ok: true,
      normalizedUrl: `${parsed.protocol}//${parsed.host}`,
      hostname,
      port,
      isLoopback: false,
      isExplicitlyAllowlisted: true,
    };
  }

  if (ipClass === 'private') {
    return {
      ok: false,
      error: `Private network address ${hostname} is not allowlisted. Add it to OLLAMA_ALLOWED_HOSTS in .env.`,
    };
  }

  if (parsed.protocol !== 'https:') {
    return {
      ok: false,
      error: 'Remote Ollama servers must use https:// (or be explicitly added to OLLAMA_ALLOWED_HOSTS in .env).',
    };
  }

  if (port !== 443 && !allowedPorts.has(port)) {
    return {
      ok: false,
      error: `Remote port ${port} is not allowed. Use 443, 11434, or add ${port} to OLLAMA_ALLOWED_PORTS in .env.`,
    };
  }

  return {
    ok: true,
    normalizedUrl: `${parsed.protocol}//${parsed.host}`,
    hostname,
    port,
    isLoopback: false,
    isExplicitlyAllowlisted: false,
  };
}

export function isSafeKillPid(
  pid: unknown,
  currentPid: number,
  parentPid: number,
  platform: HostPlatform | string
): { ok: boolean; error?: string } {
  if (typeof pid !== 'number' || !Number.isInteger(pid) || pid <= 0 || pid > 4194304) {
    return { ok: false, error: 'PID must be a valid positive integer.' };
  }
  if (pid === 1 || (platform === 'win32' && pid === 4)) {
    return { ok: false, error: 'Cannot terminate core operating system PID.' };
  }
  if (pid === currentPid || (parentPid > 1 && pid === parentPid)) {
    return { ok: false, error: 'Cannot terminate the ZENDERBYTE Virus Detection host server itself.' };
  }
  return { ok: true };
}

import { execFile, spawn } from 'node:child_process';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { getDirectoryFromPath } from '../src/shared/ollamaUtils.ts';
import {
  extractExecutableFromPathName,
  isSafeKillPid,
  parseLinuxPsOutput,
  parseMacLaunchctl,
  parseSystemctlServices,
  parseWindowsScQuery,
  parseWindowsTasklistCsv,
  parseWindowsTasklistSvcCsv,
} from '../src/shared/systemParsers.ts';
import type {
  HostPlatform,
  KillResult,
  LaunchToolResult,
  OpenPathResult,
  ProcessEntry,
  ServiceEntry,
  SystemSnapshot,
} from '../src/shared/types.ts';
import {
  isValidWindowsToolId,
  WINDOWS_TOOLS,
} from '../src/shared/windowsTools.ts';

const SNAPSHOT_RECHECK_COOLDOWN_MS = 3_000;
const LINUX_PROC_CONCURRENCY = 24;
const WINDOWS_LAUNCHER_TIMEOUT_MS = 120_000;
const CANCELLED_EXIT_CODE = 1223;

const WIN_POWERSHELL_SCRIPT = [
  '$ErrorActionPreference = "SilentlyContinue"',
  '[Console]::OutputEncoding = [System.Text.Encoding]::UTF8',
  '$OutputEncoding = [System.Text.Encoding]::UTF8',
  '$trimStr = { param($s, $n) if ($null -eq $s) { return $null }; $t = [string]$s; if ($t.Length -gt $n) { return $t.Substring(0, $n) }; return $t }',
  '$procs = @(Get-CimInstance -ClassName Win32_Process | Select-Object ProcessId, ParentProcessId, Name, ExecutablePath, @{Name="CommandLine";Expression={& $trimStr $_.CommandLine 1024}}, WorkingSetSize, Status)',
  '$svcs = @(Get-CimInstance -ClassName Win32_Service | Select-Object Name, DisplayName, State, StartMode, @{Name="PathName";Expression={& $trimStr $_.PathName 1024}}, ProcessId, @{Name="Description";Expression={& $trimStr $_.Description 300}}, StartName)',
  '@{ processes = $procs; services = $svcs } | ConvertTo-Json -Depth 4 -Compress',
].join('; ');

let knownPathCache = new Set<string>();
let knownDirCache = new Set<string>();
let lastSnapshotAt = 0;
let inFlightSnapshot: Promise<SystemSnapshot> | null = null;
let cachedIsElevated: boolean | null = null;

interface ExecFileResult {
  stdout: string;
  stderr: string;
}

interface ExecFileError extends Error {
  code?: string | number | null;
  killed?: boolean;
  signal?: NodeJS.Signals | null;
  stdout: string;
  stderr: string;
}

function execFileChecked(
  file: string,
  args: string[],
  options: { timeout?: number; maxBuffer?: number; windowsHide?: boolean } = {}
): Promise<ExecFileResult> {
  return new Promise((resolve, reject) => {
    const child = execFile(
      file,
      args,
      {
        encoding: 'utf8',
        timeout: options.timeout ?? 15_000,
        maxBuffer: options.maxBuffer ?? 8 * 1024 * 1024,
        windowsHide: options.windowsHide ?? true,
      },
      (err, stdout, stderr) => {
        const outStr = typeof stdout === 'string' ? stdout : String(stdout ?? '');
        const errStr = typeof stderr === 'string' ? stderr : String(stderr ?? '');
        if (err) {
          const enriched = Object.assign(err, {
            stdout: outStr,
            stderr: errStr,
          }) as ExecFileError;
          reject(enriched);
          return;
        }
        resolve({ stdout: outStr, stderr: errStr });
      }
    );
    // Close stdin immediately so non-interactive helpers like powershell.exe never wait for EOF.
    child.stdin?.end();
  });
}

function getSystemRoot(): string {
  const raw = (process.env.SystemRoot || 'C:\\Windows').trim();
  if (/[\u0000-\u001f"]/.test(raw) || !raw) {
    return 'C:\\Windows';
  }
  return raw;
}

export function getWindowsPowerShellPath(systemRoot = 'C:\\Windows'): string {
  return path.win32.join(systemRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
}

function escapePowerShellSingleQuoted(value: string): string {
  return value.replace(/'/g, "''");
}

export function encodePowerShellScript(script: string): string {
  return Buffer.from(script, 'utf16le').toString('base64');
}

export interface WindowsShellStartOptions {
  filePath: string;
  argumentsStr?: string;
  elevate?: boolean;
  workingDirectory?: string;
}

export function buildWindowsShellStartScript(options: WindowsShellStartOptions): string {
  const lines = [
    "$ErrorActionPreference = 'Stop'",
    '$psi = New-Object System.Diagnostics.ProcessStartInfo',
    `$psi.FileName = '${escapePowerShellSingleQuoted(options.filePath)}'`,
    '$psi.UseShellExecute = $true',
    '$psi.WindowStyle = [System.Diagnostics.ProcessWindowStyle]::Normal',
  ];

  if (options.argumentsStr && options.argumentsStr.length > 0) {
    lines.push(`$psi.Arguments = '${escapePowerShellSingleQuoted(options.argumentsStr)}'`);
  }
  if (options.workingDirectory && options.workingDirectory.length > 0) {
    lines.push(
      `$psi.WorkingDirectory = '${escapePowerShellSingleQuoted(options.workingDirectory)}'`
    );
  }
  if (options.elevate) {
    lines.push("$psi.Verb = 'runas'");
  }

  lines.push(
    'try {',
    '  $null = [System.Diagnostics.Process]::Start($psi)',
    '} catch [System.ComponentModel.Win32Exception] {',
    '  if ($_.Exception.NativeErrorCode -eq 1223) {',
    "    [Console]::Error.WriteLine('CANCELLED_BY_USER')",
    `    exit ${CANCELLED_EXIT_CODE}`,
    '  }',
    '  [Console]::Error.WriteLine($_.Exception.Message)',
    '  exit 1',
    '} catch {',
    '  [Console]::Error.WriteLine($_.Exception.Message)',
    '  exit 1',
    '}'
  );

  return lines.join('\n');
}

export function buildPowerShellToolInnerScript(title: string, commandBody: string): string {
  const safeTitle = escapePowerShellSingleQuoted(title);
  return [
    `$Host.UI.RawUI.WindowTitle = '${safeTitle}'`,
    `Write-Host '=== ${safeTitle} ===' -ForegroundColor Cyan`,
    "Write-Host ''",
    'try {',
    "  $sig = '[DllImport(\"kernel32.dll\")] public static extern IntPtr GetConsoleWindow(); [DllImport(\"user32.dll\")] public static extern bool ShowWindow(IntPtr hWnd, int nCmdShow); [DllImport(\"user32.dll\")] public static extern bool SetForegroundWindow(IntPtr hWnd);'",
    "  $win = Add-Type -MemberDefinition $sig -Name 'ZbWinFocus' -Namespace 'Zenderbyte' -PassThru -ErrorAction Stop",
    '  $hwnd = $win::GetConsoleWindow()',
    '  if ($hwnd -ne [IntPtr]::Zero) {',
    '    $null = $win::ShowWindow($hwnd, 9)',
    '    $null = $win::SetForegroundWindow($hwnd)',
    '  }',
    '} catch {}',
    commandBody,
    "Write-Host ''",
    "Write-Host 'Command finished. You can close this window when done.' -ForegroundColor Green",
  ].join('\n');
}

async function launchWindowsVisible(
  options: WindowsShellStartOptions,
  systemRoot: string
): Promise<{ ok: boolean; cancelled?: boolean; error?: string }> {
  const outerScript = buildWindowsShellStartScript(options);
  const outerEncoded = encodePowerShellScript(outerScript);
  const psPath = getWindowsPowerShellPath(systemRoot);

  try {
    await execFileChecked(
      psPath,
      [
        '-NoProfile',
        '-NonInteractive',
        '-ExecutionPolicy',
        'Bypass',
        '-InputFormat',
        'None',
        '-EncodedCommand',
        outerEncoded,
      ],
      {
        timeout: WINDOWS_LAUNCHER_TIMEOUT_MS,
        maxBuffer: 1024 * 1024,
        windowsHide: true,
      }
    );
    return { ok: true };
  } catch (err) {
    const e = err as ExecFileError;
    const stderr = (e.stderr ?? '').trim();
    if (
      e.code === CANCELLED_EXIT_CODE ||
      stderr.includes('CANCELLED_BY_USER') ||
      /cancel(?:ed|led) by the user/i.test(stderr)
    ) {
      return { ok: false, cancelled: true, error: 'Administrator prompt was cancelled.' };
    }
    if (e.killed || e.signal === 'SIGTERM') {
      return {
        ok: false,
        error: 'Timed out waiting for the Windows window or administrator prompt.',
      };
    }
    if (e.code === 'ENOENT') {
      return { ok: false, error: 'Windows PowerShell was not found in System32.' };
    }
    const detail = stderr || e.message || 'Unknown launch error.';
    return { ok: false, error: detail.slice(0, 220) };
  }
}

function normalizeForPlatform(target: string): string {
  const resolved = path.resolve(target);
  return process.platform === 'win32' ? resolved.toLowerCase() : resolved;
}

function updateKnownPaths(processes: ProcessEntry[], services: ServiceEntry[]): void {
  const nextPaths = new Set<string>();
  const nextDirs = new Set<string>();
  const record = (p: string | null | undefined) => {
    if (!p || !path.isAbsolute(p)) return;
    const cleaned = p.replace(/ \(deleted\)$/, '');
    const norm = normalizeForPlatform(cleaned);
    nextPaths.add(norm);
    nextDirs.add(normalizeForPlatform(path.dirname(cleaned)));
  };
  for (const proc of processes) record(proc.executablePath);
  for (const svc of services) record(svc.executablePath);
  knownPathCache = nextPaths;
  knownDirCache = nextDirs;
  lastSnapshotAt = Date.now();
}

function detectPlatform(): { platform: HostPlatform; label: string } {
  if (process.platform === 'win32') return { platform: 'win32', label: 'Windows' };
  if (process.platform === 'darwin') return { platform: 'darwin', label: 'macOS' };
  if (process.platform === 'linux') return { platform: 'linux', label: 'Linux' };
  return { platform: 'other', label: process.platform };
}

async function checkIsElevated(): Promise<boolean> {
  if (cachedIsElevated !== null) {
    return cachedIsElevated;
  }
  if (process.platform === 'win32') {
    const netPath = path.win32.join(getSystemRoot(), 'System32', 'net.exe');
    try {
      await execFileChecked(netPath, ['session'], { timeout: 4_000, windowsHide: true });
      cachedIsElevated = true;
    } catch {
      cachedIsElevated = false;
    }
    return cachedIsElevated;
  }
  cachedIsElevated = typeof process.getuid === 'function' ? process.getuid() === 0 : false;
  return cachedIsElevated;
}

async function runWithConcurrency<T>(
  items: T[],
  limit: number,
  worker: (item: T) => Promise<void>
): Promise<void> {
  if (items.length === 0) return;
  let nextIndex = 0;
  const workerCount = Math.min(Math.max(1, limit), items.length);
  const runners: Promise<void>[] = [];
  for (let i = 0; i < workerCount; i += 1) {
    runners.push(
      (async () => {
        while (nextIndex < items.length) {
          const current = nextIndex;
          nextIndex += 1;
          await worker(items[current]);
        }
      })()
    );
  }
  await Promise.all(runners);
}

interface RawWinProcess {
  ProcessId?: number;
  ParentProcessId?: number;
  Name?: string;
  ExecutablePath?: string | null;
  CommandLine?: string | null;
  WorkingSetSize?: number | string | null;
  Status?: string | null;
}

interface RawWinService {
  Name?: string;
  DisplayName?: string | null;
  State?: string | null;
  StartMode?: string | null;
  PathName?: string | null;
  ProcessId?: number | null;
  Description?: string | null;
  StartName?: string | null;
}

async function collectWindowsSnapshot(): Promise<{
  processes: ProcessEntry[];
  services: ServiceEntry[];
  warnings: string[];
}> {
  const warnings: string[] = [];
  const systemRoot = getSystemRoot();
  const psPath = getWindowsPowerShellPath(systemRoot);
  const tasklistPath = path.win32.join(systemRoot, 'System32', 'tasklist.exe');
  const scPath = path.win32.join(systemRoot, 'System32', 'sc.exe');

  const [psResult, tasklistCsvResult, tasklistSvcResult] = await Promise.allSettled([
    execFileChecked(
      psPath,
      [
        '-NoProfile',
        '-NonInteractive',
        '-ExecutionPolicy',
        'Bypass',
        '-InputFormat',
        'None',
        '-Command',
        WIN_POWERSHELL_SCRIPT,
      ],
      { maxBuffer: 16 * 1024 * 1024, timeout: 30_000, windowsHide: true }
    ),
    execFileChecked(tasklistPath, ['/v', '/fo', 'csv', '/nh'], {
      maxBuffer: 8 * 1024 * 1024,
      timeout: 15_000,
      windowsHide: true,
    }),
    execFileChecked(tasklistPath, ['/svc', '/fo', 'csv', '/nh'], {
      maxBuffer: 8 * 1024 * 1024,
      timeout: 15_000,
      windowsHide: true,
    }),
  ]);

  const svcByPid =
    tasklistSvcResult.status === 'fulfilled'
      ? parseWindowsTasklistSvcCsv(tasklistSvcResult.value.stdout)
      : new Map<number, string[]>();

  const tasklistByPid = new Map<number, ProcessEntry>();
  if (tasklistCsvResult.status === 'fulfilled') {
    for (const p of parseWindowsTasklistCsv(tasklistCsvResult.value.stdout, svcByPid)) {
      tasklistByPid.set(p.pid, p);
    }
  }

  let processes: ProcessEntry[] = [];
  let services: ServiceEntry[] = [];

  if (psResult.status === 'fulfilled' && psResult.value.stdout.trim()) {
    try {
      const parsed = JSON.parse(psResult.value.stdout.trim()) as {
        processes?: RawWinProcess | RawWinProcess[];
        services?: RawWinService | RawWinService[];
      };
      const rawProcs = Array.isArray(parsed.processes)
        ? parsed.processes
        : parsed.processes
          ? [parsed.processes]
          : [];
      const rawSvcs = Array.isArray(parsed.services)
        ? parsed.services
        : parsed.services
          ? [parsed.services]
          : [];

      const seenPids = new Set<number>();
      for (const rp of rawProcs) {
        const pid = typeof rp.ProcessId === 'number' ? rp.ProcessId : -1;
        if (pid < 0) continue;
        seenPids.add(pid);
        const tl = tasklistByPid.get(pid);
        const ws =
          typeof rp.WorkingSetSize === 'number'
            ? rp.WorkingSetSize
            : typeof rp.WorkingSetSize === 'string' && /^\d+$/.test(rp.WorkingSetSize)
              ? Number.parseInt(rp.WorkingSetSize, 10)
              : null;
        const name = (rp.Name || tl?.name || '').trim();
        if (!name) continue;
        processes.push({
          kind: 'process',
          id: `proc-${pid}`,
          pid,
          ppid: typeof rp.ParentProcessId === 'number' ? rp.ParentProcessId : null,
          name,
          user: tl?.user ?? null,
          status: (rp.Status || tl?.status || 'Running').trim(),
          memoryBytes: ws ?? tl?.memoryBytes ?? null,
          executablePath: rp.ExecutablePath?.trim() || null,
          commandLine: rp.CommandLine?.trim() || null,
          hostedServices: svcByPid.get(pid) ?? [],
        });
      }

      for (const tl of tasklistByPid.values()) {
        if (!seenPids.has(tl.pid)) processes.push(tl);
      }

      services = rawSvcs
        .filter((rs) => typeof rs.Name === 'string' && rs.Name.trim().length > 0)
        .map((rs) => {
          const name = rs.Name!.trim();
          const pidNum =
            typeof rs.ProcessId === 'number' && rs.ProcessId > 0 ? rs.ProcessId : null;
          const rawPathName = rs.PathName?.trim() || null;
          return {
            kind: 'service' as const,
            id: `svc-${name}`,
            name,
            displayName: rs.DisplayName?.trim() || name,
            pid: pidNum,
            status: rs.State?.trim() || 'Unknown',
            startMode: rs.StartMode?.trim() || null,
            user: rs.StartName?.trim() || null,
            executablePath: extractExecutableFromPathName(rawPathName, systemRoot),
            rawPathName,
            description: rs.Description?.trim() || null,
          };
        });
    } catch {
      warnings.push('PowerShell CIM output could not be parsed; using tasklist fallback.');
    }
  } else {
    warnings.push('PowerShell inspection was unavailable; using tasklist and sc fallback.');
  }

  if (processes.length === 0 && tasklistByPid.size > 0) {
    processes = Array.from(tasklistByPid.values());
  }

  if (services.length === 0) {
    try {
      const { stdout } = await execFileChecked(
        scPath,
        ['queryex', 'type=', 'all', 'state=', 'all'],
        {
          maxBuffer: 8 * 1024 * 1024,
          timeout: 15_000,
          windowsHide: true,
        }
      );
      services = parseWindowsScQuery(stdout);
    } catch {
      warnings.push('Could not enumerate Windows services.');
    }
  }

  return { processes, services, warnings };
}

async function collectLinuxSnapshot(): Promise<{
  processes: ProcessEntry[];
  services: ServiceEntry[];
  warnings: string[];
}> {
  const warnings: string[] = [];
  const { stdout } = await execFileChecked(
    'ps',
    ['-eo', 'pid=,ppid=,user:32=,stat=,rss=,comm=,args='],
    { maxBuffer: 16 * 1024 * 1024, timeout: 15_000 }
  );

  const processes = parseLinuxPsOutput(stdout);

  await runWithConcurrency(processes, LINUX_PROC_CONCURRENCY, async (proc) => {
    try {
      const [exe, comm, cmdlineBuf] = await Promise.allSettled([
        fs.readlink(`/proc/${proc.pid}/exe`),
        fs.readFile(`/proc/${proc.pid}/comm`, 'utf8'),
        fs.readFile(`/proc/${proc.pid}/cmdline`),
      ]);
      if (comm.status === 'fulfilled' && comm.value.trim()) {
        proc.name = comm.value.trim();
      }
      if (exe.status === 'fulfilled' && exe.value.trim()) {
        proc.executablePath = exe.value.trim();
      }
      if (cmdlineBuf.status === 'fulfilled' && cmdlineBuf.value.length > 0) {
        const joined = cmdlineBuf.value
          .toString('utf8')
          .split('\0')
          .filter(Boolean)
          .join(' ')
          .trim()
          .slice(0, 1_024);
        if (joined) proc.commandLine = joined;
      }
    } catch {
      // Unreadable /proc entries belong to higher-privilege processes or exited threads.
    }
  });

  let services: ServiceEntry[] = [];
  try {
    const svcOut = await execFileChecked(
      'systemctl',
      ['list-units', '--type=service', '--all', '--no-pager', '--no-legend', '--plain'],
      { maxBuffer: 8 * 1024 * 1024, timeout: 10_000 }
    );
    services = parseSystemctlServices(svcOut.stdout);
  } catch {
    // Container or non-systemd Linux host; leave services empty without fabricating entries.
  }

  return { processes, services, warnings };
}

async function collectMacSnapshot(): Promise<{
  processes: ProcessEntry[];
  services: ServiceEntry[];
  warnings: string[];
}> {
  const warnings: string[] = [];
  const [psRes, launchRes] = await Promise.allSettled([
    execFileChecked('ps', ['-eo', 'pid=,ppid=,user=,state=,rss=,comm=,args='], {
      maxBuffer: 16 * 1024 * 1024,
      timeout: 15_000,
    }),
    execFileChecked('launchctl', ['list'], {
      maxBuffer: 8 * 1024 * 1024,
      timeout: 10_000,
    }),
  ]);

  const processes = psRes.status === 'fulfilled' ? parseLinuxPsOutput(psRes.value.stdout) : [];
  const services = launchRes.status === 'fulfilled' ? parseMacLaunchctl(launchRes.value.stdout) : [];
  if (psRes.status === 'rejected') warnings.push('Could not inspect macOS processes via ps.');
  return { processes, services, warnings };
}

async function performSystemSnapshot(): Promise<SystemSnapshot> {
  const { platform, label } = detectPlatform();
  const isElevated = await checkIsElevated();

  let collected: { processes: ProcessEntry[]; services: ServiceEntry[]; warnings: string[] };
  if (platform === 'win32') {
    collected = await collectWindowsSnapshot();
  } else if (platform === 'darwin') {
    collected = await collectMacSnapshot();
  } else {
    collected = await collectLinuxSnapshot();
  }

  // Filter out the transient ps / tasklist / powershell helper owned by this snapshot if still visible.
  const processes = collected.processes
    .filter((p) => {
      if (p.ppid !== process.pid) return true;
      const lowered = p.name.toLowerCase();
      return lowered !== 'ps' && lowered !== 'tasklist.exe' && lowered !== 'powershell.exe';
    })
    .sort((a, b) => (b.memoryBytes ?? -1) - (a.memoryBytes ?? -1));

  const services = collected.services.sort((a, b) => {
    const aRun = a.status.toLowerCase() === 'running' ? 0 : 1;
    const bRun = b.status.toLowerCase() === 'running' ? 0 : 1;
    if (aRun !== bRun) return aRun - bRun;
    return a.name.localeCompare(b.name);
  });

  if (!isElevated) {
    if (platform === 'win32') {
      collected.warnings.push(
        'Not running as Administrator. Some system process paths and force-kill actions require running run-as-admin.bat.'
      );
    } else {
      collected.warnings.push(
        'Running as a standard user. Processes owned by other accounts may hide executable paths or reject termination.'
      );
    }
  }

  updateKnownPaths(processes, services);

  return {
    platform,
    platformLabel: label,
    hostname: os.hostname(),
    isElevated,
    capturedAt: new Date().toISOString(),
    processes,
    services,
    warnings: collected.warnings,
    serverPid: process.pid,
    serverParentPid: process.ppid,
  };
}

export function collectSystemSnapshot(): Promise<SystemSnapshot> {
  if (!inFlightSnapshot) {
    inFlightSnapshot = performSystemSnapshot().finally(() => {
      inFlightSnapshot = null;
    });
  }
  return inFlightSnapshot;
}

export async function forceKillProcess(pid: unknown): Promise<KillResult> {
  const check = isSafeKillPid(pid, process.pid, process.ppid, process.platform);
  if (!check.ok) {
    return {
      ok: false,
      pid: typeof pid === 'number' ? pid : -1,
      message: check.error ?? 'Invalid PID.',
    };
  }
  const safePid = pid as number;

  if (process.platform === 'win32') {
    const taskkillPath = path.win32.join(getSystemRoot(), 'System32', 'taskkill.exe');
    try {
      await execFileChecked(taskkillPath, ['/F', '/PID', String(safePid)], {
        timeout: 10_000,
        windowsHide: true,
      });
      return { ok: true, pid: safePid, message: `Process ${safePid} forcefully terminated.` };
    } catch (err) {
      const e = err as ExecFileError;
      const detail = `${e.stderr ?? ''} ${e.stdout ?? ''} ${e.message ?? ''}`.trim();
      if (/not found|no running instance/i.test(detail)) {
        return {
          ok: true,
          pid: safePid,
          alreadyExited: true,
          message: `Process ${safePid} is no longer running.`,
        };
      }
      if (/access is denied/i.test(detail)) {
        return {
          ok: false,
          pid: safePid,
          message:
            'Access denied. Restart ZENDERBYTE Virus Detection as Administrator to terminate this process.',
        };
      }
      return {
        ok: false,
        pid: safePid,
        message: detail.slice(0, 220) || `Failed to terminate PID ${safePid}.`,
      };
    }
  }

  try {
    process.kill(safePid, 'SIGKILL');
    return { ok: true, pid: safePid, message: `Process ${safePid} forcefully terminated (SIGKILL).` };
  } catch (err) {
    const e = err as NodeJS.ErrnoException;
    if (e.code === 'ESRCH') {
      return {
        ok: true,
        pid: safePid,
        alreadyExited: true,
        message: `Process ${safePid} is no longer running.`,
      };
    }
    if (e.code === 'EPERM') {
      return {
        ok: false,
        pid: safePid,
        message: 'Permission denied. Elevate privileges to terminate this process.',
      };
    }
    return {
      ok: false,
      pid: safePid,
      message: e.message || `Failed to terminate PID ${safePid}.`,
    };
  }
}

export async function openProcessPath(rawTargetPath: unknown): Promise<OpenPathResult> {
  if (typeof rawTargetPath !== 'string' || !rawTargetPath.trim()) {
    return {
      ok: false,
      opened: false,
      resolvedPath: '',
      directory: '',
      message: 'No file path was provided.',
    };
  }

  const trimmed = rawTargetPath.trim().replace(/ \(deleted\)$/, '');
  if (/[\u0000-\u001f]/.test(trimmed)) {
    return {
      ok: false,
      opened: false,
      resolvedPath: '',
      directory: '',
      message: 'Invalid characters in path.',
    };
  }

  if (!path.isAbsolute(trimmed)) {
    return {
      ok: false,
      opened: false,
      resolvedPath: trimmed,
      directory: '',
      message: 'Only absolute paths reported by the live snapshot can be opened.',
    };
  }

  const resolved = path.resolve(trimmed);
  const normalized = normalizeForPlatform(resolved);

  const isUnknown = !knownPathCache.has(normalized) && !knownDirCache.has(normalized);
  if (
    knownPathCache.size === 0 ||
    (isUnknown && Date.now() - lastSnapshotAt > SNAPSHOT_RECHECK_COOLDOWN_MS)
  ) {
    await collectSystemSnapshot();
  }

  if (!knownPathCache.has(normalized) && !knownDirCache.has(normalized)) {
    return {
      ok: false,
      opened: false,
      resolvedPath: resolved,
      directory: getDirectoryFromPath(resolved),
      message: 'Path does not match an active process or service in the current snapshot.',
    };
  }

  let targetToReveal = resolved;
  let isDirectory = false;
  try {
    const stat = await fs.stat(resolved);
    isDirectory = stat.isDirectory();
  } catch {
    const parent = path.dirname(resolved);
    try {
      const parentStat = await fs.stat(parent);
      if (parentStat.isDirectory()) {
        targetToReveal = parent;
        isDirectory = true;
      } else {
        throw new Error('Parent is not a directory');
      }
    } catch {
      return {
        ok: false,
        opened: false,
        resolvedPath: resolved,
        directory: parent,
        message: 'That file or folder no longer exists on disk.',
      };
    }
  }

  const directory = isDirectory ? targetToReveal : path.dirname(targetToReveal);

  if (process.platform === 'win32') {
    const systemRoot = getSystemRoot();
    const explorerPath = path.win32.join(systemRoot, 'explorer.exe');
    const safeQuoted = targetToReveal.replace(/"/g, '');
    const res = await launchWindowsVisible(
      {
        filePath: explorerPath,
        argumentsStr: isDirectory ? `"${safeQuoted}"` : `/select,"${safeQuoted}"`,
      },
      systemRoot
    );
    if (!res.ok) {
      return {
        ok: false,
        opened: false,
        resolvedPath: targetToReveal,
        directory,
        message: `Could not launch File Explorer: ${res.error ?? 'unknown error'}`,
      };
    }
    return {
      ok: true,
      opened: true,
      resolvedPath: targetToReveal,
      directory,
      message: 'Opened in File Explorer.',
    };
  }

  if (process.platform === 'darwin') {
    try {
      await execFileChecked('open', isDirectory ? [targetToReveal] : ['-R', targetToReveal], {
        timeout: 6_000,
        windowsHide: false,
      });
      return {
        ok: true,
        opened: true,
        resolvedPath: targetToReveal,
        directory,
        message: 'Revealed in Finder.',
      };
    } catch {
      return {
        ok: false,
        opened: false,
        resolvedPath: targetToReveal,
        directory,
        message: 'Could not reveal path in Finder.',
      };
    }
  }

  if (!process.env.DISPLAY && !process.env.WAYLAND_DISPLAY) {
    return {
      ok: true,
      opened: false,
      headless: true,
      resolvedPath: targetToReveal,
      directory,
      message: 'No desktop file manager is running in this headless environment.',
    };
  }

  try {
    const child = spawn('xdg-open', [directory], {
      detached: true,
      stdio: 'ignore',
      shell: false,
    });
    child.unref();
    return {
      ok: true,
      opened: true,
      resolvedPath: targetToReveal,
      directory,
      message: 'Opened folder in file manager.',
    };
  } catch {
    return {
      ok: false,
      opened: false,
      resolvedPath: targetToReveal,
      directory,
      message: 'Could not open folder with xdg-open.',
    };
  }
}

export async function launchWindowsTool(rawToolId: unknown): Promise<LaunchToolResult> {
  if (!isValidWindowsToolId(rawToolId)) {
    return {
      ok: false,
      launched: false,
      toolId: typeof rawToolId === 'string' ? rawToolId : '',
      command: '',
      message: 'Unknown tool identifier.',
    };
  }

  const spec = WINDOWS_TOOLS[rawToolId];
  const systemRoot = getSystemRoot();
  const rawUserTemp =
    process.env.TEMP ||
    process.env.TMP ||
    (process.env.LOCALAPPDATA ? path.win32.join(process.env.LOCALAPPDATA, 'Temp') : os.tmpdir());
  const userTemp = rawUserTemp.trim().replace(/[\u0000-\u001f"]/g, '');

  const resolvedCommand =
    rawToolId === 'folder_user_temp' && process.platform === 'win32' ? userTemp : spec.command;

  if (process.platform !== 'win32') {
    return {
      ok: true,
      launched: false,
      unsupportedOs: true,
      toolId: spec.id,
      command: spec.command,
      message: `${spec.label} is a Windows-only tool. Run on Windows with: ${spec.command}`,
    };
  }

  const alreadyElevated = await checkIsElevated();
  const psPath = getWindowsPowerShellPath(systemRoot);
  const explorerPath = path.win32.join(systemRoot, 'explorer.exe');

  const launchPowerShellCommand = async (
    title: string,
    commandBody: string,
    label: string,
    needsAdmin: boolean
  ): Promise<LaunchToolResult> => {
    const innerScript = buildPowerShellToolInnerScript(title, commandBody);
    const innerEncoded = encodePowerShellScript(innerScript);
    const res = await launchWindowsVisible(
      {
        filePath: psPath,
        argumentsStr: `-NoExit -NoProfile -ExecutionPolicy Bypass -EncodedCommand ${innerEncoded}`,
        elevate: needsAdmin && !alreadyElevated,
      },
      systemRoot
    );
    if (res.ok) {
      return {
        ok: true,
        launched: true,
        toolId: spec.id,
        command: resolvedCommand,
        message: `Opened a PowerShell window running ${label}.`,
      };
    }
    return {
      ok: false,
      launched: false,
      toolId: spec.id,
      command: resolvedCommand,
      message: res.cancelled
        ? res.error ?? 'Administrator prompt was cancelled.'
        : `Could not launch ${label}: ${res.error ?? 'unknown error'}`,
    };
  };

  const launchExplorerFolder = async (dir: string): Promise<LaunchToolResult> => {
    const safeDir = dir.replace(/[\u0000-\u001f"]/g, '');
    if (!safeDir) {
      return {
        ok: false,
        launched: false,
        toolId: spec.id,
        command: dir,
        message: 'Folder path could not be resolved.',
      };
    }
    const res = await launchWindowsVisible(
      {
        filePath: explorerPath,
        argumentsStr: `"${safeDir}"`,
      },
      systemRoot
    );
    return res.ok
      ? {
          ok: true,
          launched: true,
          toolId: spec.id,
          command: safeDir,
          message: `Opened ${safeDir} in File Explorer.`,
        }
      : {
          ok: false,
          launched: false,
          toolId: spec.id,
          command: safeDir,
          message: `Could not open ${safeDir}: ${res.error ?? 'unknown error'}`,
        };
  };

  switch (spec.id) {
    case 'mrt': {
      const mrtPath = path.win32.join(systemRoot, 'System32', 'MRT.exe');
      const res = await launchWindowsVisible(
        {
          filePath: mrtPath,
          elevate: !alreadyElevated,
        },
        systemRoot
      );
      return res.ok
        ? {
            ok: true,
            launched: true,
            toolId: spec.id,
            command: resolvedCommand,
            message: 'Launched Microsoft MRT.',
          }
        : {
            ok: false,
            launched: false,
            toolId: spec.id,
            command: resolvedCommand,
            message: res.cancelled
              ? res.error ?? 'Administrator prompt was cancelled.'
              : `Could not open MRT: ${res.error ?? 'unknown error'}`,
          };
    }

    case 'defender_full_scan':
      return launchPowerShellCommand(
        'ZENDERBYTE - Windows Security Full Scan',
        [
          "Write-Host 'Starting Windows Security full scan. This can take a while...'",
          '$mp = Join-Path $env:ProgramFiles "Windows Defender\\MpCmdRun.exe"',
          'if (Test-Path -LiteralPath $mp) { & $mp -Scan -ScanType 2 } else { Start-MpScan -ScanType FullScan }',
        ].join('\n'),
        'Windows Security full scan',
        false
      );

    case 'sfc_scannow':
      return launchPowerShellCommand(
        'ZENDERBYTE - sfc /scannow',
        [
          "Write-Host 'Running System File Checker (sfc /scannow)...'",
          '& (Join-Path $env:SystemRoot "System32\\sfc.exe") /scannow',
        ].join('\n'),
        'sfc /scannow',
        true
      );

    case 'dism_restore_health':
      return launchPowerShellCommand(
        'ZENDERBYTE - DISM RestoreHealth',
        [
          "Write-Host 'Running DISM /Online /Cleanup-Image /RestoreHealth...'",
          '& (Join-Path $env:SystemRoot "System32\\DISM.exe") /Online /Cleanup-Image /RestoreHealth',
        ].join('\n'),
        'DISM /Online /Cleanup-Image /RestoreHealth',
        true
      );

    case 'chkdsk_system':
      return launchPowerShellCommand(
        'ZENDERBYTE - Check Disk (chkdsk)',
        [
          "$drive = if ($env:SystemDrive -match '^[A-Za-z]:$') { $env:SystemDrive } else { 'C:' }",
          'Write-Host "Running chkdsk $drive /f /r..."',
          '& (Join-Path $env:SystemRoot "System32\\chkdsk.exe") $drive /f /r',
        ].join('\n'),
        'chkdsk /f /r',
        true
      );

    case 'folder_windows_temp':
      return launchExplorerFolder(path.win32.join(systemRoot, 'Temp'));

    case 'folder_user_temp':
      return launchExplorerFolder(userTemp);

    case 'folder_prefetch':
      return launchExplorerFolder(path.win32.join(systemRoot, 'Prefetch'));

    case 'disk_cleanup': {
      const cleanmgrPath = path.win32.join(systemRoot, 'System32', 'cleanmgr.exe');
      const res = await launchWindowsVisible(
        {
          filePath: cleanmgrPath,
          elevate: false,
        },
        systemRoot
      );
      return res.ok
        ? {
            ok: true,
            launched: true,
            toolId: spec.id,
            command: resolvedCommand,
            message: 'Launched Windows Disk Cleanup.',
          }
        : {
            ok: false,
            launched: false,
            toolId: spec.id,
            command: resolvedCommand,
            message: `Could not open Disk Cleanup: ${res.error ?? 'unknown error'}`,
          };
    }
  }
}

import { execFile, spawn } from 'node:child_process';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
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

const execFileAsync = promisify(execFile);

const WIN_POWERSHELL_SCRIPT = [
  '$ErrorActionPreference = "SilentlyContinue"',
  '[Console]::OutputEncoding = [System.Text.Encoding]::UTF8',
  '$procs = @(Get-CimInstance -ClassName Win32_Process | Select-Object ProcessId, ParentProcessId, Name, ExecutablePath, CommandLine, WorkingSetSize, Status)',
  '$svcs = @(Get-CimInstance -ClassName Win32_Service | Select-Object Name, DisplayName, State, StartMode, PathName, ProcessId, Description, StartName)',
  '@{ processes = $procs; services = $svcs } | ConvertTo-Json -Depth 4 -Compress',
].join('; ');

let knownPathCache = new Set<string>();
let knownDirCache = new Set<string>();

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
}

function detectPlatform(): { platform: HostPlatform; label: string } {
  if (process.platform === 'win32') return { platform: 'win32', label: 'Windows' };
  if (process.platform === 'darwin') return { platform: 'darwin', label: 'macOS' };
  if (process.platform === 'linux') return { platform: 'linux', label: 'Linux' };
  return { platform: 'other', label: process.platform };
}

async function checkIsElevated(): Promise<boolean> {
  if (process.platform === 'win32') {
    try {
      await execFileAsync('net.exe', ['session'], { timeout: 4000, windowsHide: true });
      return true;
    } catch {
      return false;
    }
  }
  return typeof process.getuid === 'function' ? process.getuid() === 0 : false;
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

  const [psResult, tasklistCsvResult, tasklistSvcResult] = await Promise.allSettled([
    execFileAsync(
      'powershell.exe',
      ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', WIN_POWERSHELL_SCRIPT],
      { maxBuffer: 64 * 1024 * 1024, timeout: 30_000, windowsHide: true }
    ),
    execFileAsync('tasklist.exe', ['/v', '/fo', 'csv', '/nh'], {
      maxBuffer: 32 * 1024 * 1024,
      timeout: 15_000,
      windowsHide: true,
    }),
    execFileAsync('tasklist.exe', ['/svc', '/fo', 'csv', '/nh'], {
      maxBuffer: 32 * 1024 * 1024,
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
          const pidNum = typeof rs.ProcessId === 'number' && rs.ProcessId > 0 ? rs.ProcessId : null;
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
            executablePath: extractExecutableFromPathName(rawPathName),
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
      const { stdout } = await execFileAsync('sc.exe', ['queryex', 'type=', 'all', 'state=', 'all'], {
        maxBuffer: 32 * 1024 * 1024,
        timeout: 15_000,
        windowsHide: true,
      });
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
  const { stdout } = await execFileAsync(
    'ps',
    ['-eo', 'pid=,ppid=,user:32=,stat=,rss=,comm=,args='],
    { maxBuffer: 32 * 1024 * 1024, timeout: 15_000 }
  );

  const processes = parseLinuxPsOutput(stdout);

  await Promise.all(
    processes.map(async (proc) => {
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
            .trim();
          if (joined) proc.commandLine = joined;
        }
      } catch {
        // Unreadable /proc entries belong to higher-privilege processes or exited threads.
      }
    })
  );

  let services: ServiceEntry[] = [];
  try {
    const svcOut = await execFileAsync(
      'systemctl',
      ['list-units', '--type=service', '--all', '--no-pager', '--no-legend', '--plain'],
      { maxBuffer: 16 * 1024 * 1024, timeout: 10_000 }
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
    execFileAsync('ps', ['-eo', 'pid=,ppid=,user=,state=,rss=,comm=,args='], {
      maxBuffer: 32 * 1024 * 1024,
      timeout: 15_000,
    }),
    execFileAsync('launchctl', ['list'], {
      maxBuffer: 16 * 1024 * 1024,
      timeout: 10_000,
    }),
  ]);

  const processes = psRes.status === 'fulfilled' ? parseLinuxPsOutput(psRes.value.stdout) : [];
  const services = launchRes.status === 'fulfilled' ? parseMacLaunchctl(launchRes.value.stdout) : [];
  if (psRes.status === 'rejected') warnings.push('Could not inspect macOS processes via ps.');
  return { processes, services, warnings };
}

export async function collectSystemSnapshot(): Promise<SystemSnapshot> {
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

  // Filter out the transient ps / powershell helper owned by this snapshot if still visible
  const processes = collected.processes
    .filter((p) => !(p.ppid === process.pid && (p.name === 'ps' || p.name === 'tasklist.exe')))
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
    try {
      await execFileAsync('taskkill.exe', ['/F', '/PID', String(safePid)], {
        timeout: 10_000,
        windowsHide: true,
      });
      return { ok: true, pid: safePid, message: `Process ${safePid} forcefully terminated.` };
    } catch (err) {
      const e = err as { stderr?: string; stdout?: string; message?: string };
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
          message: 'Access denied. Restart ZENDERBYTE Virus Detection as Administrator to terminate this process.',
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

  if (knownPathCache.size === 0 || (!knownPathCache.has(normalized) && !knownDirCache.has(normalized))) {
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
    const args = isDirectory ? [targetToReveal] : [`/select,${targetToReveal}`];
    try {
      await execFileAsync('explorer.exe', args, { timeout: 6000 });
    } catch (err) {
      const e = err as NodeJS.ErrnoException & { code?: string | number };
      // Windows explorer.exe routinely exits with status code 1 even after opening successfully.
      if (e.code === 'ENOENT' || e.code === 'EACCES') {
        return {
          ok: false,
          opened: false,
          resolvedPath: targetToReveal,
          directory,
          message: 'Could not launch File Explorer.',
        };
      }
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
      await execFileAsync('open', isDirectory ? [targetToReveal] : ['-R', targetToReveal], {
        timeout: 6000,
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

function spawnDetachedChecked(command: string, args: string[]): Promise<{ ok: boolean; error?: string }> {
  return new Promise((resolve) => {
    let settled = false;
    const child = spawn(command, args, {
      detached: true,
      stdio: 'ignore',
      shell: false,
    });
    child.once('error', (err: NodeJS.ErrnoException) => {
      if (settled) return;
      settled = true;
      resolve({ ok: false, error: err.code === 'ENOENT' ? `${command} was not found.` : err.message });
    });
    setTimeout(() => {
      if (settled) return;
      settled = true;
      child.unref();
      resolve({ ok: true });
    }, 180);
  });
}

function encodePowerShellScript(script: string): string {
  return Buffer.from(script, 'utf16le').toString('base64');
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
  const systemRoot = process.env.SystemRoot || 'C:\\Windows';
  const userTemp =
    process.env.TEMP ||
    process.env.TMP ||
    (process.env.LOCALAPPDATA ? path.join(process.env.LOCALAPPDATA, 'Temp') : os.tmpdir());

  const resolvedCommand = rawToolId === 'folder_user_temp' && process.platform === 'win32'
    ? userTemp
    : spec.command;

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

  const launchVisiblePowerShell = async (
    innerScript: string,
    label: string,
    elevate: boolean
  ) => {
    const encoded = encodePowerShellScript(innerScript);
    const verb = elevate ? ' -Verb RunAs' : '';
    const launcher = `Start-Process -FilePath 'powershell.exe' -ArgumentList '-NoExit','-NoProfile','-EncodedCommand','${encoded}'${verb}`;
    const res = await spawnDetachedChecked('powershell.exe', [
      '-NoProfile',
      '-WindowStyle',
      'Hidden',
      '-Command',
      launcher,
    ]);
    return res.ok
      ? {
          ok: true,
          launched: true,
          toolId: spec.id,
          command: resolvedCommand,
          message: `Opened a PowerShell window running ${label}.`,
        }
      : {
          ok: false,
          launched: false,
          toolId: spec.id,
          command: resolvedCommand,
          message: `Could not launch ${label}: ${res.error ?? 'unknown error'}`,
        };
  };

  switch (spec.id) {
    case 'mrt': {
      // MRT.exe carries a requireAdministrator manifest; launching via Start-Process handles UAC cleanly.
      const res = await spawnDetachedChecked('powershell.exe', [
        '-NoProfile',
        '-WindowStyle',
        'Hidden',
        '-Command',
        'Start-Process -FilePath (Join-Path $env:SystemRoot "System32\\MRT.exe") -Verb RunAs',
      ]);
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
            message: `Could not open MRT: ${res.error ?? 'unknown error'}`,
          };
    }

    case 'defender_full_scan':
      return launchVisiblePowerShell(
        [
          'Write-Host "ZENDERBYTE Virus Detection - Starting Windows Security Full Scan..." -ForegroundColor Cyan',
          '$mp = Join-Path $env:ProgramFiles "Windows Defender\\MpCmdRun.exe"',
          'if (Test-Path $mp) { & $mp -Scan -ScanType 2 } else { Start-MpScan -ScanType FullScan }',
        ].join('; '),
        'Windows Security full scan',
        false
      );

    case 'sfc_scannow':
      return launchVisiblePowerShell(
        'Write-Host "ZENDERBYTE Virus Detection - Running sfc /scannow..." -ForegroundColor Cyan; sfc /scannow',
        'sfc /scannow',
        true
      );

    case 'dism_restore_health':
      return launchVisiblePowerShell(
        'Write-Host "ZENDERBYTE Virus Detection - Running DISM /Online /Cleanup-Image /RestoreHealth..." -ForegroundColor Cyan; DISM /Online /Cleanup-Image /RestoreHealth',
        'DISM /Online /Cleanup-Image /RestoreHealth',
        true
      );

    case 'chkdsk_system':
      return launchVisiblePowerShell(
        'Write-Host "ZENDERBYTE Virus Detection - Running chkdsk C: /f /r..." -ForegroundColor Cyan; chkdsk C: /f /r',
        'chkdsk C: /f /r',
        true
      );

    case 'folder_windows_temp': {
      const dir = path.join(systemRoot, 'Temp');
      const res = await spawnDetachedChecked('explorer.exe', [dir]);
      return res.ok
        ? { ok: true, launched: true, toolId: spec.id, command: dir, message: `Opened ${dir} in File Explorer.` }
        : { ok: false, launched: false, toolId: spec.id, command: dir, message: `Could not open ${dir}.` };
    }

    case 'folder_user_temp': {
      const res = await spawnDetachedChecked('explorer.exe', [userTemp]);
      return res.ok
        ? { ok: true, launched: true, toolId: spec.id, command: userTemp, message: `Opened ${userTemp} in File Explorer.` }
        : { ok: false, launched: false, toolId: spec.id, command: userTemp, message: `Could not open ${userTemp}.` };
    }

    case 'folder_prefetch': {
      const dir = path.join(systemRoot, 'Prefetch');
      const res = await spawnDetachedChecked('explorer.exe', [dir]);
      return res.ok
        ? { ok: true, launched: true, toolId: spec.id, command: dir, message: `Opened ${dir} in File Explorer.` }
        : { ok: false, launched: false, toolId: spec.id, command: dir, message: `Could not open ${dir}.` };
    }

    case 'disk_cleanup': {
      const cleanmgrPath = path.join(systemRoot, 'System32', 'cleanmgr.exe');
      const res = await spawnDetachedChecked(cleanmgrPath, []);
      return res.ok
        ? { ok: true, launched: true, toolId: spec.id, command: resolvedCommand, message: 'Launched Windows Disk Cleanup.' }
        : { ok: false, launched: false, toolId: spec.id, command: resolvedCommand, message: `Could not open Disk Cleanup: ${res.error ?? 'unknown error'}` };
    }
  }
}

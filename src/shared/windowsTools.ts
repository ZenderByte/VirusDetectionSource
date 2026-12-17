export type WindowsToolId =
  | 'mrt'
  | 'defender_full_scan'
  | 'sfc_scannow'
  | 'dism_restore_health'
  | 'chkdsk_system'
  | 'folder_windows_temp'
  | 'folder_user_temp'
  | 'folder_prefetch'
  | 'disk_cleanup';

export interface WindowsToolSpec {
  id: WindowsToolId;
  category: 'security' | 'cleanup';
  label: string;
  buttonLabel: string;
  targetLabel: string;
  command: string;
  description: string;
  requiresAdmin: boolean;
}

export const WINDOWS_TOOLS: Record<WindowsToolId, WindowsToolSpec> = {
  mrt: {
    id: 'mrt',
    category: 'security',
    label: 'Microsoft MRT',
    buttonLabel: 'Open MRT',
    targetLabel: 'Executable',
    command: 'mrt.exe',
    description: 'Opens the built-in Microsoft Windows Malicious Software Removal Tool.',
    requiresAdmin: true,
  },
  defender_full_scan: {
    id: 'defender_full_scan',
    category: 'security',
    label: 'Windows Security full scan',
    buttonLabel: 'Run full scan',
    targetLabel: 'Command',
    command: '"%ProgramFiles%\\Windows Defender\\MpCmdRun.exe" -Scan -ScanType 2',
    description: 'Starts a full Microsoft Defender scan across all files and running programs in a console window.',
    requiresAdmin: false,
  },
  sfc_scannow: {
    id: 'sfc_scannow',
    category: 'security',
    label: 'System file scan (SFC)',
    buttonLabel: 'Run SFC scan',
    targetLabel: 'Command',
    command: 'sfc /scannow',
    description: 'Scans all protected Windows system files and repairs corrupted versions.',
    requiresAdmin: true,
  },
  dism_restore_health: {
    id: 'dism_restore_health',
    category: 'security',
    label: 'Repair Windows image (DISM)',
    buttonLabel: 'Run DISM repair',
    targetLabel: 'Command',
    command: 'DISM /Online /Cleanup-Image /RestoreHealth',
    description: 'Checks and restores the Windows component store before or after running SFC.',
    requiresAdmin: true,
  },
  chkdsk_system: {
    id: 'chkdsk_system',
    category: 'security',
    label: 'System disk scan (CHKDSK)',
    buttonLabel: 'Run disk scan',
    targetLabel: 'Command',
    command: 'chkdsk C: /f /r',
    description: 'Checks drive C: for file system errors and bad sectors (prompts to schedule on restart if in use).',
    requiresAdmin: true,
  },
  folder_windows_temp: {
    id: 'folder_windows_temp',
    category: 'cleanup',
    label: 'Temp',
    buttonLabel: 'Open Temp',
    targetLabel: 'Folder',
    command: 'C:\\Windows\\Temp',
    description: 'Opens the Windows system temporary files folder in File Explorer.',
    requiresAdmin: true,
  },
  folder_user_temp: {
    id: 'folder_user_temp',
    category: 'cleanup',
    label: '%temp%',
    buttonLabel: 'Open %temp%',
    targetLabel: 'Folder',
    command: '%USERPROFILE%\\AppData\\Local\\Temp',
    description: 'Opens your current user AppData\\Local\\Temp folder in File Explorer.',
    requiresAdmin: false,
  },
  folder_prefetch: {
    id: 'folder_prefetch',
    category: 'cleanup',
    label: 'Prefetch',
    buttonLabel: 'Open Prefetch',
    targetLabel: 'Folder',
    command: 'C:\\Windows\\Prefetch',
    description: 'Opens the Windows Prefetch cache folder in File Explorer.',
    requiresAdmin: true,
  },
  disk_cleanup: {
    id: 'disk_cleanup',
    category: 'cleanup',
    label: 'Disk Cleanup',
    buttonLabel: 'Open Disk Cleanup',
    targetLabel: 'Windows app',
    command: 'cleanmgr.exe',
    description: 'Launches the built-in Microsoft Windows Disk Cleanup utility.',
    requiresAdmin: false,
  },
};

export const SECURITY_TOOLS: WindowsToolSpec[] = [
  WINDOWS_TOOLS.mrt,
  WINDOWS_TOOLS.defender_full_scan,
  WINDOWS_TOOLS.sfc_scannow,
  WINDOWS_TOOLS.dism_restore_health,
  WINDOWS_TOOLS.chkdsk_system,
];

export const CLEANUP_TOOLS: WindowsToolSpec[] = [
  WINDOWS_TOOLS.folder_windows_temp,
  WINDOWS_TOOLS.folder_user_temp,
  WINDOWS_TOOLS.folder_prefetch,
  WINDOWS_TOOLS.disk_cleanup,
];

export function isValidWindowsToolId(value: unknown): value is WindowsToolId {
  return (
    typeof value === 'string' &&
    Object.prototype.hasOwnProperty.call(WINDOWS_TOOLS, value)
  );
}

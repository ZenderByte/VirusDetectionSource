import { Check, Copy, FolderOpen, HardDrive, Loader2, ShieldAlert } from 'lucide-react';
import { useState } from 'react';
import type { SystemSnapshot } from '../shared/types';
import { CLEANUP_TOOLS } from '../shared/windowsTools';
import type { WindowsToolId } from '../shared/windowsTools';
import type { ToolActionState } from './WindowsToolsSection';

interface DiskCleanupViewProps {
  snapshot: SystemSnapshot | null;
  toolStates: Record<string, ToolActionState>;
  onLaunchTool: (toolId: WindowsToolId) => void;
  onCopyText: (value: string, label: string) => void;
}

export function DiskCleanupView({
  snapshot,
  toolStates,
  onLaunchTool,
  onCopyText,
}: DiskCleanupViewProps) {
  const [copiedId, setCopiedId] = useState<WindowsToolId | null>(null);
  const isWindows = snapshot?.platform === 'win32';

  const handleCopy = (id: WindowsToolId, command: string, label: string) => {
    const noun = id === 'disk_cleanup' ? 'command' : 'path';
    onCopyText(command, `Copied ${label} ${noun}`);
    setCopiedId(id);
    window.setTimeout(() => {
      setCopiedId((prev) => (prev === id ? null : prev));
    }, 1500);
  };

  return (
    <div className="space-y-8">
      <div className="max-w-2xl">
        <h1 className="text-2xl font-display font-extrabold tracking-tight text-[#f3f4f6]">
          Disk cleanup
        </h1>
        <p className="text-sm text-[#a1a1aa] mt-1 leading-relaxed">
          Quickly open the Windows temporary folders, Prefetch cache, and the built-in Microsoft
          Windows Disk Cleanup app. Files are never deleted automatically.
        </p>
      </div>

      {snapshot && !isWindows && (
        <div
          role="note"
          className="rounded-xl border border-[#2a2a2e] bg-[#0a0a0b] px-4 py-3 flex items-start sm:items-center gap-2.5 text-xs sm:text-sm text-[#d4d4d8]"
        >
          <ShieldAlert className="w-4 h-4 text-amber-400 shrink-0 mt-0.5 sm:mt-0" aria-hidden="true" />
          <span>
            Currently inspecting {snapshot.platformLabel} ({snapshot.hostname}). These buttons open
            File Explorer folders and Disk Cleanup directly when running locally on Windows; here
            they copy the target path or command for you.
          </span>
        </div>
      )}

      <section aria-labelledby="cleanup-locations-heading">
        <div className="mb-3.5">
          <h2 id="cleanup-locations-heading" className="text-base font-semibold text-[#f3f4f6]">
            Cleanup folders and built-in app
          </h2>
          <p className="text-xs sm:text-sm text-[#a1a1aa] mt-0.5">
            After opening a folder, select entries with{' '}
            <kbd className="font-mono text-xs text-[#e4e4e7]">Ctrl + A</kbd> and press{' '}
            <kbd className="font-mono text-xs text-[#e4e4e7]">Delete</kbd>. Skip any files Windows
            reports as currently in use.
          </p>
        </div>

        <div
          className="rounded-xl border border-[#222225] bg-[#0a0a0b] divide-y divide-[#222225]"
          data-testid="cleanup-list"
        >
          {CLEANUP_TOOLS.map((tool) => {
            const state = toolStates[tool.id];
            const isLaunching = Boolean(state?.launching);
            const isBuiltInApp = tool.id === 'disk_cleanup';

            return (
              <div
                key={tool.id}
                data-testid={`cleanup-row-${tool.id}`}
                className="p-4 sm:p-5 flex flex-col sm:flex-row sm:items-center justify-between gap-4 hover:bg-[#0f0f12] transition-colors duration-150"
              >
                <div className="min-w-0 flex-1 space-y-1">
                  <div className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5">
                    <h3 className="text-[15px] font-semibold text-[#f3f4f6]">{tool.label}</h3>
                    <span className="text-xs text-[#85858f]">· {tool.targetLabel}</span>
                    {tool.requiresAdmin && (
                      <span
                        className={`text-xs ${
                          isWindows && !snapshot?.isElevated ? 'text-amber-400' : 'text-[#85858f]'
                        }`}
                      >
                        · Administrator access may be prompted
                      </span>
                    )}
                  </div>
                  <p className="text-sm text-[#a1a1aa] leading-relaxed">{tool.description}</p>
                  <div className="flex items-center gap-2 pt-0.5 min-w-0">
                    <code className="font-mono text-xs text-[#d4d4d8] break-all">
                      {tool.command}
                    </code>
                    <button
                      type="button"
                      onClick={() => handleCopy(tool.id, tool.command, tool.label)}
                      aria-label={`Copy ${isBuiltInApp ? 'command' : 'path'} for ${tool.label}`}
                      title={isBuiltInApp ? 'Copy command' : 'Copy path'}
                      className="h-7 px-2 inline-flex items-center gap-1 rounded text-xs text-[#85858f] hover:text-[#f3f4f6] hover:bg-[#1a1a1e] shrink-0 transition-colors"
                    >
                      {copiedId === tool.id ? (
                        <Check className="w-3 h-3 text-emerald-400" aria-hidden="true" />
                      ) : (
                        <Copy className="w-3 h-3" aria-hidden="true" />
                      )}
                      <span>{copiedId === tool.id ? 'Copied' : 'Copy'}</span>
                    </button>
                  </div>
                  {state?.message && (
                    <p
                      role="status"
                      className={`text-xs pt-1 ${
                        state.tone === 'error'
                          ? 'text-red-400'
                          : state.tone === 'success'
                            ? 'text-emerald-400'
                            : 'text-[#93c5fd]'
                      }`}
                    >
                      {state.message}
                    </p>
                  )}
                </div>

                <div className="shrink-0 self-start sm:self-center">
                  <button
                    type="button"
                    disabled={isLaunching}
                    onClick={() => onLaunchTool(tool.id)}
                    className={`h-10 px-4 inline-flex items-center justify-center gap-2 rounded-lg text-sm font-medium whitespace-nowrap shrink-0 disabled:opacity-50 transition-colors duration-150 ${
                      isBuiltInApp
                        ? 'bg-[#3b82f6] text-white font-semibold hover:bg-[#2563eb]'
                        : 'border border-[#2e2e33] bg-[#141416] text-[#f3f4f6] hover:border-[#3b82f6] hover:bg-[#1a1a1e]'
                    }`}
                  >
                    {isLaunching ? (
                      <Loader2 className="w-4 h-4 animate-spin shrink-0" aria-hidden="true" />
                    ) : isBuiltInApp ? (
                      <HardDrive className="w-4 h-4 shrink-0" aria-hidden="true" />
                    ) : (
                      <FolderOpen className="w-4 h-4 shrink-0" aria-hidden="true" />
                    )}
                    <span>{isLaunching ? 'Opening…' : tool.buttonLabel}</span>
                  </button>
                </div>
              </div>
            );
          })}
        </div>
      </section>
    </div>
  );
}

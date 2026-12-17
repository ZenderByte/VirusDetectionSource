import { Check, Copy, HardDrive, Loader2, Shield, Terminal } from 'lucide-react';
import { useState } from 'react';
import type { HostPlatform } from '../shared/types';
import { SECURITY_TOOLS } from '../shared/windowsTools';
import type { WindowsToolId } from '../shared/windowsTools';

export interface ToolActionState {
  launching?: boolean;
  message?: string | null;
  tone?: 'success' | 'info' | 'error';
}

interface WindowsToolsSectionProps {
  platform: HostPlatform | undefined;
  isElevated: boolean | undefined;
  toolStates: Record<string, ToolActionState>;
  onLaunchTool: (toolId: WindowsToolId) => void;
  onCopyText: (value: string, label: string) => void;
}

function ToolIcon({ id }: { id: WindowsToolId }) {
  if (id === 'mrt' || id === 'defender_full_scan') {
    return <Shield className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />;
  }
  if (id === 'chkdsk_system') {
    return <HardDrive className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />;
  }
  return <Terminal className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />;
}

export function WindowsToolsSection({
  platform,
  isElevated,
  toolStates,
  onLaunchTool,
  onCopyText,
}: WindowsToolsSectionProps) {
  const [copiedId, setCopiedId] = useState<WindowsToolId | null>(null);
  const isWindows = platform === 'win32';

  const handleCopy = (id: WindowsToolId, command: string, label: string) => {
    onCopyText(command, `Copied ${label} command`);
    setCopiedId(id);
    window.setTimeout(() => {
      setCopiedId((prev) => (prev === id ? null : prev));
    }, 1500);
  };

  return (
    <section aria-labelledby="windows-tools-heading" data-testid="windows-tools-section">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-2 mb-3.5">
        <div>
          <h2 id="windows-tools-heading" className="text-base font-semibold text-[#f3f4f6]">
            Windows security and disk scan tools
          </h2>
          <p className="text-xs sm:text-sm text-[#a1a1aa] mt-0.5">
            Launch MRT, Windows Security full scan, and the built-in system and disk repair
            commands directly—or copy any command for later.
          </p>
        </div>
        {platform && !isWindows && (
          <span className="text-xs text-[#85858f] whitespace-nowrap shrink-0">
            Runs locally on Windows
          </span>
        )}
      </div>

      <div className="rounded-xl border border-[#222225] bg-[#0a0a0b] divide-y divide-[#1e1e22]">
        {SECURITY_TOOLS.map((tool) => {
          const state = toolStates[tool.id];
          const isLaunching = Boolean(state?.launching);
          return (
            <div
              key={tool.id}
              data-testid={`tool-row-${tool.id}`}
              className="px-4 sm:px-5 py-3.5 flex flex-col lg:flex-row lg:items-center justify-between gap-3 hover:bg-[#0f0f12] transition-colors duration-150"
            >
              <div className="min-w-0 flex-1 space-y-1">
                <div className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5">
                  <h3 className="text-sm font-semibold text-[#f3f4f6]">{tool.label}</h3>
                  {tool.requiresAdmin && (
                    <span
                      className={`text-xs ${
                        isWindows && isElevated === false ? 'text-amber-400' : 'text-[#85858f]'
                      }`}
                    >
                      · Administrator required
                    </span>
                  )}
                </div>
                <p className="text-xs sm:text-[13px] text-[#a1a1aa] leading-relaxed">
                  {tool.description}
                </p>
                <div className="flex items-center gap-2 pt-0.5 min-w-0">
                  <code className="font-mono text-xs text-[#d4d4d8] truncate" title={tool.command}>
                    {tool.command}
                  </code>
                  <button
                    type="button"
                    onClick={() => handleCopy(tool.id, tool.command, tool.label)}
                    aria-label={`Copy command for ${tool.label}`}
                    title="Copy command"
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
                    className={`text-xs pt-0.5 ${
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

              <div className="shrink-0 self-start lg:self-center">
                <button
                  type="button"
                  disabled={isLaunching}
                  onClick={() => onLaunchTool(tool.id)}
                  className="h-10 px-4 inline-flex items-center justify-center gap-2 rounded-lg border border-[#2e2e33] bg-[#141416] text-xs sm:text-[13px] font-medium text-[#f3f4f6] hover:border-[#3b82f6] hover:bg-[#19191d] disabled:opacity-50 whitespace-nowrap shrink-0 transition-colors duration-150"
                >
                  {isLaunching ? (
                    <Loader2 className="w-3.5 h-3.5 animate-spin shrink-0" aria-hidden="true" />
                  ) : (
                    <ToolIcon id={tool.id} />
                  )}
                  <span>{isLaunching ? 'Opening…' : tool.buttonLabel}</span>
                </button>
              </div>
            </div>
          );
        })}
      </div>
    </section>
  );
}

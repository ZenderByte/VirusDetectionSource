import { Check, Flag, FolderOpen, Loader2, OctagonX, Search } from 'lucide-react';
import { memo } from 'react';
import { buildSearchUrl, SEARCH_ENGINES } from '../shared/ollamaUtils';
import type { FindingSource, SearchEngineId } from '../shared/types';
import type { ConfirmRequest } from './ConfirmDialog';

export interface RowActionState {
  killing?: boolean;
  terminated?: boolean;
  opening?: boolean;
  openStatus?: 'opened' | 'copied' | null;
  message?: string | null;
  tone?: 'success' | 'error' | 'info';
}

interface ActionButtonsProps {
  name: string;
  pid: number | null;
  executablePath: string | null;
  searchEngine: SearchEngineId;
  isProtectedPid: boolean;
  actionState?: RowActionState;
  compact?: boolean;
  requireConfirmation?: boolean;
  onRequestConfirm?: (request: ConfirmRequest) => void;
  showFlagButton?: boolean;
  isFlagged?: boolean;
  flagSource?: FindingSource;
  onToggleFlag?: () => void;
  onOpenPath: (executablePath: string) => void;
  onForceKill: (pid: number) => void;
}

export const ActionButtons = memo(function ActionButtons({
  name,
  pid,
  executablePath,
  searchEngine,
  isProtectedPid,
  actionState,
  compact = false,
  requireConfirmation = false,
  onRequestConfirm,
  showFlagButton = false,
  isFlagged = false,
  flagSource,
  onToggleFlag,
  onOpenPath,
  onForceKill,
}: ActionButtonsProps) {
  const searchUrl = buildSearchUrl(name, searchEngine);
  const engineLabel = SEARCH_ENGINES[searchEngine]?.label ?? 'Google';
  const hasPath = Boolean(executablePath && executablePath.trim().length > 0);
  const hasActivePid = pid !== null && pid > 0;
  const isTerminated = Boolean(actionState?.terminated);
  const isKilling = Boolean(actionState?.killing);
  const isOpening = Boolean(actionState?.opening);

  const canOpen = hasPath && !isOpening;
  const canKill = hasActivePid && !isProtectedPid && !isTerminated && !isKilling;
  const useConfirm = Boolean(requireConfirmation && onRequestConfirm);

  const baseSize = compact
    ? 'h-9 px-2.5 text-xs gap-1.5 rounded-md'
    : 'h-10 px-3.5 text-xs sm:text-[13px] gap-1.5 rounded-lg';

  const iconSize = 'w-3.5 h-3.5 shrink-0';

  const killLabel = isTerminated
    ? 'Terminated'
    : isKilling
      ? 'Killing…'
      : !hasActivePid
        ? 'Not running'
        : isProtectedPid
          ? 'Protected'
          : 'Force kill';

  const openLabel = isOpening
    ? 'Opening…'
    : actionState?.openStatus === 'opened'
      ? 'Opened'
      : actionState?.openStatus === 'copied'
        ? 'Path copied'
        : 'Open path';

  const handleSearchClick = () => {
    if (!onRequestConfirm) return;
    onRequestConfirm({
      title: `Search online for "${name}"?`,
      description: `This opens a new browser tab searching the exact name on ${engineLabel}.`,
      detailLabel: 'Search URL',
      detailValue: searchUrl,
      confirmLabel: `Search on ${engineLabel}`,
      tone: 'primary',
      confirmHref: searchUrl,
    });
  };

  const handleOpenClick = () => {
    if (!executablePath) return;
    if (useConfirm && onRequestConfirm) {
      onRequestConfirm({
        title: `Open file location for "${name}"?`,
        description:
          'This reveals the executable folder in your file manager without running the file.',
        detailLabel: 'Path',
        detailValue: executablePath,
        confirmLabel: 'Open path',
        tone: 'primary',
        onConfirm: () => onOpenPath(executablePath),
      });
      return;
    }
    onOpenPath(executablePath);
  };

  const handleKillClick = () => {
    if (pid === null || !canKill) return;
    if (useConfirm && onRequestConfirm) {
      onRequestConfirm({
        title: `Force kill "${name}" (PID ${pid})?`,
        description:
          'This forcefully terminates the process right away (taskkill /F on Windows). Any unsaved work in that program will be lost.',
        detailLabel: 'Target process',
        detailValue: executablePath ? `${name} · PID ${pid}\n${executablePath}` : `${name} · PID ${pid}`,
        confirmLabel: 'Force kill',
        tone: 'danger',
        onConfirm: () => onForceKill(pid),
      });
      return;
    }
    onForceKill(pid);
  };

  const handleFlagClick = () => {
    if (!onToggleFlag) return;
    if (useConfirm && onRequestConfirm) {
      onRequestConfirm(
        isFlagged
          ? {
              title: `Remove "${name}" from flagged list?`,
              description:
                flagSource === 'ollama'
                  ? 'This entry was flagged by Ollama. Remove it from your suspicious review list?'
                  : 'This removes your manual flag from the suspicious review list on the Virus detection tab.',
              detailLabel: 'Entry',
              detailValue: pid !== null ? `${name} · PID ${pid}` : name,
              confirmLabel: 'Remove flag',
              tone: 'primary',
              onConfirm: onToggleFlag,
            }
          : {
              title: `Flag "${name}" as suspicious?`,
              description:
                'Adds this entry as a manual pick inside the Virus detection tab so you can inspect, search, or force-kill it alongside AI findings.',
              detailLabel: 'Entry',
              detailValue: executablePath
                ? `${name}${pid !== null ? ` · PID ${pid}` : ''}\n${executablePath}`
                : `${name}${pid !== null ? ` · PID ${pid}` : ''}`,
              confirmLabel: 'Flag as suspicious',
              tone: 'primary',
              onConfirm: onToggleFlag,
            }
      );
      return;
    }
    onToggleFlag();
  };

  return (
    <div className="flex flex-wrap sm:flex-nowrap items-center gap-1.5 shrink-0">
      {showFlagButton && onToggleFlag && (
        <button
          type="button"
          onClick={handleFlagClick}
          aria-pressed={isFlagged}
          aria-label={
            isFlagged ? `Remove flag from ${name}` : `Flag ${name} as suspicious`
          }
          title={
            isFlagged
              ? 'Remove from flagged suspicious list'
              : 'Handpick and add to flagged suspicious list'
          }
          className={`inline-flex items-center justify-center font-medium whitespace-nowrap shrink-0 border transition-colors duration-150 ${baseSize} ${
            isFlagged
              ? 'border-[#3b82f6]/50 bg-[#3b82f6]/15 text-[#93c5fd] hover:bg-[#3b82f6]/25 hover:text-white'
              : 'border-[#2c2c30] bg-[#111113] text-[#e4e4e7] hover:border-amber-400/60 hover:text-amber-300'
          }`}
        >
          <Flag className={`${iconSize} ${isFlagged ? 'fill-current' : ''}`} aria-hidden="true" />
          <span>{isFlagged ? 'Unflag' : 'Flag'}</span>
        </button>
      )}

      {useConfirm ? (
        <button
          type="button"
          onClick={handleSearchClick}
          aria-label={`Search online for ${name} on ${engineLabel}`}
          title={`Search "${name}" on ${engineLabel} (asks for confirmation)`}
          className={`inline-flex items-center justify-center font-medium whitespace-nowrap shrink-0 border border-[#2c2c30] bg-[#111113] text-[#e4e4e7] hover:border-[#3b82f6] hover:text-white transition-colors duration-150 ${baseSize}`}
        >
          <Search className={iconSize} aria-hidden="true" />
          <span>Search online</span>
        </button>
      ) : (
        <a
          href={searchUrl}
          target="_blank"
          rel="noopener noreferrer"
          aria-label={`Search online for ${name} on ${engineLabel}`}
          title={`Search "${name}" on ${engineLabel}`}
          className={`inline-flex items-center justify-center font-medium whitespace-nowrap shrink-0 border border-[#2c2c30] bg-[#111113] text-[#e4e4e7] hover:border-[#3b82f6] hover:text-white transition-colors duration-150 ${baseSize}`}
        >
          <Search className={iconSize} aria-hidden="true" />
          <span>Search online</span>
        </a>
      )}

      <button
        type="button"
        disabled={!canOpen}
        onClick={handleOpenClick}
        aria-label={
          hasPath
            ? `Open file location for ${name}`
            : `File location unavailable for ${name}`
        }
        title={
          hasPath
            ? useConfirm
              ? `Reveal ${executablePath} (asks for confirmation)`
              : `Reveal ${executablePath}`
            : 'Path unavailable — run as Administrator to inspect protected entries'
        }
        className={`inline-flex items-center justify-center font-medium whitespace-nowrap shrink-0 border transition-colors duration-150 ${baseSize} ${
          canOpen
            ? 'border-[#2c2c30] bg-[#111113] text-[#e4e4e7] hover:border-[#52525b] hover:bg-[#1a1a1e] hover:text-white'
            : 'border-[#1d1d20] bg-[#0c0c0e] text-[#63636b] cursor-not-allowed'
        }`}
      >
        {isOpening ? (
          <Loader2 className={`${iconSize} animate-spin`} aria-hidden="true" />
        ) : actionState?.openStatus ? (
          <Check className={`${iconSize} text-emerald-400`} aria-hidden="true" />
        ) : (
          <FolderOpen className={iconSize} aria-hidden="true" />
        )}
        <span>{openLabel}</span>
      </button>

      <button
        type="button"
        disabled={!canKill}
        onClick={handleKillClick}
        aria-label={
          canKill
            ? useConfirm
              ? `Force kill ${name} PID ${pid}`
              : `Force kill ${name} PID ${pid} immediately without confirmation`
            : `${killLabel} for ${name}`
        }
        title={
          canKill
            ? useConfirm
              ? `Forcefully taskkill PID ${pid} (asks for confirmation)`
              : `Forcefully taskkill PID ${pid} immediately (no confirmation dialog)`
            : !hasActivePid
              ? 'This entry has no active process ID'
              : isProtectedPid
                ? 'Protected system or scanner server process'
                : isTerminated
                  ? 'Process already terminated'
                  : 'Terminating process…'
        }
        className={`inline-flex items-center justify-center font-medium whitespace-nowrap shrink-0 border transition-colors duration-150 ${baseSize} ${
          isTerminated
            ? 'border-emerald-500/25 bg-emerald-500/10 text-emerald-400 cursor-default'
            : canKill
              ? 'border-red-500/40 bg-red-500/10 text-red-400 hover:bg-red-600 hover:border-red-600 hover:text-white'
              : 'border-[#1d1d20] bg-[#0c0c0e] text-[#63636b] cursor-not-allowed'
        }`}
      >
        {isKilling ? (
          <Loader2 className={`${iconSize} animate-spin`} aria-hidden="true" />
        ) : isTerminated ? (
          <Check className={iconSize} aria-hidden="true" />
        ) : (
          <OctagonX className={iconSize} aria-hidden="true" />
        )}
        <span>{killLabel}</span>
      </button>
    </div>
  );
});

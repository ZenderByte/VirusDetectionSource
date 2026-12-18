import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Copy,
  ListChecks,
  RefreshCw,
  ScanSearch,
  Settings,
  ShieldAlert,
  Square,
  X,
} from 'lucide-react';
import { useMemo } from 'react';
import { formatBytes } from '../shared/ollamaUtils';
import type {
  AppSettings,
  OllamaModelInfo,
  ProcessEntry,
  ScanFinding,
  SystemSnapshot,
} from '../shared/types';
import type { WindowsToolId } from '../shared/windowsTools';
import { ActionButtons } from './ActionButtons';
import type { RowActionState } from './ActionButtons';
import { BrandIcon } from './BrandIcon';
import { BrandWordmark } from './BrandWordmark';
import type { ConfirmRequest } from './ConfirmDialog';
import { FlaggedList } from './FlaggedList';
import { WindowsToolsSection } from './WindowsToolsSection';
import type { ToolActionState } from './WindowsToolsSection';

export interface ScanProgress {
  completedBatches: number;
  totalBatches: number;
  processedCandidates: number;
  totalCandidates: number;
  totalRawEntries: number;
}

interface ScannerViewProps {
  snapshot: SystemSnapshot | null;
  snapshotLoading: boolean;
  snapshotError: string | null;
  settings: AppSettings;
  isScanning: boolean;
  scanProgress: ScanProgress | null;
  scanError: string | null;
  scanWarnings: string[];
  suggestedModels?: OllamaModelInfo[];
  hasCompletedScan: boolean;
  lastScanAt: string | null;
  lastScanCheckedCount: number;
  lastScanSummary: string | null;
  findings: ScanFinding[];
  actionStates: Record<string, RowActionState>;
  toolStates: Record<string, ToolActionState>;
  elevationNoticeDismissed: boolean;
  isProtectedPid: (pid: number | null) => boolean;
  onDismissElevationNotice: () => void;
  onRefreshSnapshot: () => void;
  onStartScan: () => void;
  onSelectModelAndRetry?: (modelName: string) => void;
  onStopScan: () => void;
  onOpenSettings: () => void;
  onOpenTasklist: () => void;
  onOpenPath: (key: string, executablePath: string) => void;
  onForceKill: (key: string, pid: number) => void;
  onToggleManualFlag: (entry: ProcessEntry) => void;
  onRemoveFinding: (finding: ScanFinding) => void;
  onRequestConfirm: (request: ConfirmRequest) => void;
  onLaunchTool: (toolId: WindowsToolId) => void;
  onCopyText: (value: string, label: string) => void;
}

function formatClock(iso: string | null): string {
  if (!iso) return '—';
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return '—';
  return date.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
}

export function ScannerView({
  snapshot,
  snapshotLoading,
  snapshotError,
  settings,
  isScanning,
  scanProgress,
  scanError,
  scanWarnings,
  suggestedModels,
  hasCompletedScan,
  lastScanAt,
  lastScanCheckedCount,
  lastScanSummary,
  findings,
  actionStates,
  toolStates,
  elevationNoticeDismissed,
  isProtectedPid,
  onDismissElevationNotice,
  onRefreshSnapshot,
  onStartScan,
  onSelectModelAndRetry,
  onStopScan,
  onOpenSettings,
  onOpenTasklist,
  onOpenPath,
  onForceKill,
  onToggleManualFlag,
  onRemoveFinding,
  onRequestConfirm,
  onLaunchTool,
  onCopyText,
}: ScannerViewProps) {
  const processCount = snapshot?.processes.length ?? 0;
  const serviceCount = snapshot?.services.length ?? 0;
  const runningServiceCount =
    snapshot?.services.filter((s) => s.status.toLowerCase() === 'running').length ?? 0;
  const previewProcesses = snapshot?.processes.slice(0, 8) ?? [];
  const findingBySourceId = useMemo(() => {
    const map = new Map<string, ScanFinding>();
    for (const f of findings) {
      if (f.sourceId && !map.has(f.sourceId)) {
        map.set(f.sourceId, f);
      }
    }
    return map;
  }, [findings]);

  const compactHero = isScanning || hasCompletedScan || findings.length > 0 || Boolean(scanError);
  const progressPct =
    scanProgress && scanProgress.totalBatches > 0
      ? Math.round((scanProgress.completedBatches / scanProgress.totalBatches) * 100)
      : 0;

  return (
    <div className="space-y-8">
      {/* Centerpiece matching ZENDERBYTE reference; collapses to compact header when scanning or showing results */}
      {compactHero ? (
        <section
          aria-label="ZENDERBYTE Virus Detection scanner controls"
          className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 pt-1 pb-2"
        >
          <div className="flex items-center gap-3.5 min-w-0">
            <BrandIcon className="w-11 h-11 shrink-0" />
            <div className="min-w-0">
              <h1 className="leading-none">
                <span
                  aria-label="ZENDERBYTE Virus Detection"
                  className="inline-flex flex-col sm:flex-row items-start sm:items-baseline gap-0.5 sm:gap-0 font-display font-black italic tracking-[-0.03em] text-xl sm:text-[1.6rem] leading-none whitespace-nowrap select-none"
                >
                  <span aria-hidden="true" className="inline-flex items-baseline">
                    <span className="text-[#f3f4f6]">ZENDER</span>
                    <span className="text-[#3b82f6]">BYTE</span>
                  </span>
                  <span
                    aria-hidden="true"
                    className="sm:ml-[0.3em] text-[0.58em] sm:text-[0.56em] font-extrabold tracking-[-0.01em] text-[#a1a1aa]"
                  >
                    Virus Detection
                  </span>
                </span>
              </h1>
              <p className="mt-1 text-xs text-[#85858f]">Process and service auditor</p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2.5 shrink-0">
            {isScanning ? (
              <button
                key="stop-scan"
                type="button"
                onClick={onStopScan}
                className="h-10 px-5 inline-flex items-center gap-2 rounded-lg text-sm font-semibold whitespace-nowrap shrink-0 border border-red-500/45 bg-red-500/15 text-red-300 hover:bg-red-600 hover:border-red-600 hover:text-white transition-colors duration-150"
              >
                <Square className="w-3.5 h-3.5 fill-current shrink-0" aria-hidden="true" />
                <span>Stop scan</span>
              </button>
            ) : (
              <button
                key="start-scan"
                type="button"
                onClick={onStartScan}
                disabled={snapshotLoading && !snapshot}
                className="h-10 px-5 inline-flex items-center gap-2 rounded-lg text-sm font-semibold whitespace-nowrap shrink-0 bg-[#3b82f6] text-white hover:bg-[#2563eb] disabled:opacity-50 disabled:cursor-not-allowed transition-colors duration-150"
              >
                <ScanSearch className="w-4 h-4 shrink-0" aria-hidden="true" />
                <span>Scan with Ollama</span>
              </button>
            )}

            <button
              type="button"
              onClick={onOpenTasklist}
              className="h-10 px-3.5 inline-flex items-center gap-2 rounded-lg text-sm font-medium whitespace-nowrap shrink-0 border border-[#2c2c30] bg-[#0a0a0b] text-[#e4e4e7] hover:border-[#52525b] hover:bg-[#141416] hover:text-white transition-colors duration-150"
            >
              <ListChecks className="w-4 h-4 shrink-0" aria-hidden="true" />
              <span>Entire tasklist</span>
            </button>

            <button
              type="button"
              onClick={onOpenSettings}
              className="h-10 px-3.5 inline-flex items-center gap-2 rounded-lg text-sm font-medium whitespace-nowrap shrink-0 border border-[#2c2c30] bg-transparent text-[#a1a1aa] hover:border-[#3f3f46] hover:text-[#f3f4f6] transition-colors duration-150"
            >
              <Settings className="w-4 h-4 shrink-0" aria-hidden="true" />
              <span>Model settings</span>
            </button>
          </div>
        </section>
      ) : (
        <section
          aria-label="ZENDERBYTE Virus Detection scanner overview"
          className="flex flex-col items-center text-center pt-5 pb-2 sm:pt-7 sm:pb-2"
        >
          <BrandIcon className="w-16 h-16 sm:w-[70px] sm:h-[70px]" />

          <h1 className="mt-4">
            <BrandWordmark size="lg" />
          </h1>

          <p className="mt-2 text-[11px] sm:text-xs font-medium tracking-[0.28em] uppercase text-[#85858f]">
            PROCESS &amp; SERVICE AUDITOR
          </p>

          <p className="mt-3 max-w-lg text-sm sm:text-[15px] leading-relaxed text-[#a1a1aa] text-balance">
            Inspect every active process and service with your Ollama model. Search flagged names
            online, open their path, or force-kill immediately.
          </p>

          <div className="mt-5 flex flex-wrap items-center justify-center gap-2.5 sm:gap-3">
            <button
              type="button"
              onClick={onStartScan}
              disabled={snapshotLoading && !snapshot}
              className="h-11 px-6 inline-flex items-center gap-2 rounded-lg text-sm font-semibold whitespace-nowrap shrink-0 bg-[#3b82f6] text-white hover:bg-[#2563eb] disabled:opacity-50 disabled:cursor-not-allowed transition-colors duration-150"
            >
              <ScanSearch className="w-4 h-4 shrink-0" aria-hidden="true" />
              <span>Scan with Ollama</span>
            </button>

            <button
              type="button"
              onClick={onOpenTasklist}
              className="h-11 px-4 inline-flex items-center gap-2 rounded-lg text-sm font-medium whitespace-nowrap shrink-0 border border-[#2c2c30] bg-[#0a0a0b] text-[#e4e4e7] hover:border-[#52525b] hover:bg-[#141416] hover:text-white transition-colors duration-150"
            >
              <ListChecks className="w-4 h-4 shrink-0" aria-hidden="true" />
              <span>Browse entire tasklist</span>
            </button>

            <button
              type="button"
              onClick={onOpenSettings}
              className="h-11 px-4 inline-flex items-center gap-2 rounded-lg text-sm font-medium whitespace-nowrap shrink-0 border border-[#2c2c30] bg-transparent text-[#a1a1aa] hover:border-[#3f3f46] hover:text-[#f3f4f6] transition-colors duration-150"
            >
              <Settings className="w-4 h-4 shrink-0" aria-hidden="true" />
              <span>Model settings</span>
            </button>
          </div>
        </section>
      )}

      {/* Single flat hairline-divided summary strip with exact 2x2 mobile & 4x1 desktop borders */}
      <section
        aria-label="Live host summary"
        className="grid grid-cols-2 lg:grid-cols-4 border-y border-[#222225]"
      >
        <div className="py-3.5 sm:py-4 px-3 sm:px-5 border-r border-[#222225]">
          <div className="text-xs text-[#85858f]">Active processes</div>
          <div
            data-testid="metric-process-count"
            className="mt-1 text-xl font-semibold font-mono tabular-nums text-[#f3f4f6]"
          >
            {snapshotLoading && !snapshot ? '…' : processCount}
          </div>
          <div className="mt-0.5 text-xs text-[#85858f] font-mono tabular-nums">
            {snapshot ? `Captured ${formatClock(snapshot.capturedAt)}` : 'Reading host…'}
          </div>
        </div>

        <div className="py-3.5 sm:py-4 px-3 sm:px-5 lg:border-r border-[#222225]">
          <div className="text-xs text-[#85858f]">Services detected</div>
          <div
            data-testid="metric-service-count"
            className="mt-1 text-xl font-semibold font-mono tabular-nums text-[#f3f4f6]"
          >
            {snapshotLoading && !snapshot ? '…' : serviceCount}
          </div>
          <div className="mt-0.5 text-xs text-[#85858f]">
            {serviceCount > 0 ? (
              <span className="font-mono tabular-nums">{runningServiceCount} running</span>
            ) : (
              'None reported by host'
            )}
          </div>
        </div>

        <div className="py-3.5 sm:py-4 px-3 sm:px-5 border-t border-r lg:border-t-0 border-[#222225] min-w-0">
          <div className="text-xs text-[#85858f]">Ollama model</div>
          <div
            data-testid="metric-model-name"
            className="mt-1 text-base sm:text-lg font-semibold font-mono text-[#f3f4f6] truncate"
            title={settings.model}
          >
            {settings.model || 'Not configured'}
          </div>
          <div className="mt-0.5 text-xs text-[#85858f] font-mono truncate" title={settings.ollamaUrl}>
            {settings.ollamaUrl}
          </div>
        </div>

        <div className="py-3.5 sm:py-4 px-3 sm:px-5 border-t lg:border-t-0 border-[#222225] min-w-0">
          <div className="text-xs text-[#85858f]">Host and privilege</div>
          <div className="mt-1 text-base sm:text-lg font-semibold text-[#f3f4f6]">
            {snapshot ? snapshot.platformLabel : 'Detecting…'}
          </div>
          <div
            className={`mt-0.5 text-xs ${
              snapshot?.isElevated ? 'text-emerald-400' : 'text-amber-400'
            }`}
          >
            {snapshot
              ? snapshot.isElevated
                ? 'Administrator privileges active'
                : 'Standard user (not elevated)'
              : 'Checking access…'}
          </div>
        </div>
      </section>

      {/* Subtle elevation notice when running without admin privileges */}
      {snapshot && !snapshot.isElevated && !elevationNoticeDismissed && (
        <div
          role="note"
          className="rounded-xl border border-[#2a2a2e] bg-[#0a0a0b] px-4 py-3 flex flex-col sm:flex-row sm:items-center justify-between gap-3"
        >
          <div className="flex items-start sm:items-center gap-2.5 text-xs sm:text-sm text-[#d4d4d8]">
            <ShieldAlert className="w-4 h-4 text-amber-400 shrink-0 mt-0.5 sm:mt-0" aria-hidden="true" />
            <span>
              {snapshot.platform === 'win32'
                ? 'Not running as Administrator. Some protected paths and force-kill actions require launching run-as-admin.bat from the project folder.'
                : `Inspecting this ${snapshot.platformLabel} host (${snapshot.hostname}) as a standard user. On Windows, run run-as-admin.bat to inspect and taskkill protected system processes.`}
            </span>
          </div>
          <div className="flex items-center gap-2 shrink-0 self-end sm:self-center">
            <button
              type="button"
              onClick={() =>
                onCopyText(
                  'powershell -Command "Start-Process cmd -Verb RunAs -ArgumentList \'/k npm run dev\'"',
                  'Windows admin command copied'
                )
              }
              className="h-8 px-2.5 inline-flex items-center gap-1.5 rounded-md border border-[#2c2c30] bg-[#141416] text-xs font-medium text-[#e4e4e7] hover:border-[#3b82f6] whitespace-nowrap shrink-0 transition-colors"
            >
              <Copy className="w-3 h-3" aria-hidden="true" />
              <span>Copy admin launch</span>
            </button>
            <button
              type="button"
              onClick={onDismissElevationNotice}
              aria-label="Dismiss privilege notice"
              className="h-8 w-8 inline-flex items-center justify-center rounded-md text-[#85858f] hover:text-[#f3f4f6] hover:bg-[#1a1a1e] shrink-0"
            >
              <X className="w-3.5 h-3.5" aria-hidden="true" />
            </button>
          </div>
        </div>
      )}

      {/* Snapshot error state */}
      {snapshotError && (
        <div
          role="alert"
          className="rounded-xl border border-red-500/35 bg-[#0a0a0b] p-5 flex flex-col sm:flex-row sm:items-center justify-between gap-4"
        >
          <div className="flex items-start gap-3">
            <AlertTriangle className="w-5 h-5 text-red-400 shrink-0 mt-0.5" aria-hidden="true" />
            <div>
              <h2 className="text-sm font-semibold text-[#f3f4f6]">Could not read tasklist</h2>
              <p className="text-sm text-[#a1a1aa] mt-1">{snapshotError}</p>
            </div>
          </div>
          <button
            type="button"
            onClick={onRefreshSnapshot}
            className="h-9 px-4 rounded-lg border border-[#38383a] bg-[#141416] text-xs font-medium text-[#f3f4f6] hover:border-[#3b82f6] whitespace-nowrap shrink-0"
          >
            Try again
          </button>
        </div>
      )}

      {/* Active scan progress */}
      {isScanning && scanProgress && (
        <section
          aria-live="polite"
          aria-label="Scan progress"
          className="rounded-xl border border-[#2c2c30] bg-[#0a0a0b] p-5 space-y-3"
        >
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-sm">
            <div className="font-medium text-[#f3f4f6]">
              Analyzing batch{' '}
              <span className="font-mono tabular-nums">
                {Math.min(scanProgress.completedBatches + 1, scanProgress.totalBatches)}
              </span>{' '}
              of{' '}
              <span className="font-mono tabular-nums">{scanProgress.totalBatches}</span> with{' '}
              <span className="font-mono text-[#60a5fa]">{settings.model}</span>
            </div>
            <div className="text-xs font-mono tabular-nums text-[#a1a1aa]">
              {scanProgress.processedCandidates} / {scanProgress.totalCandidates} unique groups (
              {scanProgress.totalRawEntries} total entries) · {progressPct}%
            </div>
          </div>

          <progress
            value={scanProgress.completedBatches}
            max={Math.max(1, scanProgress.totalBatches)}
            aria-label="Ollama batch scan progress"
            className="block w-full h-1.5 overflow-hidden rounded-full bg-[#18181b] [&::-webkit-progress-bar]:bg-[#18181b] [&::-webkit-progress-value]:bg-[#3b82f6] [&::-webkit-progress-value]:transition-all [&::-webkit-progress-value]:duration-200 [&::-moz-progress-bar]:bg-[#3b82f6]"
          />

          <p className="text-xs text-[#85858f]">
            Flagged entries appear below as each batch finishes. Local models typically take a few
            seconds per batch.
          </p>
        </section>
      )}

      {/* Ollama scan error */}
      {scanError && (
        <section
          role="alert"
          data-testid="scan-error"
          className="rounded-xl border border-red-500/40 bg-[#0a0a0b] p-5 flex flex-col sm:flex-row sm:items-start justify-between gap-4"
        >
          <div className="flex items-start gap-3 min-w-0">
            <AlertTriangle className="w-5 h-5 text-red-400 shrink-0 mt-0.5" aria-hidden="true" />
            <div className="min-w-0">
              <h2 className="text-sm font-semibold text-[#f3f4f6]">Ollama scan failed</h2>
              <p className="text-sm text-[#d4d4d8] mt-1 leading-relaxed">{scanError}</p>
              {suggestedModels && suggestedModels.length > 0 && onSelectModelAndRetry && (
                <div className="mt-3 space-y-1.5" data-testid="suggested-models">
                  <p className="text-xs text-[#a1a1aa]">
                    Installed models detected on this Ollama server:
                  </p>
                  <div className="flex flex-wrap items-center gap-2">
                    {suggestedModels.map((m) => (
                      <button
                        key={m.name}
                        type="button"
                        onClick={() => onSelectModelAndRetry(m.name)}
                        className="h-8 px-2.5 rounded-md border border-[#2c2c30] bg-[#141416] font-mono text-xs text-[#e4e4e7] hover:border-[#3b82f6] hover:text-white transition-colors"
                      >
                        Use {m.name} &amp; retry
                      </button>
                    ))}
                  </div>
                </div>
              )}
            </div>
          </div>
          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={onOpenSettings}
              className="h-9 px-3.5 rounded-lg border border-[#38383a] bg-[#141416] text-xs font-medium text-[#f3f4f6] hover:border-[#3b82f6] whitespace-nowrap shrink-0 transition-colors"
            >
              Open settings
            </button>
            <button
              type="button"
              onClick={onStartScan}
              className="h-9 px-3.5 rounded-lg bg-[#3b82f6] text-xs font-semibold text-white hover:bg-[#2563eb] whitespace-nowrap shrink-0 transition-colors"
            >
              Retry scan
            </button>
          </div>
        </section>
      )}

      {/* Parse warnings if a batch produced non-JSON */}
      {scanWarnings.length > 0 && (
        <div
          role="status"
          className="rounded-xl border border-amber-500/30 bg-[#0a0a0b] px-4 py-3 text-xs text-amber-300 space-y-1"
        >
          {scanWarnings.map((warn, idx) => (
            <p key={idx}>{warn}</p>
          ))}
        </div>
      )}

      {/* Flagged results */}
      {findings.length > 0 && (
        <FlaggedList
          findings={findings}
          searchEngine={settings.searchEngine}
          actionStates={actionStates}
          isProtectedPid={isProtectedPid}
          onOpenPath={onOpenPath}
          onForceKill={onForceKill}
          onRemoveFinding={onRemoveFinding}
          onRequestConfirm={onRequestConfirm}
          onCopyText={onCopyText}
          onOpenTasklist={onOpenTasklist}
          heading="Suspicious apps and services"
          subtitle={
            hasCompletedScan
              ? `Reviewed ${lastScanCheckedCount} entries with ${settings.model} at ${formatClock(lastScanAt)}. AI-flagged entries force-kill immediately without confirmation; manual picks confirm first.`
              : isScanning
                ? 'Streaming results from completed Ollama batches…'
                : 'Manually handpicked entries from the full tasklist. Every action on a manual pick asks for confirmation first.'
          }
        />
      )}

      {/* Clean scan result */}
      {!isScanning && hasCompletedScan && findings.length === 0 && !scanError && (
        <section
          data-testid="scan-clean"
          className="rounded-xl border border-[#222225] bg-[#0a0a0b] px-6 py-10 flex flex-col items-center text-center"
        >
          <CheckCircle2 className="w-8 h-8 text-emerald-400" aria-hidden="true" />
          <h2 className="mt-3 text-base font-semibold text-[#f3f4f6]">
            No suspicious entries flagged
          </h2>
          <p className="mt-1.5 text-sm text-[#a1a1aa] max-w-lg">
            Checked <span className="font-mono tabular-nums text-[#f3f4f6]">{lastScanCheckedCount}</span>{' '}
            processes and services using <span className="font-mono text-[#f3f4f6]">{settings.model}</span>{' '}
            at {formatClock(lastScanAt)}.
            {lastScanSummary ? ` ${lastScanSummary}` : ''}
          </p>
          <div className="mt-5 flex flex-wrap items-center justify-center gap-3">
            <button
              type="button"
              onClick={onOpenTasklist}
              className="h-9 px-4 inline-flex items-center gap-1.5 rounded-lg border border-[#38383a] bg-[#141416] text-xs font-medium text-[#f3f4f6] hover:border-[#3b82f6] whitespace-nowrap shrink-0"
            >
              <span>Inspect full tasklist</span>
              <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
            </button>
            <button
              type="button"
              onClick={onStartScan}
              className="h-9 px-4 rounded-lg text-xs font-medium text-[#a1a1aa] hover:text-[#f3f4f6] whitespace-nowrap shrink-0"
            >
              Scan again
            </button>
          </div>
        </section>
      )}

      {/* Live tasklist preview prior to first scan */}
      {!isScanning && !hasCompletedScan && findings.length === 0 && !snapshotError && (
        <section aria-labelledby="preview-heading">
          <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-2 mb-3.5">
            <div>
              <h2 id="preview-heading" className="text-base font-semibold text-[#f3f4f6]">
                Captured snapshot preview
              </h2>
              <p className="text-xs sm:text-sm text-[#a1a1aa] mt-0.5">
                Showing the top active processes by memory. Every captured process and service will
                be sent to Ollama when you run a scan.
              </p>
            </div>
            <div className="flex items-center gap-3 shrink-0 self-start sm:self-auto">
              <button
                type="button"
                onClick={onRefreshSnapshot}
                disabled={snapshotLoading || isScanning}
                className="h-8 px-2.5 inline-flex items-center gap-1.5 rounded-md border border-[#2c2c30] bg-[#0a0a0b] text-xs font-medium text-[#d4d4d8] hover:border-[#3b82f6] disabled:opacity-50 whitespace-nowrap shrink-0 transition-colors"
              >
                <RefreshCw
                  className={`w-3.5 h-3.5 ${snapshotLoading ? 'animate-spin' : ''}`}
                  aria-hidden="true"
                />
                <span>Refresh</span>
              </button>
              <button
                type="button"
                onClick={onOpenTasklist}
                className="inline-flex items-center gap-1.5 text-sm font-medium text-[#60a5fa] hover:text-[#93c5fd] whitespace-nowrap shrink-0"
              >
                <span>
                  Open entire list ({processCount + serviceCount})
                </span>
                <ArrowRight className="w-4 h-4" aria-hidden="true" />
              </button>
            </div>
          </div>

          <div className="rounded-xl border border-[#222225] bg-[#0a0a0b] overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-[#222225] text-xs font-medium text-[#85858f]">
                  <th scope="col" className="py-3 px-4">
                    Process
                  </th>
                  <th scope="col" className="py-3 px-3 text-right">
                    PID
                  </th>
                  <th scope="col" className="py-3 px-3 hidden sm:table-cell">
                    User
                  </th>
                  <th scope="col" className="py-3 px-3 hidden xl:table-cell">
                    Whereabouts
                  </th>
                  <th scope="col" className="py-3 px-3 text-right hidden md:table-cell">
                    Memory
                  </th>
                  <th scope="col" className="py-3 px-4 text-right">
                    Actions
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1a1a1e] text-sm">
                {snapshotLoading && previewProcesses.length === 0
                  ? Array.from({ length: 6 }).map((_, idx) => (
                      <tr key={idx}>
                        <td className="py-3.5 px-4">
                          <div className="h-4 w-36 rounded bg-[#18181b] animate-pulse" />
                        </td>
                        <td className="py-3.5 px-3">
                          <div className="h-4 w-12 ml-auto rounded bg-[#18181b] animate-pulse" />
                        </td>
                        <td className="py-3.5 px-3 hidden sm:table-cell">
                          <div className="h-4 w-20 rounded bg-[#18181b] animate-pulse" />
                        </td>
                        <td className="py-3.5 px-3 hidden xl:table-cell">
                          <div className="h-4 w-56 rounded bg-[#18181b] animate-pulse" />
                        </td>
                        <td className="py-3.5 px-3 hidden md:table-cell">
                          <div className="h-4 w-16 ml-auto rounded bg-[#18181b] animate-pulse" />
                        </td>
                        <td className="py-3.5 px-4">
                          <div className="h-8 w-56 ml-auto rounded bg-[#18181b] animate-pulse" />
                        </td>
                      </tr>
                    ))
                  : previewProcesses.map((proc) => {
                      const rowKey = `pid:${proc.pid}`;
                      const actionState = actionStates[rowKey];
                      const matchedFinding = findingBySourceId.get(proc.id);
                      return (
                        <tr
                          key={proc.id}
                          className="hover:bg-[#101013] transition-colors duration-150"
                        >
                          <td className="py-3 px-4 max-w-[215px]">
                            <div className="font-medium text-[#f3f4f6] truncate" title={proc.name}>
                              {proc.name}
                            </div>
                            {actionState?.message && (
                              <div
                                className={`text-xs mt-0.5 truncate ${
                                  actionState.tone === 'error'
                                    ? 'text-red-400'
                                    : actionState.tone === 'success'
                                      ? 'text-emerald-400'
                                      : 'text-[#93c5fd]'
                                }`}
                                title={actionState.message}
                              >
                                {actionState.message}
                              </div>
                            )}
                          </td>
                          <td className="py-3 px-3 text-right font-mono text-xs tabular-nums text-[#a1a1aa]">
                            {proc.pid}
                          </td>
                          <td className="py-3 px-3 text-xs text-[#a1a1aa] hidden sm:table-cell max-w-[115px] truncate">
                            {proc.user ?? '—'}
                          </td>
                          <td className="py-3 px-3 font-mono text-xs text-[#85858f] hidden xl:table-cell max-w-[280px]">
                            {proc.executablePath ? (
                              <span className="block truncate" title={proc.executablePath}>
                                {proc.executablePath}
                              </span>
                            ) : (
                              <span className="text-[#63636b]">Unavailable</span>
                            )}
                          </td>
                          <td className="py-3 px-3 text-right font-mono text-xs tabular-nums text-[#a1a1aa] hidden md:table-cell whitespace-nowrap">
                            {formatBytes(proc.memoryBytes)}
                          </td>
                          <td className="py-3 px-4">
                            <div className="flex justify-end">
                              <ActionButtons
                                name={proc.name}
                                pid={proc.pid}
                                executablePath={proc.executablePath}
                                searchEngine={settings.searchEngine}
                                isProtectedPid={isProtectedPid(proc.pid)}
                                actionState={actionState}
                                compact
                                requireConfirmation
                                onRequestConfirm={onRequestConfirm}
                                showFlagButton
                                isFlagged={Boolean(matchedFinding)}
                                flagSource={matchedFinding?.source}
                                onToggleFlag={() => onToggleManualFlag(proc)}
                                onOpenPath={(p) => onOpenPath(rowKey, p)}
                                onForceKill={(pid) => onForceKill(rowKey, pid)}
                              />
                            </div>
                          </td>
                        </tr>
                      );
                    })}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {/* Built-in Windows security and system disk scan tools */}
      <WindowsToolsSection
        platform={snapshot?.platform}
        isElevated={snapshot?.isElevated}
        toolStates={toolStates}
        onLaunchTool={onLaunchTool}
        onCopyText={onCopyText}
      />
    </div>
  );
}

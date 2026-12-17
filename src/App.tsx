import { X } from 'lucide-react';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import type { RowActionState } from './components/ActionButtons';
import { ConfirmDialog } from './components/ConfirmDialog';
import type { ConfirmRequest } from './components/ConfirmDialog';
import { DiskCleanupView } from './components/DiskCleanupView';
import { ScannerView } from './components/ScannerView';
import type { ScanProgress } from './components/ScannerView';
import { SettingsView } from './components/SettingsView';
import { TasklistView } from './components/TasklistView';
import { TopBar } from './components/TopBar';
import type { ActiveTab } from './components/TopBar';
import type { ToolActionState } from './components/WindowsToolsSection';
import {
  fetchSystemSnapshot,
  requestForceKill,
  requestLaunchTool,
  requestOpenPath,
  runOllamaBatch,
} from './lib/api';
import { loadSettings, saveSettings } from './lib/storage';
import {
  buildOllamaMessages,
  chunkArray,
  createManualFinding,
  mergeFindings,
  normalizeBaseUrl,
  parseOllamaScanResponse,
  prepareScanCandidates,
  validateSettings,
} from './shared/ollamaUtils';
import type {
  AppSettings,
  ProcessEntry,
  ScanFinding,
  ServiceEntry,
  SystemSnapshot,
} from './shared/types';
import type { WindowsToolId } from './shared/windowsTools';

export default function App() {
  const [activeTab, setActiveTab] = useState<ActiveTab>('virus');
  const [settings, setSettings] = useState<AppSettings>(() => loadSettings());

  const [snapshot, setSnapshot] = useState<SystemSnapshot | null>(null);
  const [snapshotLoading, setSnapshotLoading] = useState(true);
  const [snapshotError, setSnapshotError] = useState<string | null>(null);
  const [elevationNoticeDismissed, setElevationNoticeDismissed] = useState(false);

  const [isScanning, setIsScanning] = useState(false);
  const [scanProgress, setScanProgress] = useState<ScanProgress | null>(null);
  const [scanError, setScanError] = useState<string | null>(null);
  const [scanWarnings, setScanWarnings] = useState<string[]>([]);
  const [hasCompletedScan, setHasCompletedScan] = useState(false);
  const [lastScanAt, setLastScanAt] = useState<string | null>(null);
  const [lastScanCheckedCount, setLastScanCheckedCount] = useState(0);
  const [lastScanSummary, setLastScanSummary] = useState<string | null>(null);
  const [findings, setFindings] = useState<ScanFinding[]>([]);

  const [actionStates, setActionStates] = useState<Record<string, RowActionState>>({});
  const [toolStates, setToolStates] = useState<Record<string, ToolActionState>>({});
  const [confirmRequest, setConfirmRequest] = useState<ConfirmRequest | null>(null);
  const [toast, setToast] = useState<{ text: string; tone: 'info' | 'success' | 'error' } | null>(
    null
  );

  const scanAbortRef = useRef<AbortController | null>(null);
  const toastTimerRef = useRef<number | null>(null);

  const showToast = useCallback(
    (text: string, tone: 'info' | 'success' | 'error' = 'info') => {
      setToast({ text, tone });
      if (toastTimerRef.current !== null) {
        window.clearTimeout(toastTimerRef.current);
      }
      toastTimerRef.current = window.setTimeout(() => {
        setToast(null);
      }, 3600);
    },
    []
  );

  const refreshSnapshot = useCallback(async (): Promise<SystemSnapshot | null> => {
    setSnapshotLoading(true);
    setSnapshotError(null);
    try {
      const data = await fetchSystemSnapshot();
      setSnapshot(data);
      return data;
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Could not inspect the host tasklist.';
      setSnapshotError(msg);
      return null;
    } finally {
      setSnapshotLoading(false);
    }
  }, []);

  useEffect(() => {
    void refreshSnapshot();
    return () => {
      scanAbortRef.current?.abort();
      if (toastTimerRef.current !== null) {
        window.clearTimeout(toastTimerRef.current);
      }
    };
  }, [refreshSnapshot]);

  const handleSaveSettings = useCallback(
    (next: AppSettings) => {
      setSettings(next);
      saveSettings(next);
      showToast(`Saved settings · model ${next.model}`, 'success');
    },
    [showToast]
  );

  const copyText = useCallback(
    (value: string, label: string) => {
      if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
        navigator.clipboard
          .writeText(value)
          .then(() => showToast(label, 'success'))
          .catch(() => showToast(`${label}: ${value}`, 'info'));
      } else {
        showToast(value, 'info');
      }
    },
    [showToast]
  );

  const isProtectedPid = useCallback(
    (pid: number | null): boolean => {
      if (pid === null || pid <= 1) return true;
      if (!snapshot) return false;
      if (snapshot.platform === 'win32' && pid === 4) return true;
      if (pid === snapshot.serverPid || (snapshot.serverParentPid > 1 && pid === snapshot.serverParentPid)) {
        return true;
      }
      return false;
    },
    [snapshot]
  );

  const handleSelectTab = useCallback((tab: ActiveTab) => {
    setActiveTab(tab);
    window.scrollTo({ top: 0, behavior: 'instant' as ScrollBehavior });
  }, []);

  const updateRowState = useCallback((key: string, patch: Partial<RowActionState>) => {
    setActionStates((prev) => ({
      ...prev,
      [key]: { ...(prev[key] ?? {}), ...patch },
    }));
  }, []);

  const handleOpenPath = useCallback(
    async (key: string, executablePath: string) => {
      updateRowState(key, { opening: true, openStatus: null, message: null });
      const result = await requestOpenPath(executablePath);
      if (result.ok && result.opened) {
        updateRowState(key, {
          opening: false,
          openStatus: 'opened',
          message: result.message,
          tone: 'success',
        });
        showToast(result.message, 'success');
      } else if (result.ok && result.headless) {
        if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
          navigator.clipboard.writeText(result.directory).catch(() => {});
        }
        updateRowState(key, {
          opening: false,
          openStatus: 'copied',
          message: `Headless host — folder path: ${result.directory}`,
          tone: 'info',
        });
        showToast(`Folder path copied: ${result.directory}`, 'info');
      } else {
        updateRowState(key, {
          opening: false,
          openStatus: null,
          message: result.message,
          tone: 'error',
        });
        showToast(result.message, 'error');
      }
    },
    [showToast, updateRowState]
  );

  const handleForceKill = useCallback(
    async (key: string, pid: number) => {
      // Executes immediately without a confirmation dialog as requested.
      updateRowState(key, { killing: true, message: null });
      const result = await requestForceKill(pid);
      if (result.ok) {
        updateRowState(key, {
          killing: false,
          terminated: true,
          message: result.message,
          tone: 'success',
        });
        setSnapshot((prev) => {
          if (!prev) return prev;
          return {
            ...prev,
            processes: prev.processes.filter((p) => p.pid !== pid),
            services: prev.services.map((s) =>
              s.pid === pid ? { ...s, pid: null, status: 'Stopped' } : s
            ),
          };
        });
        showToast(result.message, 'success');
      } else {
        updateRowState(key, {
          killing: false,
          terminated: false,
          message: result.message,
          tone: 'error',
        });
        showToast(result.message, 'error');
      }
    },
    [showToast, updateRowState]
  );

  const handleToggleManualFlag = useCallback(
    (entry: ProcessEntry | ServiceEntry) => {
      const matchesEntry = (f: ScanFinding) =>
        f.sourceId === entry.id ||
        (entry.pid !== null && f.pid === entry.pid && f.kind === entry.kind);
      if (findings.some(matchesEntry)) {
        setFindings((prev) => prev.filter((f) => !matchesEntry(f)));
        showToast(`Removed "${entry.name}" from flagged list.`, 'info');
        return;
      }
      const manual = createManualFinding(entry);
      setFindings((prev) => mergeFindings(prev, [manual]));
      showToast(`Flagged "${entry.name}" as a manual pick.`, 'success');
    },
    [findings, showToast]
  );

  const handleRemoveFinding = useCallback(
    (finding: ScanFinding) => {
      setFindings((prev) => prev.filter((f) => f.id !== finding.id));
      showToast(`Removed "${finding.name}" from flagged list.`, 'info');
    },
    [showToast]
  );

  const handleLaunchTool = useCallback(
    async (toolId: WindowsToolId) => {
      setToolStates((prev) => ({
        ...prev,
        [toolId]: { launching: true, message: null },
      }));
      const result = await requestLaunchTool(toolId);
      if (result.ok && result.launched) {
        setToolStates((prev) => ({
          ...prev,
          [toolId]: { launching: false, message: result.message, tone: 'success' },
        }));
        showToast(result.message, 'success');
      } else if (result.ok && result.unsupportedOs) {
        if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function' && result.command) {
          navigator.clipboard.writeText(result.command).catch(() => {});
        }
        setToolStates((prev) => ({
          ...prev,
          [toolId]: { launching: false, message: result.message, tone: 'info' },
        }));
        showToast(`Windows-only · copied ${result.command}`, 'info');
      } else {
        setToolStates((prev) => ({
          ...prev,
          [toolId]: { launching: false, message: result.message, tone: 'error' },
        }));
        showToast(result.message, 'error');
      }
    },
    [showToast]
  );

  const handleStopScan = useCallback(() => {
    scanAbortRef.current?.abort();
    scanAbortRef.current = null;
    setIsScanning(false);
    setScanProgress(null);
    showToast('Scan stopped.', 'info');
  }, [showToast]);

  const handleStartScan = useCallback(async () => {
    const validation = validateSettings(settings);
    if (validation.ollamaUrl || validation.model) {
      setActiveTab('settings');
      showToast(validation.ollamaUrl ?? validation.model ?? 'Check Ollama settings.', 'error');
      return;
    }

    scanAbortRef.current?.abort();
    const controller = new AbortController();
    scanAbortRef.current = controller;

    if (activeTab !== 'virus') {
      handleSelectTab('virus');
    }

    const preservedManual = findings.filter((f) => f.source === 'manual');
    setScanError(null);
    setScanWarnings([]);
    setFindings(preservedManual);
    setHasCompletedScan(false);
    setLastScanSummary(null);
    setIsScanning(true);

    const liveSnapshot = (await refreshSnapshot()) ?? snapshot;
    if (controller.signal.aborted) return;

    if (!liveSnapshot) {
      setIsScanning(false);
      setScanError('Cannot start an Ollama scan because the tasklist could not be loaded.');
      return;
    }

    const candidates = prepareScanCandidates(
      liveSnapshot.processes,
      liveSnapshot.services,
      settings.includeStoppedServices
    );
    const totalRawEntries = candidates.reduce((acc, c) => acc + c.sourceIds.length, 0);

    if (candidates.length === 0) {
      setIsScanning(false);
      setHasCompletedScan(true);
      setLastScanCheckedCount(0);
      setLastScanAt(new Date().toISOString());
      return;
    }

    const batches = chunkArray(candidates, settings.batchSize);
    setScanProgress({
      completedBatches: 0,
      totalBatches: batches.length,
      processedCandidates: 0,
      totalCandidates: candidates.length,
      totalRawEntries,
    });

    const baseUrl = normalizeBaseUrl(settings.ollamaUrl);
    const model = settings.model.trim();
    let accumulatedFindings: ScanFinding[] = [...preservedManual];
    const warnings: string[] = [];
    const summaries: string[] = [];
    let processedCandidates = 0;

    try {
      for (let i = 0; i < batches.length; i++) {
        if (controller.signal.aborted) return;
        const batch = batches[i];
        const messages = buildOllamaMessages(
          batch,
          settings.customInstructions,
          liveSnapshot.platform
        );
        const batchResult = await runOllamaBatch(
          { baseUrl, model, messages },
          controller.signal
        );
        if (controller.signal.aborted) return;

        const parsed = parseOllamaScanResponse(
          batchResult.rawContent,
          batch,
          liveSnapshot.processes,
          liveSnapshot.services
        );

        if (!parsed.parsedOk) {
          warnings.push(
            `Batch ${i + 1} of ${batches.length}: "${model}" returned non-JSON text that could not be parsed.`
          );
          setScanWarnings([...warnings]);
        } else {
          if (parsed.summary) summaries.push(parsed.summary);
          if (parsed.findings.length > 0) {
            accumulatedFindings = mergeFindings(accumulatedFindings, parsed.findings);
            setFindings(accumulatedFindings);
          }
        }

        processedCandidates += batch.length;
        setScanProgress({
          completedBatches: i + 1,
          totalBatches: batches.length,
          processedCandidates,
          totalCandidates: candidates.length,
          totalRawEntries,
        });
      }

      setHasCompletedScan(true);
      setLastScanAt(new Date().toISOString());
      setLastScanCheckedCount(totalRawEntries);
      setLastScanSummary(summaries.length > 0 ? summaries[summaries.length - 1] : null);
      if (accumulatedFindings.length > 0) {
        showToast(
          `Scan complete · ${accumulatedFindings.length} flagged ${
            accumulatedFindings.length === 1 ? 'entry' : 'entries'
          }.`,
          'info'
        );
      } else {
        showToast('Scan complete · no suspicious entries flagged.', 'success');
      }
    } catch (err) {
      if (controller.signal.aborted) return;
      const msg = err instanceof Error ? err.message : 'Ollama scan failed.';
      setScanError(msg);
      if (activeTab !== 'virus') {
        handleSelectTab('virus');
      }
    } finally {
      if (scanAbortRef.current === controller) {
        scanAbortRef.current = null;
      }
      setIsScanning(false);
    }
  }, [activeTab, findings, handleSelectTab, refreshSnapshot, settings, showToast, snapshot]);

  const activeFlaggedCount = useMemo(() => {
    return findings.filter((f) => {
      const key = f.pid !== null ? `pid:${f.pid}` : f.id;
      return !actionStates[key]?.terminated;
    }).length;
  }, [findings, actionStates]);

  return (
    <div className="min-h-screen flex flex-col bg-black text-[#f3f4f6]">
      <TopBar
        activeTab={activeTab}
        flaggedCount={activeFlaggedCount}
        isScanning={isScanning}
        onSelectTab={handleSelectTab}
        onStartScan={() => void handleStartScan()}
        onStopScan={handleStopScan}
      />

      <main className="flex-1 w-full max-w-[1360px] mx-auto px-4 sm:px-6 lg:px-8 pt-6 pb-16 sm:pt-7 sm:pb-20">
        {activeTab === 'virus' && (
          <ScannerView
            snapshot={snapshot}
            snapshotLoading={snapshotLoading}
            snapshotError={snapshotError}
            settings={settings}
            isScanning={isScanning}
            scanProgress={scanProgress}
            scanError={scanError}
            scanWarnings={scanWarnings}
            hasCompletedScan={hasCompletedScan}
            lastScanAt={lastScanAt}
            lastScanCheckedCount={lastScanCheckedCount}
            lastScanSummary={lastScanSummary}
            findings={findings}
            actionStates={actionStates}
            toolStates={toolStates}
            elevationNoticeDismissed={elevationNoticeDismissed}
            isProtectedPid={isProtectedPid}
            onDismissElevationNotice={() => setElevationNoticeDismissed(true)}
            onRefreshSnapshot={() => void refreshSnapshot()}
            onStartScan={() => void handleStartScan()}
            onStopScan={handleStopScan}
            onOpenSettings={() => handleSelectTab('settings')}
            onOpenTasklist={() => handleSelectTab('tasklist')}
            onOpenPath={(k, p) => void handleOpenPath(k, p)}
            onForceKill={(k, pid) => void handleForceKill(k, pid)}
            onToggleManualFlag={handleToggleManualFlag}
            onRemoveFinding={handleRemoveFinding}
            onRequestConfirm={setConfirmRequest}
            onLaunchTool={(id) => void handleLaunchTool(id)}
            onCopyText={copyText}
          />
        )}

        {activeTab === 'tasklist' && (
          <TasklistView
            snapshot={snapshot}
            loading={snapshotLoading}
            error={snapshotError}
            findings={findings}
            searchEngine={settings.searchEngine}
            actionStates={actionStates}
            isProtectedPid={isProtectedPid}
            onRefresh={() => void refreshSnapshot()}
            onOpenPath={(k, p) => void handleOpenPath(k, p)}
            onForceKill={(k, pid) => void handleForceKill(k, pid)}
            onToggleManualFlag={handleToggleManualFlag}
            onRequestConfirm={setConfirmRequest}
            onCopyText={copyText}
            onOpenVirusTab={() => handleSelectTab('virus')}
          />
        )}

        {activeTab === 'cleanup' && (
          <DiskCleanupView
            snapshot={snapshot}
            toolStates={toolStates}
            onLaunchTool={(id) => void handleLaunchTool(id)}
            onCopyText={copyText}
          />
        )}

        {activeTab === 'settings' && (
          <SettingsView
            settings={settings}
            snapshot={snapshot}
            onSaveSettings={handleSaveSettings}
            onCopyText={copyText}
          />
        )}
      </main>

      <footer className="border-t border-[#18181b] py-5 px-4 sm:px-6 lg:px-8">
        <div className="max-w-[1360px] mx-auto flex flex-col sm:flex-row items-center justify-between gap-2 text-xs text-[#85858f]">
          <span>ZENDERBYTE Virus Detection · Apache License 2.0 · Copyright 2026 OronNine (ZenderByte)</span>
          <button
            type="button"
            onClick={() => handleSelectTab('settings')}
            className="text-[#a1a1aa] hover:text-[#f3f4f6] underline-offset-4 hover:underline"
          >
            Notice &amp; Ollama settings
          </button>
        </div>
      </footer>

      <ConfirmDialog
        request={confirmRequest}
        onClose={() => setConfirmRequest(null)}
      />

      {toast && (
        <div
          role="status"
          aria-live="polite"
          className="fixed bottom-5 left-1/2 -translate-x-1/2 z-50 max-w-[calc(100vw-2rem)] sm:max-w-lg rounded-lg border border-[#38383a] bg-[#141416] pl-4 pr-2 py-2 text-xs sm:text-sm text-[#f3f4f6] shadow-lg flex items-center gap-3"
        >
          <span
            className={
              toast.tone === 'error'
                ? 'text-red-400'
                : toast.tone === 'success'
                  ? 'text-emerald-400'
                  : 'text-[#e4e4e7]'
            }
          >
            {toast.text}
          </span>
          <button
            type="button"
            onClick={() => setToast(null)}
            aria-label="Dismiss notification"
            className="h-6 w-6 inline-flex items-center justify-center rounded text-[#85858f] hover:text-[#f3f4f6] shrink-0"
          >
            <X className="w-3.5 h-3.5" aria-hidden="true" />
          </button>
        </div>
      )}
    </div>
  );
}

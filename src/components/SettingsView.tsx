import { Check, ChevronDown, Copy, Loader2, RefreshCw } from 'lucide-react';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useCopiedState } from '../hooks/useCopiedState';
import { fetchInstalledOllamaModels, fetchLegalNotice } from '../lib/api';
import {
  ALLOWED_BATCH_SIZES,
  DEFAULT_SETTINGS,
  formatBytes,
  modelMatchesInstalled,
  normalizeBaseUrl,
  SEARCH_ENGINES,
  validateSettings,
} from '../shared/ollamaUtils';
import type {
  AppSettings,
  OllamaModelInfo,
  SearchEngineId,
  SettingsValidationErrors,
  SystemSnapshot,
} from '../shared/types';

interface SettingsViewProps {
  settings: AppSettings;
  snapshot: SystemSnapshot | null;
  onSaveSettings: (next: AppSettings) => void;
  onCopyText: (value: string, label: string) => void;
}

export function SettingsView({
  settings,
  snapshot,
  onSaveSettings,
  onCopyText,
}: SettingsViewProps) {
  const [draft, setDraft] = useState<AppSettings>(settings);
  const [errors, setErrors] = useState<SettingsValidationErrors>({});
  const [savedNotice, setSavedNotice] = useState(false);

  const [models, setModels] = useState<OllamaModelInfo[]>([]);
  const [loadingModels, setLoadingModels] = useState(false);
  const [connectionMessage, setConnectionMessage] = useState<{
    tone: 'success' | 'error';
    text: string;
  } | null>(null);
  const [manualModelEntry, setManualModelEntry] = useState(true);

  const [noticeText, setNoticeText] = useState<string | null>(null);
  const { copiedKey, markCopied } = useCopiedState<'admin'>();
  const copiedCmd = copiedKey === 'admin';

  const modelsAbortRef = useRef<AbortController | null>(null);
  const draftModelRef = useRef(draft.model);
  const initialUrlRef = useRef(settings.ollamaUrl);

  useEffect(() => {
    draftModelRef.current = draft.model;
  }, [draft.model]);

  useEffect(() => {
    setDraft(settings);
  }, [settings]);

  useEffect(() => {
    const controller = new AbortController();
    fetchLegalNotice(controller.signal)
      .then((res) => {
        if (!controller.signal.aborted) setNoticeText(res.notice);
      })
      .catch(() => {
        // Leave empty if unavailable or aborted
      });
    return () => {
      controller.abort();
    };
  }, []);

  const loadModels = useCallback(async (rawUrl: string, silent: boolean) => {
    if (!silent) {
      setSavedNotice(false);
      setConnectionMessage(null);
    }
    const urlCheck = validateSettings({
      ...DEFAULT_SETTINGS,
      ollamaUrl: rawUrl,
      model: draftModelRef.current.trim() || 'placeholder',
    });
    if (urlCheck.ollamaUrl) {
      if (!silent) {
        setErrors((prev) => ({ ...prev, ollamaUrl: urlCheck.ollamaUrl }));
      }
      return;
    }
    if (!silent) {
      setErrors((prev) => ({ ...prev, ollamaUrl: undefined }));
    }

    modelsAbortRef.current?.abort();
    const controller = new AbortController();
    modelsAbortRef.current = controller;
    setLoadingModels(true);

    try {
      const result = await fetchInstalledOllamaModels(normalizeBaseUrl(rawUrl), controller.signal);
      if (controller.signal.aborted) return;

      setModels(result.models);
      if (result.models.length === 0) {
        setManualModelEntry(true);
        if (!silent) {
          setConnectionMessage({
            tone: 'error',
            text: `Connected to ${result.baseUrl}, but no models are installed yet. Pull one with "ollama pull llama3.2".`,
          });
        }
      } else {
        setManualModelEntry(false);
        const currentModel = draftModelRef.current.trim();
        const currentMatched = result.models.some((m) => modelMatchesInstalled(currentModel, m.name));
        if (!currentMatched && (!currentModel || !silent)) {
          setDraft((prev) => ({ ...prev, model: result.models[0].name }));
        }
        setErrors((prev) => ({ ...prev, model: undefined }));
        setConnectionMessage({
          tone: 'success',
          text: `Connected to ${result.baseUrl} · ${result.models.length} ${
            result.models.length === 1 ? 'model' : 'models'
          } available.`,
        });
      }
    } catch (err) {
      if (controller.signal.aborted) return;
      if (!silent) {
        setConnectionMessage({
          tone: 'error',
          text: err instanceof Error ? err.message : 'Could not connect to Ollama.',
        });
      }
    } finally {
      if (modelsAbortRef.current === controller) {
        modelsAbortRef.current = null;
        setLoadingModels(false);
      }
    }
  }, []);

  useEffect(() => {
    void loadModels(initialUrlRef.current, true);
    return () => {
      modelsAbortRef.current?.abort();
      modelsAbortRef.current = null;
    };
  }, [loadModels]);

  const handleLoadModels = () => {
    void loadModels(draft.ollamaUrl, false);
  };

  const isDirty = useMemo(() => {
    return (
      normalizeBaseUrl(draft.ollamaUrl) !== normalizeBaseUrl(settings.ollamaUrl) ||
      draft.model.trim() !== settings.model.trim() ||
      draft.batchSize !== settings.batchSize ||
      draft.searchEngine !== settings.searchEngine ||
      draft.includeStoppedServices !== settings.includeStoppedServices ||
      draft.customInstructions.trim() !== settings.customInstructions.trim()
    );
  }, [draft, settings]);

  const matchedInstalledModel = useMemo(
    () => models.find((m) => modelMatchesInstalled(draft.model, m.name)) ?? null,
    [draft.model, models]
  );

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    setSavedNotice(false);
    const validationErrors = validateSettings(draft);
    if (Object.keys(validationErrors).length > 0) {
      setErrors(validationErrors);
      return;
    }
    setErrors({});
    const cleaned: AppSettings = {
      ...draft,
      ollamaUrl: normalizeBaseUrl(draft.ollamaUrl),
      model: draft.model.trim(),
      customInstructions: draft.customInstructions.trim(),
    };
    setDraft(cleaned);
    onSaveSettings(cleaned);
    setSavedNotice(true);
  };

  const handleReset = () => {
    setDraft({ ...DEFAULT_SETTINGS });
    setErrors({});
    setSavedNotice(false);
    setConnectionMessage(null);
  };

  const adminCommand =
    'powershell -Command "Start-Process cmd -Verb RunAs -ArgumentList \'/k npm run dev\'"';

  return (
    <div className="space-y-8">
      <div>
        <h1 className="text-2xl font-display font-extrabold tracking-tight text-[#f3f4f6]">
          Settings
        </h1>
        <p className="text-sm text-[#a1a1aa] mt-1 max-w-2xl">
          Configure the Ollama endpoint, model used to audit your tasklist, batch size, and online
          search engine. Preferences are stored locally in this browser.
        </p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-10 lg:gap-12 items-start">
        <form onSubmit={handleSubmit} noValidate className="lg:col-span-7 divide-y divide-[#222225]">
        {/* Ollama Connection */}
        <section aria-labelledby="settings-ollama-heading" className="pb-8 space-y-5">
          <div>
            <h2 id="settings-ollama-heading" className="text-base font-semibold text-[#f3f4f6]">
              Ollama connection
            </h2>
            <p className="text-xs sm:text-sm text-[#85858f] mt-1">
              By default, local connections to <code className="font-mono text-[#a1a1aa]">127.0.0.1:11434</code>{' '}
              and <code className="font-mono text-[#a1a1aa]">localhost:11434</code> are allowed. To
              use a LAN server or custom port, add it to{' '}
              <code className="font-mono text-[#a1a1aa]">OLLAMA_ALLOWED_HOSTS</code> or{' '}
              <code className="font-mono text-[#a1a1aa]">OLLAMA_ALLOWED_PORTS</code> in{' '}
              <code className="font-mono text-[#a1a1aa]">.env</code>.
            </p>
          </div>

          <div className="space-y-1.5">
            <label htmlFor="ollama-url" className="block text-sm font-medium text-[#e4e4e7]">
              Ollama server URL
            </label>
            <div className="flex flex-col sm:flex-row gap-2.5">
              <input
                id="ollama-url"
                type="url"
                value={draft.ollamaUrl}
                onChange={(e) => {
                  setDraft((prev) => ({ ...prev, ollamaUrl: e.target.value }));
                  setSavedNotice(false);
                }}
                placeholder="http://127.0.0.1:11434"
                aria-invalid={Boolean(errors.ollamaUrl)}
                aria-describedby={errors.ollamaUrl ? 'ollama-url-error' : undefined}
                className="flex-1 h-10 px-3.5 rounded-lg border border-[#2c2c30] bg-[#0a0a0b] font-mono text-sm text-[#f3f4f6] placeholder:text-[#71717a] focus:border-[#3b82f6] focus:outline-none"
              />
              <button
                type="button"
                onClick={handleLoadModels}
                disabled={loadingModels}
                className="h-10 px-4 inline-flex items-center justify-center gap-2 rounded-lg border border-[#38383a] bg-[#141416] text-xs sm:text-sm font-medium text-[#f3f4f6] hover:border-[#3b82f6] disabled:opacity-50 whitespace-nowrap shrink-0 transition-colors"
              >
                {loadingModels ? (
                  <Loader2 className="w-4 h-4 animate-spin" aria-hidden="true" />
                ) : (
                  <RefreshCw className="w-4 h-4" aria-hidden="true" />
                )}
                <span>Test connection &amp; load models</span>
              </button>
            </div>
            {errors.ollamaUrl && (
              <p id="ollama-url-error" role="alert" className="text-xs text-red-400">
                {errors.ollamaUrl}
              </p>
            )}
            {connectionMessage && (
              <p
                role="status"
                data-testid="ollama-connection-status"
                className={`text-xs pt-0.5 ${
                  connectionMessage.tone === 'success' ? 'text-emerald-400' : 'text-red-400'
                }`}
              >
                {connectionMessage.text}
              </p>
            )}
          </div>

          <div className="space-y-1.5">
            <div className="flex items-center justify-between gap-2">
              <label htmlFor="ollama-model" className="block text-sm font-medium text-[#e4e4e7]">
                Model name
              </label>
              {models.length > 0 && (
                <button
                  type="button"
                  onClick={() => setManualModelEntry((prev) => !prev)}
                  className="text-xs font-medium text-[#60a5fa] hover:text-[#93c5fd]"
                >
                  {manualModelEntry ? 'Pick from loaded models' : 'Enter model tag manually'}
                </button>
              )}
            </div>

            {!manualModelEntry && models.length > 0 ? (
              <div className="relative flex items-center">
                <select
                  id="ollama-model"
                  value={draft.model}
                  onChange={(e) => {
                    setDraft((prev) => ({ ...prev, model: e.target.value }));
                    setSavedNotice(false);
                  }}
                  aria-invalid={Boolean(errors.model)}
                  aria-describedby={errors.model ? 'ollama-model-error' : undefined}
                  className="w-full h-10 pl-3.5 pr-9 rounded-lg border border-[#2c2c30] bg-[#0a0a0b] font-mono text-sm text-[#f3f4f6] appearance-none focus:border-[#3b82f6] focus:outline-none"
                >
                  {!models.some((m) => m.name === draft.model) && draft.model.trim() && (
                    <option value={draft.model}>
                      {matchedInstalledModel
                        ? `${draft.model} (uses ${matchedInstalledModel.name})`
                        : `${draft.model} (not installed)`}
                    </option>
                  )}
                  {models.map((m) => {
                    const meta = [m.parameterSize, m.quantizationLevel, formatBytes(m.size)]
                      .filter((v) => v && v !== '—')
                      .join(' · ');
                    return (
                      <option key={m.name} value={m.name}>
                        {meta ? `${m.name} (${meta})` : m.name}
                      </option>
                    );
                  })}
                </select>
                <ChevronDown
                  className="w-4 h-4 text-[#85858f] pointer-events-none absolute right-3"
                  aria-hidden="true"
                />
              </div>
            ) : (
              <input
                id="ollama-model"
                type="text"
                value={draft.model}
                onChange={(e) => {
                  setDraft((prev) => ({ ...prev, model: e.target.value }));
                  setSavedNotice(false);
                }}
                placeholder="e.g. llama3.2, qwen2.5:14b, deepseek-r1:8b"
                aria-invalid={Boolean(errors.model)}
                aria-describedby={errors.model ? 'ollama-model-error' : undefined}
                className="w-full h-10 px-3.5 rounded-lg border border-[#2c2c30] bg-[#0a0a0b] font-mono text-sm text-[#f3f4f6] placeholder:text-[#71717a] focus:border-[#3b82f6] focus:outline-none"
              />
            )}

            {errors.model && (
              <p id="ollama-model-error" role="alert" className="text-xs text-red-400">
                {errors.model}
              </p>
            )}
            <p className="text-xs text-[#85858f]">
              Larger instruction-following models (7B–32B) produce fewer false positives on
              Windows tasklists. Reasoning tags like <code className="font-mono">&lt;think&gt;</code>{' '}
              are stripped automatically.
            </p>
          </div>
        </section>

        {/* Scan & Search Preferences */}
        <section aria-labelledby="settings-scan-heading" className="py-8 space-y-5">
          <h2 id="settings-scan-heading" className="text-base font-semibold text-[#f3f4f6]">
            Scan and search preferences
          </h2>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div className="space-y-1.5">
              <label htmlFor="batch-size" className="block text-sm font-medium text-[#e4e4e7]">
                Entries per Ollama batch
              </label>
              <div className="relative flex items-center">
                <select
                  id="batch-size"
                  value={draft.batchSize}
                  onChange={(e) => {
                    setDraft((prev) => ({
                      ...prev,
                      batchSize: Number.parseInt(e.target.value, 10) as AppSettings['batchSize'],
                    }));
                    setSavedNotice(false);
                  }}
                  className="w-full h-10 pl-3.5 pr-9 rounded-lg border border-[#2c2c30] bg-[#0a0a0b] text-sm text-[#f3f4f6] appearance-none focus:border-[#3b82f6] focus:outline-none"
                >
                  {ALLOWED_BATCH_SIZES.map((size) => (
                    <option key={size} value={size}>
                      {size} grouped entries per call
                    </option>
                  ))}
                </select>
                <ChevronDown
                  className="w-4 h-4 text-[#85858f] pointer-events-none absolute right-3"
                  aria-hidden="true"
                />
              </div>
              <p className="text-xs text-[#85858f]">
                Smaller batches prevent context truncation on 4K–8K local models.
              </p>
            </div>

            <div className="space-y-1.5">
              <label htmlFor="search-engine" className="block text-sm font-medium text-[#e4e4e7]">
                Online search engine
              </label>
              <div className="relative flex items-center">
                <select
                  id="search-engine"
                  value={draft.searchEngine}
                  onChange={(e) => {
                    setDraft((prev) => ({
                      ...prev,
                      searchEngine: e.target.value as SearchEngineId,
                    }));
                    setSavedNotice(false);
                  }}
                  className="w-full h-10 pl-3.5 pr-9 rounded-lg border border-[#2c2c30] bg-[#0a0a0b] text-sm text-[#f3f4f6] appearance-none focus:border-[#3b82f6] focus:outline-none"
                >
                  {(Object.keys(SEARCH_ENGINES) as SearchEngineId[]).map((id) => (
                    <option key={id} value={id}>
                      {SEARCH_ENGINES[id].label}
                    </option>
                  ))}
                </select>
                <ChevronDown
                  className="w-4 h-4 text-[#85858f] pointer-events-none absolute right-3"
                  aria-hidden="true"
                />
              </div>
              <p className="text-xs text-[#85858f]">
                Used when clicking Search online on any process or service.
              </p>
            </div>
          </div>

          <div className="flex items-start gap-3 pt-1">
            <input
              id="include-stopped-services"
              type="checkbox"
              checked={draft.includeStoppedServices}
              onChange={(e) => {
                setDraft((prev) => ({ ...prev, includeStoppedServices: e.target.checked }));
                setSavedNotice(false);
              }}
              className="mt-1 h-4 w-4 rounded border-[#38383a] bg-[#0a0a0b] accent-[#3b82f6]"
            />
            <label htmlFor="include-stopped-services" className="text-sm text-[#e4e4e7]">
              Include stopped services when scanning
              <span className="block text-xs text-[#85858f] mt-0.5">
                Recommended so dormant persistence services with unusual executable paths are also
                checked.
              </span>
            </label>
          </div>

          <div className="space-y-1.5">
            <label
              htmlFor="custom-instructions"
              className="block text-sm font-medium text-[#e4e4e7]"
            >
              Extra review instructions (optional)
            </label>
            <textarea
              id="custom-instructions"
              rows={3}
              maxLength={1500}
              value={draft.customInstructions}
              onChange={(e) => {
                setDraft((prev) => ({ ...prev, customInstructions: e.target.value }));
                setSavedNotice(false);
              }}
              placeholder="Example: I use Steam, Discord, and Docker Desktop. Pay extra attention to unfamiliar binaries running from AppData or Temp."
              className="w-full px-3.5 py-2.5 rounded-lg border border-[#2c2c30] bg-[#0a0a0b] text-sm text-[#f3f4f6] placeholder:text-[#71717a] focus:border-[#3b82f6] focus:outline-none resize-y"
            />
            {errors.customInstructions && (
              <p role="alert" className="text-xs text-red-400">
                {errors.customInstructions}
              </p>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-3 pt-2">
            <button
              type="submit"
              className="h-10 px-5 rounded-lg bg-[#3b82f6] text-sm font-semibold text-white hover:bg-[#2563eb] whitespace-nowrap shrink-0 transition-colors"
            >
              Save settings
            </button>
            <button
              type="button"
              onClick={handleReset}
              className="h-10 px-4 rounded-lg border border-[#2c2c30] bg-transparent text-sm font-medium text-[#a1a1aa] hover:border-[#3f3f46] hover:text-[#f3f4f6] whitespace-nowrap shrink-0 transition-colors"
            >
              Reset defaults
            </button>
            {savedNotice && !isDirty && (
              <span
                role="status"
                data-testid="settings-saved"
                className="inline-flex items-center gap-1.5 text-sm text-emerald-400"
              >
                <Check className="w-4 h-4" aria-hidden="true" />
                Settings saved
              </span>
            )}
            {isDirty && (
              <span
                role="status"
                data-testid="settings-unsaved"
                className="text-xs sm:text-sm text-amber-400"
              >
                Unsaved changes — save before scanning
              </span>
            )}
          </div>
        </section>
        </form>

        <aside className="lg:col-span-5 lg:border-l lg:border-[#222225] lg:pl-10 space-y-8">
          {/* Host & Elevation */}
          <section
            aria-labelledby="settings-host-heading"
            className="pt-8 lg:pt-0 border-t lg:border-t-0 border-[#222225] space-y-4"
          >
            <h2 id="settings-host-heading" className="text-base font-semibold text-[#f3f4f6]">
              Host and administrator mode
            </h2>
            <dl className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-2 gap-4 text-sm">
              <div>
                <dt className="text-xs text-[#85858f]">Operating system</dt>
                <dd className="mt-1 font-medium text-[#f3f4f6]">
                  {snapshot?.platformLabel ?? 'Detecting…'}
                </dd>
              </div>
              <div>
                <dt className="text-xs text-[#85858f]">Privilege level</dt>
                <dd
                  className={`mt-1 font-medium ${
                    snapshot?.isElevated ? 'text-emerald-400' : 'text-amber-400'
                  }`}
                >
                  {snapshot ? (snapshot.isElevated ? 'Administrator' : 'Standard user') : '—'}
                </dd>
              </div>
              <div className="col-span-2 sm:col-span-1 lg:col-span-2">
                <dt className="text-xs text-[#85858f]">Hostname</dt>
                <dd className="mt-1 font-mono text-[#f3f4f6] break-all">
                  {snapshot?.hostname ?? '—'}
                </dd>
              </div>
            </dl>
            <p className="text-xs sm:text-sm text-[#a1a1aa] leading-relaxed">
              To inspect every protected Windows process path, view all hosted services, and execute{' '}
              <code className="font-mono text-[#e4e4e7]">taskkill /F</code> on elevated targets,
              launch <code className="font-mono text-[#e4e4e7]">run-as-admin.bat</code> from the
              project folder or run:
            </p>
            <div className="flex flex-col gap-2.5 rounded-lg border border-[#222225] bg-[#0a0a0b] p-3.5">
              <code className="font-mono text-xs text-[#d4d4d8] break-all leading-relaxed">
                {adminCommand}
              </code>
              <button
                type="button"
                onClick={() => {
                  onCopyText(adminCommand, 'Admin launch command copied');
                  markCopied('admin');
                }}
                aria-label="Copy Windows administrator launch command"
                className="h-8 px-3 self-start inline-flex items-center gap-1.5 rounded-md border border-[#2c2c30] bg-[#141416] text-xs font-medium text-[#e4e4e7] hover:border-[#3b82f6] transition-colors"
              >
                {copiedCmd ? (
                  <Check className="w-3.5 h-3.5 text-emerald-400" aria-hidden="true" />
                ) : (
                  <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                )}
                <span>{copiedCmd ? 'Copied' : 'Copy command'}</span>
              </button>
            </div>
          </section>

          {/* License & Notice */}
          <section
            aria-labelledby="settings-legal-heading"
            className="pt-8 border-t border-[#222225] space-y-3"
          >
            <h2 id="settings-legal-heading" className="text-base font-semibold text-[#f3f4f6]">
              License and notice
            </h2>
            <p className="text-xs sm:text-sm text-[#a1a1aa] leading-relaxed">
              Licensed under the Apache License, Version 2.0 (see unmodified{' '}
              <code className="font-mono text-[#e4e4e7]">LICENSE</code> and{' '}
              <code className="font-mono text-[#e4e4e7]">NOTICE</code> in the project root).
            </p>
            {noticeText && (
              <pre className="rounded-lg border border-[#222225] bg-[#0a0a0b] px-4 py-3 font-mono text-xs text-[#d4d4d8] whitespace-pre-wrap leading-relaxed">
                {noticeText}
              </pre>
            )}
          </section>
        </aside>
      </div>
    </div>
  );
}

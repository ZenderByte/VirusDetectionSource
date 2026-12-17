import { ChevronDown, ChevronRight, RefreshCw, Search, X } from 'lucide-react';
import { Fragment, useMemo, useState } from 'react';
import { formatBytes } from '../shared/ollamaUtils';
import type {
  ProcessEntry,
  RiskLevel,
  ScanFinding,
  SearchEngineId,
  ServiceEntry,
  SystemSnapshot,
} from '../shared/types';
import { ActionButtons } from './ActionButtons';
import type { RowActionState } from './ActionButtons';
import type { ConfirmRequest } from './ConfirmDialog';

interface TasklistViewProps {
  snapshot: SystemSnapshot | null;
  loading: boolean;
  error: string | null;
  findings: ScanFinding[];
  searchEngine: SearchEngineId;
  actionStates: Record<string, RowActionState>;
  isProtectedPid: (pid: number | null) => boolean;
  onRefresh: () => void;
  onOpenPath: (key: string, executablePath: string) => void;
  onForceKill: (key: string, pid: number) => void;
  onToggleManualFlag: (entry: ProcessEntry | ServiceEntry) => void;
  onRequestConfirm: (request: ConfirmRequest) => void;
  onCopyText: (value: string, label: string) => void;
  onOpenVirusTab: () => void;
}

type ScopeFilter = 'all' | 'processes' | 'services' | 'flagged';
type SortOption = 'flagged' | 'memory' | 'name' | 'pid';

interface UnifiedRow {
  id: string;
  actionKey: string;
  kind: 'process' | 'service';
  name: string;
  displayName: string | null;
  pid: number | null;
  ppid: number | null;
  user: string | null;
  status: string | null;
  startMode: string | null;
  memoryBytes: number | null;
  executablePath: string | null;
  commandLine: string | null;
  hostedServices: string[];
  description: string | null;
  finding: ScanFinding | null;
  rawEntry: ProcessEntry | ServiceEntry;
}

const RISK_RANK: Record<RiskLevel, number> = { high: 3, medium: 2, low: 1 };

export function TasklistView({
  snapshot,
  loading,
  error,
  findings,
  searchEngine,
  actionStates,
  isProtectedPid,
  onRefresh,
  onOpenPath,
  onForceKill,
  onToggleManualFlag,
  onRequestConfirm,
  onCopyText,
  onOpenVirusTab,
}: TasklistViewProps) {
  const [query, setQuery] = useState('');
  const [scope, setScope] = useState<ScopeFilter>('all');
  const [sortBy, setSortBy] = useState<SortOption>('flagged');
  const [expandedIds, setExpandedIds] = useState<Record<string, boolean>>({});
  const [scrollContained, setScrollContained] = useState(true);

  const findingBySourceId = useMemo(() => {
    const map = new Map<string, ScanFinding>();
    for (const f of findings) {
      if (f.sourceId) {
        const existing = map.get(f.sourceId);
        if (!existing || RISK_RANK[f.risk] > RISK_RANK[existing.risk]) {
          map.set(f.sourceId, f);
        }
      }
    }
    return map;
  }, [findings]);

  const allRows = useMemo<UnifiedRow[]>(() => {
    if (!snapshot) return [];
    const rows: UnifiedRow[] = [];
    for (const p of snapshot.processes) {
      rows.push({
        id: p.id,
        actionKey: `pid:${p.pid}`,
        kind: 'process',
        name: p.name,
        displayName: null,
        pid: p.pid,
        ppid: p.ppid,
        user: p.user,
        status: p.status,
        startMode: null,
        memoryBytes: p.memoryBytes,
        executablePath: p.executablePath,
        commandLine: p.commandLine,
        hostedServices: p.hostedServices,
        description: null,
        finding: findingBySourceId.get(p.id) ?? null,
        rawEntry: p,
      });
    }
    for (const s of snapshot.services) {
      rows.push({
        id: s.id,
        actionKey: s.pid !== null ? `pid:${s.pid}` : s.id,
        kind: 'service',
        name: s.name,
        displayName: s.displayName !== s.name ? s.displayName : null,
        pid: s.pid,
        ppid: null,
        user: s.user,
        status: s.status,
        startMode: s.startMode,
        memoryBytes: null,
        executablePath: s.executablePath,
        commandLine: s.rawPathName,
        hostedServices: [],
        description: s.description,
        finding: findingBySourceId.get(s.id) ?? null,
        rawEntry: s,
      });
    }
    return rows;
  }, [snapshot, findingBySourceId]);

  const counts = useMemo(() => {
    let processes = 0;
    let services = 0;
    let flagged = 0;
    for (const r of allRows) {
      if (r.kind === 'process') processes++;
      else services++;
      if (r.finding) flagged++;
    }
    return { all: allRows.length, processes, services, flagged };
  }, [allRows]);

  const filteredRows = useMemo(() => {
    const q = query.trim().toLowerCase();
    const list = allRows.filter((row) => {
      if (scope === 'processes' && row.kind !== 'process') return false;
      if (scope === 'services' && row.kind !== 'service') return false;
      if (scope === 'flagged' && !row.finding) return false;
      if (!q) return true;
      return (
        row.name.toLowerCase().includes(q) ||
        (row.displayName?.toLowerCase().includes(q) ?? false) ||
        (row.pid !== null && String(row.pid).includes(q)) ||
        (row.user?.toLowerCase().includes(q) ?? false) ||
        (row.executablePath?.toLowerCase().includes(q) ?? false) ||
        (row.commandLine?.toLowerCase().includes(q) ?? false) ||
        row.hostedServices.some((hs) => hs.toLowerCase().includes(q))
      );
    });

    return list.sort((a, b) => {
      if (sortBy === 'flagged') {
        const ra = a.finding ? RISK_RANK[a.finding.risk] : 0;
        const rb = b.finding ? RISK_RANK[b.finding.risk] : 0;
        if (ra !== rb) return rb - ra;
        return (b.memoryBytes ?? -1) - (a.memoryBytes ?? -1);
      }
      if (sortBy === 'memory') {
        return (b.memoryBytes ?? -1) - (a.memoryBytes ?? -1);
      }
      if (sortBy === 'pid') {
        return (a.pid ?? Number.MAX_SAFE_INTEGER) - (b.pid ?? Number.MAX_SAFE_INTEGER);
      }
      return a.name.localeCompare(b.name);
    });
  }, [allRows, query, scope, sortBy]);

  const visibleRows = filteredRows;
  const manualCount = useMemo(
    () => findings.filter((f) => f.source === 'manual').length,
    [findings]
  );

  const toggleExpanded = (id: string) => {
    setExpandedIds((prev) => ({ ...prev, [id]: !prev[id] }));
  };

  const clearFilters = () => {
    setQuery('');
    setScope('all');
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-3">
        <div>
          <h1 className="text-2xl font-display font-extrabold tracking-tight text-[#f3f4f6]">
            Entire tasklist
          </h1>
          <p className="text-sm text-[#a1a1aa] mt-1">
            {snapshot ? (
              <>
                Showing{' '}
                <span data-testid="tasklist-shown-count" className="font-mono tabular-nums text-[#e4e4e7]">
                  {visibleRows.length}
                </span>{' '}
                of{' '}
                <span className="font-mono tabular-nums text-[#e4e4e7]">
                  {allRows.length}
                </span>{' '}
                entries ({snapshot.processes.length} processes · {snapshot.services.length}{' '}
                services) · Handpick anything the AI missed; every action asks for confirmation.
              </>
            ) : (
              'Loading active processes and services…'
            )}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0 self-start sm:self-auto">
          {manualCount > 0 && (
            <button
              type="button"
              onClick={onOpenVirusTab}
              className="h-10 px-3.5 rounded-lg border border-[#3b82f6]/45 bg-[#3b82f6]/10 text-xs sm:text-sm font-medium text-[#93c5fd] hover:bg-[#3b82f6]/20 hover:text-white whitespace-nowrap shrink-0 transition-colors"
            >
              Review <span className="font-mono tabular-nums">{manualCount}</span> handpicked
            </button>
          )}
          <button
            type="button"
            onClick={() => setScrollContained((prev) => !prev)}
            aria-pressed={scrollContained}
            className="h-10 px-3.5 rounded-lg border border-[#2c2c30] bg-[#0a0a0b] text-xs sm:text-sm font-medium text-[#d4d4d8] hover:border-[#3b82f6] hover:text-white whitespace-nowrap shrink-0 transition-colors"
          >
            {scrollContained ? 'Expand page height' : 'Pin table scrollbox'}
          </button>
          <button
            type="button"
            onClick={onRefresh}
            disabled={loading}
            className="h-10 px-4 inline-flex items-center gap-2 rounded-lg border border-[#2c2c30] bg-[#0a0a0b] text-sm font-medium text-[#e4e4e7] hover:border-[#3b82f6] hover:text-white disabled:opacity-50 whitespace-nowrap shrink-0 transition-colors"
          >
            <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin' : ''}`} aria-hidden="true" />
            <span>Refresh</span>
          </button>
        </div>
      </div>

      {/* Filter & sort toolbar */}
      <div className="flex flex-col lg:flex-row lg:items-center gap-3">
        <div className="relative flex-1 min-w-0">
          <label htmlFor="tasklist-search" className="sr-only">
            Filter processes and services
          </label>
          <Search
            className="w-4 h-4 text-[#85858f] absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none"
            aria-hidden="true"
          />
          <input
            id="tasklist-search"
            type="text"
            value={query}
            onChange={(e) => {
              setQuery(e.target.value);
            }}
            placeholder="Filter by name, PID, path, user, or hosted service…"
            className="w-full h-10 pl-10 pr-9 rounded-lg border border-[#2c2c30] bg-[#0a0a0b] text-sm text-[#f3f4f6] placeholder:text-[#71717a] focus:border-[#3b82f6] focus:outline-none transition-colors"
          />
          {query && (
            <button
              type="button"
              onClick={() => setQuery('')}
              aria-label="Clear filter text"
              className="absolute right-2 top-1/2 -translate-y-1/2 h-7 w-7 inline-flex items-center justify-center rounded text-[#85858f] hover:text-[#f3f4f6]"
            >
              <X className="w-3.5 h-3.5" aria-hidden="true" />
            </button>
          )}
        </div>

        <div className="flex flex-wrap sm:flex-nowrap items-center gap-3 shrink-0">
          <div
            role="group"
            aria-label="Filter by entry type"
            className="inline-flex items-center p-1 rounded-lg border border-[#222225] bg-[#0a0a0b] overflow-x-auto max-w-full"
          >
            {(
              [
                { id: 'all', label: 'All', count: counts.all },
                { id: 'processes', label: 'Processes', count: counts.processes },
                { id: 'services', label: 'Services', count: counts.services },
                { id: 'flagged', label: 'Flagged', count: counts.flagged },
              ] as Array<{ id: ScopeFilter; label: string; count: number }>
            ).map((tab) => {
              const active = scope === tab.id;
              return (
                <button
                  key={tab.id}
                  type="button"
                  aria-pressed={active}
                  onClick={() => {
                    setScope(tab.id);
                  }}
                  className={`h-8 px-2.5 sm:px-3 rounded-md text-xs font-medium whitespace-nowrap shrink-0 inline-flex items-center gap-1.5 transition-colors ${
                    active
                      ? 'bg-[#1c1c20] text-[#f3f4f6]'
                      : 'text-[#a1a1aa] hover:text-[#f3f4f6]'
                  }`}
                >
                  <span>{tab.label}</span>
                  <span className="font-mono tabular-nums text-[#85858f]">{tab.count}</span>
                </button>
              );
            })}
          </div>

          <div className="relative flex items-center shrink-0">
            <label htmlFor="tasklist-sort" className="sr-only">
              Sort entries
            </label>
            <select
              id="tasklist-sort"
              value={sortBy}
              onChange={(e) => setSortBy(e.target.value as SortOption)}
              className="h-10 pl-3.5 pr-9 rounded-lg border border-[#2c2c30] bg-[#0a0a0b] text-xs sm:text-sm text-[#e4e4e7] appearance-none focus:border-[#3b82f6] focus:outline-none"
            >
              <option value="flagged">Sort: Flagged first</option>
              <option value="memory">Sort: Memory (high to low)</option>
              <option value="name">Sort: Name (A–Z)</option>
              <option value="pid">Sort: PID (low to high)</option>
            </select>
            <ChevronDown
              className="w-4 h-4 text-[#85858f] pointer-events-none absolute right-2.5"
              aria-hidden="true"
            />
          </div>
        </div>
      </div>

      {error && (
        <div
          role="alert"
          className="rounded-xl border border-red-500/35 bg-[#0a0a0b] px-4 py-3 text-sm text-red-400"
        >
          {error}
        </div>
      )}

      {/* Main scrollable data table displaying every matching row with sticky header */}
      <div
        className={`rounded-xl border border-[#222225] bg-[#0a0a0b] overflow-x-auto ${
          scrollContained ? 'max-h-[68vh] overflow-y-auto' : ''
        }`}
      >
        <table className="w-full text-left border-collapse" data-testid="tasklist-table">
          <thead className="sticky top-0 z-10 bg-[#0d0d10]">
            <tr className="border-b border-[#222225] text-xs font-medium text-[#85858f]">
              <th scope="col" className="py-3 pl-3 pr-1 w-9">
                <span className="sr-only">Expand row</span>
              </th>
              <th scope="col" className="py-3 px-2.5">
                Name
              </th>
              <th scope="col" className="py-3 px-2.5 hidden sm:table-cell">
                Type
              </th>
              <th scope="col" className="py-3 px-2.5 text-right">
                PID
              </th>
              <th scope="col" className="py-3 px-2.5 hidden md:table-cell">
                User
              </th>
              <th scope="col" className="py-3 px-2.5 hidden xl:table-cell">
                Whereabouts
              </th>
              <th scope="col" className="py-3 px-2.5 text-right hidden lg:table-cell">
                Memory
              </th>
              <th scope="col" className="py-3 pl-2.5 pr-4 text-right">
                Actions
              </th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[#1a1a1e] text-sm">
            {loading && allRows.length === 0 ? (
              Array.from({ length: 10 }).map((_, idx) => (
                <tr key={idx}>
                  <td className="py-3.5 pl-3 pr-1" />
                  <td className="py-3.5 px-2.5">
                    <div className="h-4 w-40 rounded bg-[#18181b] animate-pulse" />
                  </td>
                  <td className="py-3.5 px-2.5 hidden sm:table-cell">
                    <div className="h-4 w-14 rounded bg-[#18181b] animate-pulse" />
                  </td>
                  <td className="py-3.5 px-2.5">
                    <div className="h-4 w-12 ml-auto rounded bg-[#18181b] animate-pulse" />
                  </td>
                  <td className="py-3.5 px-2.5 hidden md:table-cell">
                    <div className="h-4 w-20 rounded bg-[#18181b] animate-pulse" />
                  </td>
                  <td className="py-3.5 px-2.5 hidden xl:table-cell">
                    <div className="h-4 w-64 rounded bg-[#18181b] animate-pulse" />
                  </td>
                  <td className="py-3.5 px-2.5 hidden lg:table-cell">
                    <div className="h-4 w-16 ml-auto rounded bg-[#18181b] animate-pulse" />
                  </td>
                  <td className="py-3.5 pl-2.5 pr-4">
                    <div className="h-8 w-56 ml-auto rounded bg-[#18181b] animate-pulse" />
                  </td>
                </tr>
              ))
            ) : visibleRows.length === 0 ? (
              <tr>
                <td colSpan={8} className="py-12 px-6 text-center">
                  <p className="text-sm text-[#a1a1aa]">
                    {allRows.length === 0
                      ? 'No processes or services were returned by the host.'
                      : scope === 'services' && counts.services === 0
                        ? 'No standalone services were reported on this host. Full Windows services appear when running locally on Windows.'
                        : scope === 'flagged' && counts.flagged === 0
                          ? 'No flagged entries yet. Run Scan with Ollama or click Flag on any row to handpick it.'
                          : 'No entries match your current filter.'}
                  </p>
                  {(query || scope !== 'all') && (
                    <button
                      type="button"
                      onClick={clearFilters}
                      className="mt-3 text-sm font-medium text-[#60a5fa] hover:text-[#93c5fd] underline underline-offset-4"
                    >
                      Clear filters
                    </button>
                  )}
                </td>
              </tr>
            ) : (
              visibleRows.map((row) => {
                const isExpanded = Boolean(expandedIds[row.id]);
                const actionState = actionStates[row.actionKey];
                return (
                  <Fragment key={row.id}>
                    <tr
                      data-testid="tasklist-row"
                      className="hover:bg-[#101013] transition-colors duration-150"
                    >
                      <td className="py-2.5 pl-3 pr-1 align-middle">
                        <button
                          type="button"
                          aria-expanded={isExpanded}
                          aria-label={`${isExpanded ? 'Collapse' : 'Expand'} details for ${row.name}`}
                          onClick={() => toggleExpanded(row.id)}
                          className="h-7 w-7 inline-flex items-center justify-center rounded text-[#85858f] hover:text-[#f3f4f6] hover:bg-[#1b1b20]"
                        >
                          {isExpanded ? (
                            <ChevronDown className="w-3.5 h-3.5" aria-hidden="true" />
                          ) : (
                            <ChevronRight className="w-3.5 h-3.5" aria-hidden="true" />
                          )}
                        </button>
                      </td>
                      <td className="py-2.5 px-2.5 max-w-[210px] align-middle">
                        <div className="font-medium text-[#f3f4f6] truncate" title={row.name}>
                          {row.name}
                        </div>
                        <div className="flex flex-wrap items-center gap-x-1.5 text-xs text-[#85858f] mt-0.5">
                          {row.finding && (
                            <span
                              className={
                                row.finding.source === 'manual'
                                  ? 'text-[#60a5fa] font-semibold'
                                  : row.finding.risk === 'high'
                                    ? 'text-red-400 font-semibold'
                                    : row.finding.risk === 'medium'
                                      ? 'text-amber-400 font-semibold'
                                      : 'text-[#60a5fa] font-semibold'
                              }
                            >
                              {row.finding.source === 'manual'
                                ? 'Manual pick'
                                : `AI · ${row.finding.risk}`}
                            </span>
                          )}
                          {row.displayName && (
                            <span className="truncate max-w-[155px]" title={row.displayName}>
                              {row.finding ? '· ' : ''}
                              {row.displayName}
                            </span>
                          )}
                          {row.hostedServices.length > 0 && (
                            <span
                              className="truncate max-w-[155px]"
                              title={row.hostedServices.join(', ')}
                            >
                              {row.finding || row.displayName ? '· ' : ''}
                              {row.hostedServices.length} hosted{' '}
                              {row.hostedServices.length === 1 ? 'service' : 'services'}
                            </span>
                          )}
                          {actionState?.terminated && (
                            <span className="text-emerald-400 font-medium">
                              {row.finding || row.displayName || row.hostedServices.length > 0
                                ? '· '
                                : ''}
                              Terminated
                            </span>
                          )}
                        </div>
                        {actionState?.message && !isExpanded && (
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
                      <td className="py-2.5 px-2.5 text-xs text-[#a1a1aa] hidden sm:table-cell whitespace-nowrap align-middle">
                        <div>{row.kind === 'service' ? 'Service' : 'Process'}</div>
                        {row.status && row.kind === 'service' && (
                          <div className="text-[#85858f]">{row.status}</div>
                        )}
                      </td>
                      <td className="py-2.5 px-2.5 text-right font-mono text-xs tabular-nums text-[#a1a1aa] whitespace-nowrap align-middle">
                        {row.pid !== null ? row.pid : '—'}
                      </td>
                      <td
                        className="py-2.5 px-2.5 text-xs text-[#a1a1aa] hidden md:table-cell max-w-[100px] truncate align-middle"
                        title={row.user ?? undefined}
                      >
                        {row.user ?? '—'}
                      </td>
                      <td className="py-2.5 px-2.5 font-mono text-xs text-[#85858f] hidden xl:table-cell max-w-[240px] align-middle">
                        {row.executablePath ? (
                          <button
                            type="button"
                            onClick={() => onCopyText(row.executablePath!, 'Path copied')}
                            title={`${row.executablePath} (click to copy)`}
                            className="block w-full truncate text-left hover:text-[#f3f4f6] transition-colors"
                          >
                            {row.executablePath}
                          </button>
                        ) : (
                          <span className="text-[#63636b]">Unavailable</span>
                        )}
                      </td>
                      <td className="py-2.5 px-2.5 text-right font-mono text-xs tabular-nums text-[#a1a1aa] hidden lg:table-cell whitespace-nowrap align-middle">
                        {formatBytes(row.memoryBytes)}
                      </td>
                      <td className="py-2.5 pl-2 pr-4 align-middle">
                        <div className="flex justify-end">
                          <ActionButtons
                            name={row.name}
                            pid={row.pid}
                            executablePath={row.executablePath}
                            searchEngine={searchEngine}
                            isProtectedPid={isProtectedPid(row.pid)}
                            actionState={actionState}
                            compact
                            requireConfirmation
                            onRequestConfirm={onRequestConfirm}
                            showFlagButton
                            isFlagged={Boolean(row.finding)}
                            flagSource={row.finding?.source}
                            onToggleFlag={() => onToggleManualFlag(row.rawEntry)}
                            onOpenPath={(p) => onOpenPath(row.actionKey, p)}
                            onForceKill={(pid) => onForceKill(row.actionKey, pid)}
                          />
                        </div>
                      </td>
                    </tr>

                    {isExpanded && (
                      <tr className="bg-[#070709]">
                        <td colSpan={8} className="px-4 sm:px-11 py-3.5 text-xs space-y-2">
                          <div className="grid grid-cols-1 md:grid-cols-2 gap-x-8 gap-y-2">
                            <div>
                              <span className="text-[#85858f] block">Executable path</span>
                              <span className="font-mono text-[#e4e4e7] break-all">
                                {row.executablePath ?? 'Unavailable without elevated access'}
                              </span>
                            </div>
                            <div>
                              <span className="text-[#85858f] block">Status / Start mode</span>
                              <span className="text-[#e4e4e7]">
                                {row.status ?? '—'}
                                {row.startMode ? ` · ${row.startMode}` : ''}
                                {row.ppid !== null ? ` · Parent PID ${row.ppid}` : ''}
                              </span>
                            </div>
                            {row.commandLine && (
                              <div className="md:col-span-2">
                                <span className="text-[#85858f] block">Command line</span>
                                <code className="font-mono text-[#d4d4d8] break-all">
                                  {row.commandLine}
                                </code>
                              </div>
                            )}
                            {row.hostedServices.length > 0 && (
                              <div className="md:col-span-2">
                                <span className="text-[#85858f] block">Hosted services</span>
                                <span className="font-mono text-[#d4d4d8] break-all">
                                  {row.hostedServices.join(', ')}
                                </span>
                              </div>
                            )}
                            {row.description && (
                              <div className="md:col-span-2">
                                <span className="text-[#85858f] block">Description</span>
                                <span className="text-[#d4d4d8]">{row.description}</span>
                              </div>
                            )}
                            {row.finding && (
                              <div className="md:col-span-2">
                                <span
                                  className={`block font-medium ${
                                    row.finding.source === 'manual'
                                      ? 'text-[#60a5fa]'
                                      : 'text-red-400'
                                  }`}
                                >
                                  {row.finding.source === 'manual'
                                    ? 'Manual pick note'
                                    : 'Ollama flag reason'}
                                </span>
                                <span className="text-[#f3f4f6]">{row.finding.reason}</span>
                              </div>
                            )}
                          </div>
                          {actionState?.message && (
                            <p
                              className={
                                actionState.tone === 'error'
                                  ? 'text-red-400'
                                  : actionState.tone === 'success'
                                    ? 'text-emerald-400'
                                    : 'text-[#93c5fd]'
                              }
                            >
                              {actionState.message}
                            </p>
                          )}
                        </td>
                      </tr>
                    )}
                  </Fragment>
                );
              })
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}

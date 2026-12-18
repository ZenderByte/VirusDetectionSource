import { Check, ChevronDown, ChevronRight, Copy } from 'lucide-react';
import { useEffect, useMemo, useState } from 'react';
import { useCopiedState } from '../hooks/useCopiedState';
import { formatBytes } from '../shared/ollamaUtils';
import type { RiskLevel, ScanFinding, SearchEngineId } from '../shared/types';
import { ActionButtons } from './ActionButtons';
import type { RowActionState } from './ActionButtons';
import type { ConfirmRequest } from './ConfirmDialog';

interface FlaggedListProps {
  findings: ScanFinding[];
  searchEngine: SearchEngineId;
  actionStates: Record<string, RowActionState>;
  isProtectedPid: (pid: number | null) => boolean;
  onOpenPath: (key: string, executablePath: string) => void;
  onForceKill: (key: string, pid: number) => void;
  onRemoveFinding: (finding: ScanFinding) => void;
  onRequestConfirm: (request: ConfirmRequest) => void;
  onCopyText: (value: string, label: string) => void;
  onOpenTasklist?: () => void;
  heading?: string;
  subtitle?: string;
}

type RiskFilter = 'all' | RiskLevel | 'manual';

const RISK_META: Record<RiskLevel, { label: string; className: string }> = {
  high: { label: 'High risk', className: 'text-red-400 font-semibold' },
  medium: { label: 'Medium risk', className: 'text-amber-400 font-semibold' },
  low: { label: 'Low risk', className: 'text-[#60a5fa] font-semibold' },
};

export function FlaggedList({
  findings,
  searchEngine,
  actionStates,
  isProtectedPid,
  onOpenPath,
  onForceKill,
  onRemoveFinding,
  onRequestConfirm,
  onCopyText,
  onOpenTasklist,
  heading = 'Flagged entries',
  subtitle,
}: FlaggedListProps) {
  const [riskFilter, setRiskFilter] = useState<RiskFilter>('all');
  const [expandedIds, setExpandedIds] = useState<Set<string>>(() => new Set());
  const { copiedKey: copiedId, markCopied } = useCopiedState<string>();

  useEffect(() => {
    const activeIds = new Set(findings.map((f) => f.id));
    setExpandedIds((prev) => {
      if (prev.size === 0) return prev;
      let changed = false;
      const next = new Set<string>();
      for (const id of prev) {
        if (activeIds.has(id)) next.add(id);
        else changed = true;
      }
      return changed ? next : prev;
    });
  }, [findings]);

  const counts = useMemo(() => {
    let high = 0;
    let medium = 0;
    let low = 0;
    let manual = 0;
    for (const f of findings) {
      if (f.source === 'manual') {
        manual++;
      } else if (f.risk === 'high') {
        high++;
      } else if (f.risk === 'medium') {
        medium++;
      } else {
        low++;
      }
    }
    return { all: findings.length, high, medium, low, manual };
  }, [findings]);

  const visible = useMemo(() => {
    if (riskFilter === 'all') return findings;
    if (riskFilter === 'manual') return findings.filter((f) => f.source === 'manual');
    return findings.filter((f) => f.source !== 'manual' && f.risk === riskFilter);
  }, [findings, riskFilter]);

  const toggleExpanded = (id: string) => {
    setExpandedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const handleCopyName = (finding: ScanFinding) => {
    onCopyText(finding.name, 'Exact name copied');
    markCopied(finding.id);
  };

  return (
    <section aria-labelledby="flagged-heading" data-testid="flagged-section">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4 mb-4">
        <div className="min-w-0 max-w-2xl">
          <div className="flex items-baseline gap-2.5">
            <h2 id="flagged-heading" className="text-lg font-semibold text-[#f3f4f6]">
              {heading}
            </h2>
            <span className="font-mono text-sm tabular-nums text-[#85858f]">
              {findings.length}
            </span>
          </div>
          {subtitle && <p className="text-sm text-[#a1a1aa] mt-1">{subtitle}</p>}
        </div>

        <div className="flex flex-col sm:items-end gap-2 self-start sm:self-auto shrink-0">
          <div
            role="group"
            aria-label="Filter flagged entries"
            className="inline-flex items-center p-1 rounded-lg border border-[#222225] bg-[#0a0a0b] overflow-x-auto max-w-full"
          >
            {(
              [
                { id: 'all', label: 'All', count: counts.all },
                { id: 'high', label: 'High', count: counts.high },
                { id: 'medium', label: 'Medium', count: counts.medium },
                { id: 'low', label: 'Low', count: counts.low },
                { id: 'manual', label: 'Manual', count: counts.manual },
              ] as Array<{ id: RiskFilter; label: string; count: number }>
            ).map((tab) => {
            const active = riskFilter === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                aria-pressed={active}
                onClick={() => setRiskFilter(tab.id)}
                className={`h-8 px-3 rounded-md text-xs font-medium whitespace-nowrap shrink-0 inline-flex items-center gap-1.5 transition-colors duration-150 ${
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
          {onOpenTasklist && (
            <button
              type="button"
              onClick={onOpenTasklist}
              className="text-xs sm:text-sm font-medium text-[#60a5fa] hover:text-[#93c5fd] whitespace-nowrap shrink-0 underline-offset-4 hover:underline"
            >
              Handpick more from tasklist
            </button>
          )}
        </div>
      </div>

      {visible.length === 0 ? (
        <div className="rounded-xl border border-[#222225] bg-[#0a0a0b] px-6 py-10 text-center">
          <p className="text-sm text-[#a1a1aa]">
            No flagged entries match the selected filter.
          </p>
          <button
            type="button"
            onClick={() => setRiskFilter('all')}
            className="mt-3 text-sm font-medium text-[#60a5fa] hover:text-[#93c5fd] underline underline-offset-4"
          >
            Show all {findings.length} flagged entries
          </button>
        </div>
      ) : (
        <div
          className="rounded-xl border border-[#222225] bg-[#0a0a0b] divide-y divide-[#222225]"
          data-testid="flagged-list"
        >
          {visible.map((finding) => {
            const rowKey = finding.pid !== null ? `pid:${finding.pid}` : finding.id;
            const actionState = actionStates[rowKey];
            const riskInfo = RISK_META[finding.risk];
            const isExpanded = expandedIds.has(finding.id);
            const hasExtraDetails = Boolean(
              (finding.commandLine && finding.commandLine !== finding.executablePath) ||
                finding.hostedServices.length > 0
            );

            return (
              <article
                key={finding.id}
                data-testid="flagged-row"
                className="p-4 sm:p-5 flex flex-col lg:flex-row lg:items-start justify-between gap-4 hover:bg-[#0e0e11] transition-colors duration-150"
              >
                <div className="min-w-0 flex-1">
                  <div className="flex items-center gap-2 min-w-0">
                    <h3 className="text-[15px] sm:text-base font-semibold text-[#f3f4f6] break-all">
                      {finding.name}
                    </h3>
                    {finding.displayName && (
                      <span className="text-sm text-[#a1a1aa] truncate">
                        ({finding.displayName})
                      </span>
                    )}
                    <button
                      type="button"
                      onClick={() => handleCopyName(finding)}
                      aria-label={`Copy exact name ${finding.name}`}
                      title="Copy exact name"
                      className="h-7 w-7 inline-flex items-center justify-center rounded-md text-[#85858f] hover:text-[#f3f4f6] hover:bg-[#1a1a1e] shrink-0 transition-colors"
                    >
                      {copiedId === finding.id ? (
                        <Check className="w-3.5 h-3.5 text-emerald-400" aria-hidden="true" />
                      ) : (
                        <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                      )}
                    </button>
                  </div>

                  <div className="mt-1 flex flex-wrap items-center gap-x-2 gap-y-1 text-xs text-[#a1a1aa]">
                    {finding.source === 'manual' ? (
                      <span className="text-[#60a5fa] font-semibold">Manual pick</span>
                    ) : (
                      <span className={riskInfo.className}>{riskInfo.label}</span>
                    )}
                    <span aria-hidden="true" className="text-[#52525b]">
                      ·
                    </span>
                    <span>{finding.kind === 'service' ? 'Service' : 'Process'}</span>
                    <span aria-hidden="true" className="text-[#52525b]">
                      ·
                    </span>
                    <span className="font-mono tabular-nums">
                      {finding.pid !== null ? `PID ${finding.pid}` : 'No active PID'}
                    </span>
                    {finding.memoryBytes !== null && (
                      <>
                        <span aria-hidden="true" className="text-[#52525b]">
                          ·
                        </span>
                        <span className="font-mono tabular-nums">
                          {formatBytes(finding.memoryBytes)}
                        </span>
                      </>
                    )}
                    {finding.user && (
                      <>
                        <span aria-hidden="true" className="text-[#52525b]">
                          ·
                        </span>
                        <span>{finding.user}</span>
                      </>
                    )}
                    {finding.status && !actionState?.terminated && (
                      <>
                        <span aria-hidden="true" className="text-[#52525b]">
                          ·
                        </span>
                        <span>{finding.status}</span>
                      </>
                    )}
                    {actionState?.terminated && (
                      <>
                        <span aria-hidden="true" className="text-[#52525b]">
                          ·
                        </span>
                        <span className="text-emerald-400 font-medium">Terminated</span>
                      </>
                    )}
                    {!finding.matchedInSnapshot && (
                      <>
                        <span aria-hidden="true" className="text-[#52525b]">
                          ·
                        </span>
                        <span className="text-amber-400">Not matched to a local path</span>
                      </>
                    )}
                  </div>

                  <p className="mt-2.5 text-sm text-[#e4e4e7] leading-relaxed max-w-3xl">
                    {finding.reason}
                  </p>

                  <div className="mt-2.5 flex items-center gap-2 text-xs min-w-0">
                    <span className="text-[#85858f] shrink-0">Whereabouts</span>
                    {finding.executablePath ? (
                      <button
                        type="button"
                        onClick={() => onCopyText(finding.executablePath!, 'Path copied')}
                        title={`${finding.executablePath} (click to copy)`}
                        className="font-mono text-[#a1a1aa] hover:text-[#f3f4f6] truncate text-left transition-colors"
                      >
                        {finding.executablePath}
                      </button>
                    ) : (
                      <span className="font-mono text-[#71717a]">
                        Unavailable without elevated access
                      </span>
                    )}
                    {hasExtraDetails && (
                      <button
                        type="button"
                        aria-expanded={isExpanded}
                        onClick={() => toggleExpanded(finding.id)}
                        className="inline-flex items-center gap-0.5 text-[#60a5fa] hover:text-[#93c5fd] whitespace-nowrap shrink-0 ml-1"
                      >
                        {isExpanded ? (
                          <ChevronDown className="w-3.5 h-3.5" aria-hidden="true" />
                        ) : (
                          <ChevronRight className="w-3.5 h-3.5" aria-hidden="true" />
                        )}
                        <span>{isExpanded ? 'Hide details' : 'Details'}</span>
                      </button>
                    )}
                  </div>

                  {isExpanded && hasExtraDetails && (
                    <div className="mt-2.5 pt-2.5 border-t border-[#1c1c20] space-y-1.5 text-xs">
                      {finding.commandLine && (
                        <div>
                          <span className="text-[#85858f] mr-2">Command</span>
                          <code className="font-mono text-[#d4d4d8] break-all">
                            {finding.commandLine}
                          </code>
                        </div>
                      )}
                      {finding.hostedServices.length > 0 && (
                        <div>
                          <span className="text-[#85858f] mr-2">Hosted services</span>
                          <span className="font-mono text-[#d4d4d8] break-all">
                            {finding.hostedServices.join(', ')}
                          </span>
                        </div>
                      )}
                    </div>
                  )}

                  {actionState?.message && (
                    <p
                      role="status"
                      className={`mt-2 text-xs ${
                        actionState.tone === 'error'
                          ? 'text-red-400'
                          : actionState.tone === 'success'
                            ? 'text-emerald-400'
                            : 'text-[#93c5fd]'
                      }`}
                    >
                      {actionState.message}
                    </p>
                  )}
                </div>

                <div className="lg:pt-0.5 shrink-0">
                  <ActionButtons
                    name={finding.name}
                    pid={finding.pid}
                    executablePath={finding.executablePath}
                    searchEngine={searchEngine}
                    isProtectedPid={isProtectedPid(finding.pid)}
                    actionState={actionState}
                    requireConfirmation={finding.source === 'manual'}
                    onRequestConfirm={onRequestConfirm}
                    showFlagButton={finding.source === 'manual'}
                    isFlagged={finding.source === 'manual'}
                    flagSource={finding.source}
                    onToggleFlag={() => onRemoveFinding(finding)}
                    onOpenPath={(p) => onOpenPath(rowKey, p)}
                    onForceKill={(pid) => onForceKill(rowKey, pid)}
                  />
                </div>
              </article>
            );
          })}
        </div>
      )}
    </section>
  );
}

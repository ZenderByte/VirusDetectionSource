import { ExternalLink, X } from 'lucide-react';
import { useEffect, useRef } from 'react';

export interface ConfirmRequest {
  title: string;
  description: string;
  detailLabel?: string;
  detailValue?: string;
  confirmLabel: string;
  tone?: 'primary' | 'danger';
  confirmHref?: string;
  onConfirm?: () => void;
}

interface ConfirmDialogProps {
  request: ConfirmRequest | null;
  onClose: () => void;
}

export function ConfirmDialog({ request, onClose }: ConfirmDialogProps) {
  const cancelBtnRef = useRef<HTMLButtonElement | null>(null);
  const confirmBtnRef = useRef<HTMLButtonElement | null>(null);
  const confirmLinkRef = useRef<HTMLAnchorElement | null>(null);
  const onCloseRef = useRef(onClose);

  useEffect(() => {
    onCloseRef.current = onClose;
  }, [onClose]);

  useEffect(() => {
    if (!request) return;
    if (request.tone === 'danger') {
      cancelBtnRef.current?.focus();
    } else if (request.confirmHref) {
      confirmLinkRef.current?.focus();
    } else {
      confirmBtnRef.current?.focus();
    }
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        onCloseRef.current();
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [request]);

  if (!request) return null;

  const isDanger = request.tone === 'danger';

  const handleConfirmClick = () => {
    const fn = request.onConfirm;
    onClose();
    fn?.();
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-xs"
      onClick={onClose}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby="confirm-dialog-title"
        aria-describedby="confirm-dialog-desc"
        data-testid="confirm-dialog"
        onClick={(e) => e.stopPropagation()}
        className="w-full max-w-md rounded-xl border border-[#38383a] bg-[#0d0d0f] p-6 shadow-2xl space-y-5"
      >
        <div className="flex items-start justify-between gap-4">
          <div className="space-y-1.5 min-w-0">
            <h2
              id="confirm-dialog-title"
              className="text-base font-semibold text-[#f3f4f6] leading-snug"
            >
              {request.title}
            </h2>
            <p
              id="confirm-dialog-desc"
              className="text-sm text-[#a1a1aa] leading-relaxed"
            >
              {request.description}
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close confirmation dialog"
            className="h-8 w-8 inline-flex items-center justify-center rounded-md text-[#85858f] hover:text-[#f3f4f6] hover:bg-[#1a1a1e] shrink-0"
          >
            <X className="w-4 h-4" aria-hidden="true" />
          </button>
        </div>

        {request.detailValue && (
          <div className="rounded-lg border border-[#222225] bg-[#060607] px-3.5 py-2.5 text-xs space-y-0.5">
            {request.detailLabel && (
              <div className="text-[#85858f]">{request.detailLabel}</div>
            )}
            <div className="font-mono text-[#e4e4e7] break-all whitespace-pre-line leading-relaxed">
              {request.detailValue}
            </div>
          </div>
        )}

        <div className="flex items-center justify-end gap-2.5 pt-1">
          <button
            ref={cancelBtnRef}
            type="button"
            onClick={onClose}
            className="h-10 px-4 rounded-lg border border-[#2c2c30] bg-[#141416] text-sm font-medium text-[#e4e4e7] hover:border-[#52525b] hover:text-white whitespace-nowrap shrink-0 transition-colors"
          >
            Cancel
          </button>

          {request.confirmHref ? (
            <a
              ref={confirmLinkRef}
              href={request.confirmHref}
              target="_blank"
              rel="noopener noreferrer"
              onClick={onClose}
              className="h-10 px-4 inline-flex items-center gap-1.5 rounded-lg bg-[#3b82f6] text-sm font-semibold text-white hover:bg-[#2563eb] whitespace-nowrap shrink-0 transition-colors"
            >
              <span>{request.confirmLabel}</span>
              <ExternalLink className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
            </a>
          ) : (
            <button
              ref={confirmBtnRef}
              type="button"
              onClick={handleConfirmClick}
              className={`h-10 px-4 rounded-lg text-sm font-semibold text-white whitespace-nowrap shrink-0 transition-colors ${
                isDanger
                  ? 'bg-red-600 hover:bg-red-700'
                  : 'bg-[#3b82f6] hover:bg-[#2563eb]'
              }`}
            >
              {request.confirmLabel}
            </button>
          )}
        </div>
      </div>
    </div>
  );
}

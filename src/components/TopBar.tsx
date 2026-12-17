import { Menu, ScanSearch, Square, X } from 'lucide-react';
import { useState } from 'react';
import { BrandIcon } from './BrandIcon';
import { BrandWordmark } from './BrandWordmark';

export type ActiveTab = 'virus' | 'tasklist' | 'cleanup' | 'settings';

interface TopBarProps {
  activeTab: ActiveTab;
  flaggedCount: number;
  isScanning: boolean;
  onSelectTab: (tab: ActiveTab) => void;
  onStartScan: () => void;
  onStopScan: () => void;
}

const NAV_ITEMS: Array<{ id: ActiveTab; label: string }> = [
  { id: 'virus', label: 'Virus detection' },
  { id: 'tasklist', label: 'Tasklist' },
  { id: 'cleanup', label: 'Disk cleanup' },
  { id: 'settings', label: 'Settings' },
];

export function TopBar({
  activeTab,
  flaggedCount,
  isScanning,
  onSelectTab,
  onStartScan,
  onStopScan,
}: TopBarProps) {
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const handleNav = (tab: ActiveTab) => {
    onSelectTab(tab);
    setMobileMenuOpen(false);
  };

  const emphasizeHeaderScan = activeTab === 'tasklist' && !isScanning;

  return (
    <header className="sticky top-0 z-30 bg-black/95 backdrop-blur-sm border-b border-[#222225]">
      <div className="max-w-[1360px] mx-auto px-4 sm:px-6 lg:px-8 h-16 flex items-center justify-between gap-4 lg:gap-8">
        {/* Zone 1: Brand mark */}
        <button
          type="button"
          onClick={() => handleNav('virus')}
          aria-label="ZENDERBYTE Virus Detection home"
          className="inline-flex items-center gap-2.5 whitespace-nowrap shrink-0 rounded-lg py-1 pr-1 hover:opacity-90 transition-opacity duration-150"
        >
          <BrandIcon className="w-7 h-7 sm:w-8 sm:h-8 shrink-0" />
          <BrandWordmark size="sm" />
        </button>

        {/* Zone 2: Clean single-line navigation links */}
        <nav
          aria-label="Primary"
          className="hidden lg:flex items-center gap-7 h-full text-sm font-medium"
        >
          {NAV_ITEMS.map((item) => {
            const isActive = activeTab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                aria-current={isActive ? 'page' : undefined}
                onClick={() => handleNav(item.id)}
                className={`relative h-full inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 transition-colors duration-150 ${
                  isActive ? 'text-[#f3f4f6]' : 'text-[#a1a1aa] hover:text-[#f3f4f6]'
                }`}
              >
                <span>{item.label}</span>
                {item.id === 'virus' && flaggedCount > 0 && (
                  <span
                    data-testid="nav-flagged-count"
                    className="font-mono text-xs tabular-nums text-red-400"
                  >
                    {flaggedCount}
                  </span>
                )}
                {isActive && (
                  <span
                    aria-hidden="true"
                    className="absolute inset-x-0 bottom-0 h-[2px] bg-[#3b82f6]"
                  />
                )}
              </button>
            );
          })}
        </nav>

        {/* Zone 3: Single primary action (+ mobile menu trigger) */}
        <div className="flex items-center gap-2 shrink-0">
          {isScanning ? (
            <button
              key="top-stop-scan"
              type="button"
              onClick={onStopScan}
              className="h-9 sm:h-10 px-3 sm:px-4 inline-flex items-center gap-2 rounded-lg text-xs sm:text-sm font-semibold whitespace-nowrap shrink-0 border border-red-500/45 bg-red-500/10 text-red-400 hover:bg-red-600 hover:text-white hover:border-red-600 transition-colors duration-150"
            >
              <Square className="w-3.5 h-3.5 fill-current shrink-0" aria-hidden="true" />
              <span>Stop scan</span>
            </button>
          ) : (
            <button
              key="top-start-scan"
              type="button"
              onClick={onStartScan}
              className={`h-9 sm:h-10 px-3 sm:px-4 inline-flex items-center gap-2 rounded-lg text-xs sm:text-sm font-semibold whitespace-nowrap shrink-0 transition-colors duration-150 ${
                emphasizeHeaderScan
                  ? 'bg-[#3b82f6] text-white hover:bg-[#2563eb]'
                  : 'border border-[#2e2e33] bg-[#0f0f12] text-[#e4e4e7] hover:border-[#3b82f6] hover:text-white'
              }`}
            >
              <ScanSearch className="w-4 h-4 shrink-0" aria-hidden="true" />
              <span className="hidden sm:inline">Scan with Ollama</span>
              <span className="sm:hidden">Scan</span>
            </button>
          )}

          <button
            type="button"
            onClick={() => setMobileMenuOpen((prev) => !prev)}
            aria-expanded={mobileMenuOpen}
            aria-controls="mobile-nav-drawer"
            aria-label={mobileMenuOpen ? 'Close navigation menu' : 'Open navigation menu'}
            className="lg:hidden h-10 w-10 inline-flex items-center justify-center rounded-lg border border-[#2c2c30] bg-[#0f0f12] text-[#e4e4e7] hover:text-white hover:border-[#3f3f46] shrink-0"
          >
            {mobileMenuOpen ? (
              <X className="w-4 h-4" aria-hidden="true" />
            ) : (
              <Menu className="w-4 h-4" aria-hidden="true" />
            )}
          </button>
        </div>
      </div>

      {mobileMenuOpen && (
        <nav
          id="mobile-nav-drawer"
          aria-label="Mobile navigation"
          className="lg:hidden border-t border-[#222225] bg-[#070708] px-4 py-2"
        >
          <div className="flex flex-col divide-y divide-[#1a1a1d]">
            {NAV_ITEMS.map((item) => {
              const isActive = activeTab === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  aria-current={isActive ? 'page' : undefined}
                  onClick={() => handleNav(item.id)}
                  className={`h-11 px-2 flex items-center justify-between text-sm font-medium text-left transition-colors ${
                    isActive ? 'text-[#3b82f6]' : 'text-[#d4d4d8] hover:text-white'
                  }`}
                >
                  <span>{item.label}</span>
                  {item.id === 'virus' && flaggedCount > 0 && (
                    <span className="font-mono text-xs tabular-nums text-red-400">
                      {flaggedCount}
                    </span>
                  )}
                </button>
              );
            })}
          </div>
        </nav>
      )}
    </header>
  );
}

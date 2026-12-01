import React from 'react';

export const DEFAULT_ALPHABET: Record<string, string> = {
  F: 'Failed Login',
  S: 'Successful Login',
  P: 'Port Scanning',
  E: 'Privilege Escalation',
  D: 'Data Transfer',
  X: 'Unauthorized Access',
};

const SYMBOL_BADGE: Record<string, string> = {
  F: 'border-rose-500/40 bg-rose-500/10 text-rose-300',
  S: 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300',
  P: 'border-amber-500/40 bg-amber-500/10 text-amber-300',
  E: 'border-orange-500/40 bg-orange-500/10 text-orange-300',
  D: 'border-cyan-500/40 bg-cyan-500/10 text-cyan-300',
  X: 'border-fuchsia-500/40 bg-fuchsia-500/10 text-fuchsia-300',
};

interface AlphabetLegendProps {
  alphabet?: Record<string, string>;
  onSymbolClick?: (symbol: string) => void;
  compact?: boolean;
}

export const AlphabetLegend: React.FC<AlphabetLegendProps> = ({
  alphabet = DEFAULT_ALPHABET,
  onSymbolClick,
  compact = false,
}) => {
  return (
    <div
      className={`grid gap-2.5 ${
        compact ? 'grid-cols-2 sm:grid-cols-3 lg:grid-cols-6' : 'grid-cols-2 sm:grid-cols-3'
      }`}
    >
      {Object.entries(alphabet).map(([symbol, meaning]) => {
        const badgeStyle =
          SYMBOL_BADGE[symbol] || 'border-slate-600 bg-slate-800 text-slate-200';
        const Tag = onSymbolClick ? 'button' : 'div';
        return (
          <Tag
            key={symbol}
            type={onSymbolClick ? 'button' : undefined}
            onClick={onSymbolClick ? () => onSymbolClick(symbol) : undefined}
            className={`flex items-center gap-2.5 rounded-lg border px-3 py-2 text-left transition ${
              onSymbolClick
                ? 'hover:border-emerald-400/70 hover:bg-slate-800/70 cursor-pointer active:scale-[0.98]'
                : ''
            } border-slate-800 bg-slate-900/70`}
          >
            <span
              className={`flex h-7 w-7 shrink-0 items-center justify-center rounded-md border font-mono text-sm font-bold ${badgeStyle}`}
            >
              {symbol}
            </span>
            <span className="text-xs font-medium text-slate-300 leading-tight">
              {meaning}
            </span>
          </Tag>
        );
      })}
    </div>
  );
};

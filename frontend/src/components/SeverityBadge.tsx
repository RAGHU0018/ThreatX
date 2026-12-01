import React from 'react';
import type { SeverityLevel } from '../types/nids';

const SEVERITY_STYLES: Record<SeverityLevel, string> = {
  Critical: 'bg-rose-500/15 text-rose-300 border-rose-500/40',
  High: 'bg-orange-500/15 text-orange-300 border-orange-500/40',
  Medium: 'bg-amber-500/15 text-amber-300 border-amber-500/40',
  Low: 'bg-cyan-500/15 text-cyan-300 border-cyan-500/40',
};

export const SeverityBadge: React.FC<{ severity: SeverityLevel | string }> = ({ severity }) => {
  const style =
    SEVERITY_STYLES[severity as SeverityLevel] ||
    'bg-slate-500/15 text-slate-300 border-slate-500/40';
  return (
    <span
      className={`inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-semibold border ${style}`}
    >
      {severity}
    </span>
  );
};

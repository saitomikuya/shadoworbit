import type { NodeStatus } from '../types/api';
import { healthLabels, nodeHealth, type Health } from '../utils/health';

const styles: Record<Health, string> = {
  online: 'bg-emerald-50 text-emerald-800 dark:bg-emerald-950 dark:text-emerald-300',
  paused: 'bg-amber-100 text-amber-800 dark:bg-amber-950 dark:text-amber-300',
  offline: 'bg-rose-100 text-rose-800 dark:bg-rose-950 dark:text-rose-300',
  degraded: 'bg-orange-100 text-orange-900 dark:bg-orange-950 dark:text-orange-300',
  maintenance: 'bg-indigo-100 text-indigo-800 dark:bg-indigo-950 dark:text-indigo-300',
  pending: 'bg-sky-100 text-sky-900 dark:bg-sky-950 dark:text-sky-300',
  disabled: 'bg-slate-100 text-slate-700 dark:bg-slate-800 dark:text-slate-300',
};

export function NodeHealthBadge({node}: {node: Parameters<typeof nodeHealth>[0]}) {
  const state = nodeHealth(node);
  return <span className={'inline-flex w-fit shrink-0 whitespace-nowrap rounded-full px-2.5 py-1 text-xs font-medium ' + styles[state]}>
    {healthLabels[state]}
  </span>;
}

export function NodeStatusBadge({ status }: { status: NodeStatus }) {
  if (status === 'online') {
    return (
      <span className="inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-full bg-emerald-100 px-2.5 py-0.5 text-xs font-medium text-emerald-800 dark:bg-emerald-950/80 dark:text-emerald-300 dark:ring-1 dark:ring-emerald-800/70">
        <span className="h-1.5 w-1.5 rounded-full bg-emerald-500 animate-pulse" />
        在线
      </span>
    );
  }
  if (status === 'traffic_paused') {
    return (
      <span className="inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-full bg-amber-100 px-2.5 py-0.5 text-xs font-medium text-amber-800 dark:bg-amber-950/80 dark:text-amber-300 dark:ring-1 dark:ring-amber-800/70">
        <span className="h-1.5 w-1.5 rounded-full bg-amber-500" />
        流量暂停
      </span>
    );
  }
  return (
    <span className="inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-full bg-rose-100 px-2.5 py-0.5 text-xs font-medium text-rose-800 dark:bg-rose-950/80 dark:text-rose-300 dark:ring-1 dark:ring-rose-800/70">
      <span className="h-1.5 w-1.5 rounded-full bg-rose-500" />
      离线
    </span>
  );
}

export function HealthPill({ label, healthy }: { label: string; healthy: boolean }) {
  return (
    <span
      className={`inline-flex shrink-0 items-center gap-1 whitespace-nowrap rounded-md px-2 py-0.5 text-xs font-medium ${
        healthy
          ? 'bg-emerald-50 text-emerald-700 ring-1 ring-emerald-200 dark:bg-emerald-950/60 dark:text-emerald-300 dark:ring-emerald-800/60'
          : 'bg-slate-100 text-slate-500 ring-1 ring-slate-200 dark:bg-slate-800 dark:text-slate-400 dark:ring-slate-700'
      }`}
    >
      <span
        className={`h-1.5 w-1.5 rounded-full ${healthy ? 'bg-emerald-500' : 'bg-slate-400 dark:bg-slate-500'}`}
      />
      {label}
    </span>
  );
}

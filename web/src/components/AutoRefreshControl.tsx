import { useEffect, useRef, useState } from 'react';
import { RefreshCw } from 'lucide-react';

export function AutoRefreshControl({
  onRefresh,
  loading,
  defaultSeconds = 5,
  paused = false,
  lastUpdated,
  compact = false,
}: {
  onRefresh: (silent?: boolean) => void | Promise<void>;
  loading?: boolean;
  defaultSeconds?: 0 | 5 | 10;
  paused?: boolean;
  lastUpdated?: Date | null;
  compact?: boolean;
}) {
  const [intervalSec, setIntervalSec] = useState<0 | 5 | 10>(defaultSeconds);
  const [hidden, setHidden] = useState(() =>
    typeof document !== 'undefined' ? document.hidden : false
  );
  const onRefreshRef = useRef(onRefresh);
  onRefreshRef.current = onRefresh;
  const inFlightRef = useRef(false);

  const runRefresh = (silent: boolean) => {
    if (silent && inFlightRef.current) return;
    inFlightRef.current = true;
    Promise.resolve(onRefreshRef.current(silent)).finally(() => {
      inFlightRef.current = false;
    });
  };

  useEffect(() => {
    const onVisibility = () => {
      const nowHidden = document.hidden;
      setHidden(nowHidden);
      if (!nowHidden && intervalSec > 0 && !paused) {
        runRefresh(true);
      }
    };
    document.addEventListener('visibilitychange', onVisibility);
    return () => document.removeEventListener('visibilitychange', onVisibility);
  }, [intervalSec, paused]);

  useEffect(() => {
    if (intervalSec <= 0 || paused || hidden) return;
    const timer = window.setInterval(() => {
      runRefresh(true);
    }, intervalSec * 1000);
    return () => window.clearInterval(timer);
  }, [intervalSec, paused, hidden]);

  return (
    <div className="flex flex-wrap items-center gap-2">
      {lastUpdated && (
        <span className="hidden text-xs text-slate-400 sm:inline">
          更新于 {lastUpdated.toLocaleTimeString('zh-CN')}
        </span>
      )}
      <div className="inline-flex h-8 max-sm:h-11 items-center rounded-lg border border-slate-300 bg-white px-2 text-xs shadow-sm dark:border-slate-700 dark:bg-slate-800">
        <span
          className={`mr-1.5 h-2 w-2 shrink-0 rounded-full ${
            intervalSec > 0 && !paused && !hidden
              ? 'animate-pulse bg-emerald-500'
              : 'bg-slate-300 dark:bg-slate-600'
          }`}
        />
        <span className={(compact ? 'hidden md:inline ' : '') + 'mr-1 whitespace-nowrap text-slate-500 dark:text-slate-400'}>自动刷新</span>
        <select
          aria-label="自动刷新间隔"
          value={intervalSec}
          onChange={(e) => setIntervalSec(Number(e.target.value) as 0 | 5 | 10)}
          className="h-full bg-transparent font-medium text-slate-700 dark:text-slate-200"
        >
          <option value={5}>5秒</option>
          <option value={10}>10秒</option>
          <option value={0}>关闭</option>
        </select>
      </div>
      <button
        type="button"
        onClick={() => runRefresh(false)}
        className={compact ? "btn-secondary max-md:w-8 max-md:px-0" : "btn-secondary"}
        aria-label="刷新"
        disabled={loading}
      >
        <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
        <span className={compact ? "hidden md:inline" : ""}>刷新</span>
      </button>
    </div>
  );
}

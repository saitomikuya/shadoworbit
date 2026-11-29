import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import { BarChart3, ChevronDown, Info, RefreshCw, TrendingUp } from 'lucide-react';
import { api, ApiError } from '../../api/client';
import type {
  NodeDTO,
  TrafficUsageChartBucket,
  TrafficUsageLog,
  TrafficUsageSummary,
  UserDTO,
} from '../../types/api';
import { useToast } from '../../contexts/ToastContext';
import {
  formatBytes,
  formatDateTimeMinute,
  localDateTimeToRFC3339,
  toLocalDateTimeOffset,
} from '../../utils/format';

const PAGE_SIZE = 100;

function formatBucketLabel(bucket: string, granularity: 'hour' | 'day'): string {
  if (granularity === 'hour' && bucket.length >= 13) {
    // "2026-11-29T08" -> convert UTC hour to local MM-DD HH:00
    const d = new Date(`${bucket}:00:00Z`);
    if (!Number.isNaN(d.getTime())) {
      const m = String(d.getMonth() + 1).padStart(2, '0');
      const day = String(d.getDate()).padStart(2, '0');
      const hh = String(d.getHours()).padStart(2, '0');
      return `${m}-${day} ${hh}:00`;
    }
    return bucket.slice(5).replace('T', ' ') + ':00';
  }
  return bucket.length >= 10 ? bucket.slice(5) : bucket;
}

function TrafficTrendChart({
  buckets,
  granularity,
}: {
  buckets: TrafficUsageChartBucket[];
  granularity: 'hour' | 'day';
}) {
  const [hoveredIdx, setHoveredIdx] = useState<number | null>(null);
  const maxVal = useMemo(
    () => Math.max(1, ...buckets.map((b) => b.total_bytes)),
    [buckets]
  );

  if (buckets.length === 0) {
    return (
      <div className="flex h-44 items-center justify-center text-xs text-slate-400">
        当前时间范围暂无趋势数据
      </div>
    );
  }

  const hovered = hoveredIdx !== null ? buckets[hoveredIdx] : null;
  const step = Math.max(1, Math.ceil(buckets.length / 6));

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
        <div className="flex items-center gap-3 text-slate-500 dark:text-slate-400">
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-sm bg-emerald-500" />
            下载 / Snell
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-sm bg-indigo-500" />
            上传
          </span>
        </div>
        <div className="min-h-[18px] font-mono text-[11px] text-slate-600 dark:text-slate-300">
          {hovered ? (
            <span>
              {formatBucketLabel(hovered.bucket, granularity)} · 合计{' '}
              <strong>{formatBytes(hovered.total_bytes)}</strong>（↓{formatBytes(hovered.rx_bytes)} / ↑
              {formatBytes(hovered.tx_bytes)}）
            </span>
          ) : (
            <span className="text-slate-400">悬停柱状条查看各时段明细</span>
          )}
        </div>
      </div>

      <div className="relative flex h-40 items-end gap-1 rounded-lg bg-slate-50/70 px-2 pt-3 pb-1 dark:bg-slate-800/40">
        {buckets.map((b, idx) => {
          const totalH = Math.max(b.total_bytes > 0 ? 4 : 0, (b.total_bytes / maxVal) * 100);
          const rxRatio = b.total_bytes > 0 ? (b.rx_bytes / b.total_bytes) * 100 : 0;
          const txRatio = b.total_bytes > 0 ? (b.tx_bytes / b.total_bytes) * 100 : 0;
          const isHovered = hoveredIdx === idx;
          return (
            <div
              key={b.bucket}
              onMouseEnter={() => setHoveredIdx(idx)}
              onMouseLeave={() => setHoveredIdx((prev) => (prev === idx ? null : prev))}
              className="group flex h-full min-w-0 flex-1 flex-col justify-end"
            >
              <div
                className={`flex w-full flex-col overflow-hidden rounded-t-sm transition-opacity ${
                  hoveredIdx !== null && !isHovered ? 'opacity-55' : 'opacity-100'
                }`}
                style={{ height: `${totalH}%` }}
              >
                {txRatio > 0 && (
                  <div
                    className="w-full bg-indigo-500 dark:bg-indigo-400"
                    style={{ height: `${txRatio}%` }}
                  />
                )}
                {rxRatio > 0 && (
                  <div
                    className="w-full bg-emerald-500 dark:bg-emerald-400"
                    style={{ height: `${rxRatio}%` }}
                  />
                )}
              </div>
            </div>
          );
        })}
      </div>

      <div className="flex justify-between font-mono text-[10px] text-slate-400">
        {buckets.map((b, idx) =>
          idx === 0 || idx === buckets.length - 1 || idx % step === 0 ? (
            <span key={b.bucket} className="truncate">
              {formatBucketLabel(b.bucket, granularity)}
            </span>
          ) : null
        )}
      </div>
    </div>
  );
}

export function TrafficPage() {
  const toast = useToast();
  const [entries, setEntries] = useState<TrafficUsageLog[]>([]);
  const [summary, setSummary] = useState<TrafficUsageSummary | null>(null);
  const [nodes, setNodes] = useState<NodeDTO[]>([]);
  const [users, setUsers] = useState<UserDTO[]>([]);
  const [loading, setLoading] = useState(true);
  const [loadingMore, setLoadingMore] = useState(false);
  const [hasMore, setHasMore] = useState(false);
  const [nextBefore, setNextBefore] = useState('');
  const [totalStored, setTotalStored] = useState<number | null>(null);
  const [maxEntries, setMaxEntries] = useState<number>(10000);

  const [nodeId, setNodeId] = useState<string>('');
  const [userId, setUserId] = useState<string>('');
  const [fromTime, setFromTime] = useState<string>(() => toLocalDateTimeOffset(-7 * 86400 * 1000));
  const [toTime, setToTime] = useState<string>(() => toLocalDateTimeOffset(60 * 1000));

  const abortRef = useRef<AbortController | null>(null);

  const loadMeta = useCallback(async () => {
    try {
      const [n, u] = await Promise.all([api.listNodes(), api.listUsers()]);
      setNodes(n);
      setUsers(u);
    } catch {
      // ignore meta error
    }
  }, []);

  const buildFilterQuery = useCallback(() => {
    const parsedNodeId = nodeId ? Number(nodeId) : undefined;
    const parsedUserId = userId !== '' ? Number(userId) : undefined;
    const fromISO = fromTime.trim() ? localDateTimeToRFC3339(fromTime) : null;
    const toISO = toTime.trim() ? localDateTimeToRFC3339(toTime) : null;
    return {
      node_id: parsedNodeId && parsedNodeId > 0 ? parsedNodeId : undefined,
      user_id:
        parsedUserId !== undefined && !Number.isNaN(parsedUserId) && parsedUserId >= 0
          ? parsedUserId
          : undefined,
      from: fromISO || undefined,
      to: toISO || undefined,
    };
  }, [fromTime, nodeId, toTime, userId]);

  const loadLogs = useCallback(async () => {
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;

    setLoading(true);
    try {
      const baseQuery = buildFilterQuery();
      const [logsRes, summaryRes] = await Promise.all([
        api.getTrafficLogs(
          {
            ...baseQuery,
            merge: true,
            limit: PAGE_SIZE,
          },
          controller.signal
        ),
        api.getTrafficSummary(baseQuery, controller.signal),
      ]);
      if (controller.signal.aborted) return;
      setEntries(logsRes.items || []);
      setHasMore(Boolean(logsRes.has_more));
      setNextBefore(logsRes.next_before || '');
      setTotalStored(logsRes.total_stored ?? 0);
      setMaxEntries(logsRes.max_entries ?? 10000);
      setSummary(summaryRes);
    } catch (err) {
      if (err instanceof DOMException && err.name === 'AbortError') return;
      toast.error(err instanceof ApiError ? err.message : '加载流量日志失败');
    } finally {
      if (!controller.signal.aborted) {
        setLoading(false);
      }
    }
  }, [buildFilterQuery, toast]);

  const handleLoadMore = async () => {
    if (!hasMore || !nextBefore || loadingMore) return;
    setLoadingMore(true);
    try {
      const baseQuery = buildFilterQuery();
      const res = await api.getTrafficLogs({
        ...baseQuery,
        before: nextBefore,
        merge: true,
        limit: PAGE_SIZE,
      });
      const more = res.items || [];
      setEntries((prev) => [...prev, ...more]);
      const nextCursor = res.next_before || '';
      const canContinue = Boolean(res.has_more) && nextCursor !== '' && nextCursor !== nextBefore;
      setHasMore(canContinue);
      setNextBefore(nextCursor);
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : '加载更多记录失败');
    } finally {
      setLoadingMore(false);
    }
  };

  useEffect(() => {
    void loadMeta();
  }, [loadMeta]);

  useEffect(() => {
    void loadLogs();
    return () => abortRef.current?.abort();
  }, [loadLogs]);

  const hasSnellAdmin = useMemo(
    () =>
      entries.some((e) => e.user_id === 0) ||
      Boolean(summary?.top_users.some((u) => u.id === 0)),
    [entries, summary]
  );

  const applyPresetHours = (hours: number) => {
    setFromTime(toLocalDateTimeOffset(-hours * 3600 * 1000));
    setToTime(toLocalDateTimeOffset(60 * 1000));
  };

  return (
    <div className="space-y-6">
      <div className="admin-sticky-header flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold text-slate-900 dark:text-white">节点流量明细日志</h1>
          <p className="hidden text-sm text-slate-500 dark:text-slate-400 sm:block">
            按节点与用户汇总流量趋势与排行，并合并展示连续使用时段明细
          </p>
        </div>
        <button type="button" onClick={() => void loadLogs()} className="btn-secondary" disabled={loading}>
          <RefreshCw className={`h-4 w-4 ${loading ? 'animate-spin' : ''}`} />
          刷新
        </button>
      </div>

      {/* Filters */}
      <div className="card space-y-3 p-4">
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <div>
            <label className="mb-1 block text-xs font-medium">筛选节点</label>
            <select
              className="input-field"
              value={nodeId}
              onChange={(e) => setNodeId(e.target.value)}
            >
              <option value="">全部节点</option>
              {nodes.map((n) => (
                <option key={n.id} value={String(n.id)}>
                  {n.name} (#{n.id})
                </option>
              ))}
            </select>
          </div>

          <div>
            <label className="mb-1 block text-xs font-medium">筛选用户</label>
            <select
              className="input-field"
              value={userId}
              onChange={(e) => setUserId(e.target.value)}
            >
              <option value="">全部用户</option>
              <option value="0">管理员 (Snell)</option>
              {users.map((u) => (
                <option key={u.id} value={String(u.id)}>
                  {u.username} (#{u.id})
                </option>
              ))}
            </select>
          </div>

          <div>
            <label className="mb-1 block text-xs font-medium">开始时间</label>
            <input
              type="datetime-local"
              className="input-field text-xs"
              value={fromTime}
              onChange={(e) => setFromTime(e.target.value)}
            />
          </div>

          <div>
            <label className="mb-1 block text-xs font-medium">结束时间</label>
            <input
              type="datetime-local"
              className="input-field text-xs"
              value={toTime}
              onChange={(e) => setToTime(e.target.value)}
            />
          </div>
        </div>

        <div className="flex flex-col gap-2.5 border-t border-slate-100 pt-3 dark:border-slate-800 sm:flex-row sm:items-center sm:justify-between">
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="mr-1 text-xs font-medium text-slate-500 dark:text-slate-400">
              快捷范围：
            </span>
            <button type="button" onClick={() => applyPresetHours(1)} className="btn-secondary px-2.5 py-1 text-xs">
              近 1 小时
            </button>
            <button type="button" onClick={() => applyPresetHours(24)} className="btn-secondary px-2.5 py-1 text-xs">
              24 小时
            </button>
            <button type="button" onClick={() => applyPresetHours(24 * 7)} className="btn-secondary px-2.5 py-1 text-xs">
              近 7 天
            </button>
            <button
              type="button"
              onClick={() => {
                setFromTime('');
                setToTime('');
              }}
              className="btn-secondary px-2.5 py-1 text-xs"
            >
              全部
            </button>
          </div>

          <div className="text-xs text-slate-500 dark:text-slate-400">
            {totalStored === null ? (
              <span className="inline-block h-4 w-48 animate-pulse rounded bg-slate-200 align-middle dark:bg-slate-800" />
            ) : (
              <>
                原始分钟日志已保存{' '}
                <strong className="font-mono text-slate-800 dark:text-slate-200">{totalStored}</strong> /{' '}
                <strong className="font-mono text-slate-800 dark:text-slate-200">{maxEntries}</strong> 条（可在{' '}
                <Link to="/admin/settings" className="text-indigo-600 hover:underline dark:text-indigo-400">
                  系统设置
                </Link>{' '}
                中调整上限）
              </>
            )}
          </div>
        </div>
      </div>

      {/* Summary KPIs */}
      <div className="space-y-2">
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-3 sm:gap-4">
          {loading ? (
            [0, 1, 2].map((i) => (
              <div key={i} className="card space-y-2 p-4">
                <div className="h-3.5 w-24 animate-pulse rounded bg-slate-200 dark:bg-slate-800" />
                <div className="h-7 w-32 animate-pulse rounded bg-slate-200 dark:bg-slate-800" />
              </div>
            ))
          ) : (
            <>
              <div className="card p-4">
                <span className="text-xs font-medium text-slate-500">筛选范围下载 / Snell 总计</span>
                <p className="mt-1 font-mono text-xl font-bold text-emerald-600 dark:text-emerald-400">
                  {formatBytes(summary?.total_rx_bytes ?? 0)}
                </p>
              </div>
              <div className="card p-4">
                <span className="text-xs font-medium text-slate-500">筛选范围上传 (SS2022)</span>
                <p className="mt-1 font-mono text-xl font-bold text-indigo-600 dark:text-indigo-400">
                  {formatBytes(summary?.total_tx_bytes ?? 0)}
                </p>
              </div>
              <div className="card p-4">
                <span className="text-xs font-medium text-slate-500">
                  双向合计（已展示 {entries.length}
                  {hasMore ? '+' : ''} 个时段）
                </span>
                <p className="mt-1 font-mono text-xl font-bold text-slate-900 dark:text-white">
                  {formatBytes(summary?.total_bytes ?? 0)}
                </p>
              </div>
            </>
          )}
        </div>
        {hasSnellAdmin && !loading && (
          <p className="flex items-center gap-1.5 text-[11px] text-slate-500 dark:text-slate-400">
            <Info className="h-3.5 w-3.5 shrink-0 text-slate-400" />
            管理员 (Snell) 内核仅上报双向合计总流量，不区分上传/下载，明细表中已合并展示为“总流量”。
          </p>
        )}
      </div>

      {/* Charts Section */}
      {loading ? (
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
          <div className="card h-64 animate-pulse p-5 lg:col-span-2" />
          <div className="card h-64 animate-pulse p-5" />
        </div>
      ) : summary && summary.total_bytes > 0 ? (
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
          <div className="card p-4 sm:p-5 lg:col-span-2">
            <div className="mb-3 flex items-center justify-between">
              <h2 className="flex items-center gap-2 text-sm font-semibold text-slate-900 dark:text-white">
                <TrendingUp className="h-4 w-4 text-indigo-500" />
                {summary.granularity === 'hour' ? '小时级流量趋势' : '每日流量趋势'}
              </h2>
              <span className="text-[11px] text-slate-400">
                共 {summary.buckets.length} 个{summary.granularity === 'hour' ? '小时' : '自然日'}
              </span>
            </div>
            <TrafficTrendChart buckets={summary.buckets} granularity={summary.granularity} />
          </div>

          <div className="card flex flex-col justify-between gap-4 p-4 sm:p-5">
            <div>
              <h3 className="mb-2.5 text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
                Top 节点（点击筛选）
              </h3>
              <div className="space-y-2">
                {summary.top_nodes.slice(0, 5).map((item) => {
                  const pct =
                    summary.total_bytes > 0
                      ? Math.min(100, (item.total_bytes / summary.total_bytes) * 100)
                      : 0;
                  const active = nodeId === String(item.id);
                  return (
                    <button
                      key={item.id}
                      type="button"
                      onClick={() => setNodeId(active ? '' : String(item.id))}
                      className={`block w-full rounded-lg px-2 py-1 text-left transition-colors ${
                        active
                          ? 'bg-indigo-50 ring-1 ring-indigo-300 dark:bg-indigo-950/50 dark:ring-indigo-700'
                          : 'hover:bg-slate-50 dark:hover:bg-slate-800/50'
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2 text-xs">
                        <span className="truncate font-medium text-slate-800 dark:text-slate-200">
                          {item.name}
                        </span>
                        <span className="shrink-0 font-mono text-[11px] text-slate-500">
                          {formatBytes(item.total_bytes)}
                        </span>
                      </div>
                      <div className="mt-1 h-1.5 w-full overflow-hidden rounded-full bg-slate-100 dark:bg-slate-800">
                        <div
                          className="h-full rounded-full bg-sky-500"
                          style={{ width: `${Math.max(3, pct)}%` }}
                        />
                      </div>
                    </button>
                  );
                })}
              </div>
            </div>

            <div>
              <h3 className="mb-2.5 text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
                Top 用户（点击筛选）
              </h3>
              <div className="space-y-2">
                {summary.top_users.slice(0, 5).map((item) => {
                  const pct =
                    summary.total_bytes > 0
                      ? Math.min(100, (item.total_bytes / summary.total_bytes) * 100)
                      : 0;
                  const active = userId === String(item.id);
                  return (
                    <button
                      key={item.id}
                      type="button"
                      onClick={() => setUserId(active ? '' : String(item.id))}
                      className={`block w-full rounded-lg px-2 py-1 text-left transition-colors ${
                        active
                          ? 'bg-indigo-50 ring-1 ring-indigo-300 dark:bg-indigo-950/50 dark:ring-indigo-700'
                          : 'hover:bg-slate-50 dark:hover:bg-slate-800/50'
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2 text-xs">
                        <span className="truncate font-medium text-slate-800 dark:text-slate-200">
                          {item.name}
                        </span>
                        <span className="shrink-0 font-mono text-[11px] text-slate-500">
                          {formatBytes(item.total_bytes)}
                        </span>
                      </div>
                      <div className="mt-1 h-1.5 w-full overflow-hidden rounded-full bg-slate-100 dark:bg-slate-800">
                        <div
                          className="h-full rounded-full bg-violet-500"
                          style={{ width: `${Math.max(3, pct)}%` }}
                        />
                      </div>
                    </button>
                  );
                })}
              </div>
            </div>
          </div>
        </div>
      ) : null}

      {/* Table / Loading Skeleton / Empty */}
      {loading ? (
        <div className="card space-y-3 p-5">
          {[0, 1, 2, 3, 4].map((i) => (
            <div key={i} className="h-9 w-full animate-pulse rounded bg-slate-100 dark:bg-slate-800/70" />
          ))}
        </div>
      ) : entries.length === 0 ? (
        <div className="card flex flex-col items-center justify-center py-14 text-center">
          <BarChart3 className="h-10 w-10 text-slate-300 dark:text-slate-600" />
          <p className="mt-3 text-sm font-medium text-slate-600 dark:text-slate-300">
            当前筛选条件下暂无流量日志
          </p>
          <p className="mt-1 text-xs text-slate-400 dark:text-slate-500">
            当管理员 Snell 或 SS2022 用户通过节点产生流量后，将自动记录并合并连续使用时段。
          </p>
        </div>
      ) : (
        <>
          {/* Mobile Card List */}
          <div className="space-y-3 md:hidden">
            {entries.map((entry) => {
              const startText = formatDateTimeMinute(entry.start_time || entry.log_minute);
              const endText = formatDateTimeMinute(entry.end_time || entry.log_minute);
              const sum = entry.rx_bytes + entry.tx_bytes;
              const isSnellAdmin = entry.user_id === 0;
              return (
                <div
                  key={`${entry.node_id}-${entry.user_id}-${entry.start_time || entry.log_minute}-${entry.id}`}
                  className="card space-y-2.5 p-4 text-xs"
                >
                  <div className="grid grid-cols-2 gap-2 rounded-lg bg-slate-50 p-2 font-mono text-[11px] text-slate-600 dark:bg-slate-800/60 dark:text-slate-300">
                    <div>
                      <span className="block text-[10px] font-sans text-slate-400">开始时间</span>
                      <span>{startText}</span>
                    </div>
                    <div>
                      <span className="block text-[10px] font-sans text-slate-400">结束时间</span>
                      <span>{endText}</span>
                    </div>
                  </div>
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="inline-flex items-center gap-1.5 rounded-md bg-sky-100 px-2 py-0.5 text-[11px] font-semibold text-sky-800 dark:bg-sky-950/70 dark:text-sky-300">
                      {entry.node_name}
                      {entry.region_tag ? ` · ${entry.region_tag}` : ''}
                    </span>
                    <span className="inline-flex items-center rounded-md bg-violet-100 px-2 py-0.5 text-[11px] font-semibold text-violet-700 dark:bg-violet-950/70 dark:text-violet-300">
                      {isSnellAdmin
                        ? entry.username || '管理员 (Snell)'
                        : `${entry.username} (#${entry.user_id})`}
                    </span>
                  </div>
                  <div className="grid grid-cols-3 gap-2 rounded-lg bg-slate-50 p-2.5 dark:bg-slate-800/60">
                    <div>
                      <div className="text-[11px] text-slate-400">下载 (RX)</div>
                      <div className="mt-0.5 font-mono font-semibold text-emerald-600 dark:text-emerald-400">
                        {isSnellAdmin ? <span className="text-slate-400">—</span> : formatBytes(entry.rx_bytes)}
                      </div>
                    </div>
                    <div>
                      <div className="text-[11px] text-slate-400">上传 (TX)</div>
                      <div className="mt-0.5 font-mono font-semibold text-indigo-600 dark:text-indigo-400">
                        {isSnellAdmin ? <span className="text-slate-400">—</span> : formatBytes(entry.tx_bytes)}
                      </div>
                    </div>
                    <div>
                      <div className="text-[11px] text-slate-400">
                        {isSnellAdmin ? '总流量' : '合计'}
                      </div>
                      <div className="mt-0.5 font-mono font-semibold text-slate-900 dark:text-white">
                        {formatBytes(sum)}
                      </div>
                    </div>
                  </div>
                </div>
              );
            })}
          </div>

          {/* Desktop Table */}
          <div className="card hidden overflow-hidden md:block">
            <div className="overflow-x-auto">
              <table className="min-w-full divide-y divide-slate-200 text-sm dark:divide-slate-800">
                <thead className="bg-slate-50 text-left text-xs font-semibold whitespace-nowrap text-slate-500 dark:bg-slate-800/50 dark:text-slate-400">
                  <tr>
                    <th className="px-4 py-3">开始时间</th>
                    <th className="px-4 py-3">结束时间</th>
                    <th className="px-4 py-3">节点</th>
                    <th className="px-4 py-3">用户</th>
                    <th className="px-4 py-3">下载 (RX)</th>
                    <th className="px-4 py-3">上传 (TX)</th>
                    <th className="px-4 py-3">合计</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                  {entries.map((entry) => {
                    const startText = formatDateTimeMinute(entry.start_time || entry.log_minute);
                    const endText = formatDateTimeMinute(entry.end_time || entry.log_minute);
                    const sum = entry.rx_bytes + entry.tx_bytes;
                    const isSnellAdmin = entry.user_id === 0;
                    return (
                      <tr
                        key={`${entry.node_id}-${entry.user_id}-${entry.start_time || entry.log_minute}-${entry.id}`}
                        className="hover:bg-slate-50/70 dark:hover:bg-slate-800/30"
                      >
                        <td className="px-4 py-3 whitespace-nowrap font-mono text-xs text-slate-700 dark:text-slate-300">
                          {startText}
                        </td>
                        <td className="px-4 py-3 whitespace-nowrap font-mono text-xs text-slate-700 dark:text-slate-300">
                          {endText}
                        </td>
                        <td className="px-4 py-3 whitespace-nowrap text-xs font-medium">
                          <span className="text-slate-900 dark:text-white">{entry.node_name}</span>
                          {entry.region_tag && (
                            <span className="ml-2 rounded bg-slate-100 px-1.5 py-0.5 text-[11px] font-semibold uppercase text-slate-600 dark:bg-slate-800 dark:text-slate-300">
                              {entry.region_tag}
                            </span>
                          )}
                        </td>
                        <td className="px-4 py-3 whitespace-nowrap text-xs">
                          <span className="inline-flex items-center gap-1 rounded-md bg-violet-50 px-2 py-0.5 font-medium text-violet-700 dark:bg-violet-950/60 dark:text-violet-300">
                            {isSnellAdmin ? (
                              <span>{entry.username || '管理员 (Snell)'}</span>
                            ) : (
                              <>
                                <span>{entry.username}</span>
                                <span className="font-mono text-[11px] opacity-70">#{entry.user_id}</span>
                              </>
                            )}
                          </span>
                        </td>
                        <td
                          className="px-4 py-3 whitespace-nowrap font-mono text-xs text-emerald-600 dark:text-emerald-400"
                          title={isSnellAdmin ? 'Snell 内核仅统计双向总流量，不区分上下行' : undefined}
                        >
                          {isSnellAdmin ? (
                            <span className="text-slate-400">—</span>
                          ) : (
                            formatBytes(entry.rx_bytes)
                          )}
                        </td>
                        <td
                          className="px-4 py-3 whitespace-nowrap font-mono text-xs text-indigo-600 dark:text-indigo-400"
                          title={isSnellAdmin ? 'Snell 内核仅统计双向总流量，不区分上下行' : undefined}
                        >
                          {isSnellAdmin ? (
                            <span className="text-slate-400">—</span>
                          ) : (
                            formatBytes(entry.tx_bytes)
                          )}
                        </td>
                        <td className="px-4 py-3 whitespace-nowrap font-mono text-xs font-semibold">
                          {formatBytes(sum)}
                          {isSnellAdmin && (
                            <span className="ml-1.5 font-sans text-[10px] font-normal text-slate-400">
                              总计
                            </span>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>

          {hasMore && (
            <div className="flex justify-center pt-1">
              <button
                type="button"
                onClick={() => void handleLoadMore()}
                disabled={loadingMore}
                className="btn-secondary px-5 py-2 text-xs"
              >
                <ChevronDown className="h-4 w-4" />
                {loadingMore ? '正在加载更多...' : '加载更多历史时段'}
              </button>
            </div>
          )}
        </>
      )}
    </div>
  );
}

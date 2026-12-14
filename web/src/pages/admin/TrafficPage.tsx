import { useCallback, useEffect, useMemo, useState } from 'react';
import { BarChart3, ChevronDown, RefreshCw, TrendingUp } from 'lucide-react';
import { api } from '../../api/client';
import type {
  NodeDTO,
  TrafficUsageChartBucket,
  UserDTO,
} from '../../types/api';
import { useToast } from '../../contexts/ToastContext';
import { formatBytes } from '../../utils/format';
import { billingClock, useTrafficHistory } from './useTrafficHistory';

type PresetKey = '1h' | '24h' | '7d' | '30d' | 'all' | 'custom';

function buildPresetFrom(key: Exclude<PresetKey, 'custom'>): string {
  if (key === 'all') return '';
  const now = Date.now();
  if (key === '1h') {
    const snappedMinute = Math.floor(now / 60_000) * 60_000;
    return new Date(snappedMinute - 3600_000).toISOString();
  }
  const snappedHour = Math.floor(now / 3600_000) * 3600_000;
  const hours = key === '24h' ? 24 : key === '7d' ? 24 * 7 : 24 * 30;
  return new Date(snappedHour - hours * 3600_000).toISOString();
}

let cachedMeta: { nodes: NodeDTO[]; users: UserDTO[]; at: number } | null = null;

function formatBucketLabel(bucket: string, granularity: 'hour' | 'day'): string {
  if (granularity === 'hour' && bucket.length >= 13) {
    return bucket.slice(5).replace('T', ' ') + ':00';
  }
  return bucket.length >= 10 ? bucket.slice(5) : bucket;
}

function TrafficTrendChart({
  buckets,
  granularity,
  totalBytes,
  totalRxBytes,
  totalTxBytes,
  adminBytes,
}: {
  buckets: TrafficUsageChartBucket[];
  granularity: 'hour' | 'day';
  totalBytes: number;
  totalRxBytes: number;
  totalTxBytes: number;
  adminBytes: number;
}) {
  const [hoveredIdx, setHoveredIdx] = useState<number | null>(null);
  const maxVal = useMemo(
    () => buckets.reduce((max, b) => Math.max(max, b.total_bytes), 1),
    [buckets]
  );

  const stats = useMemo(() => {
    if (buckets.length === 0) {
      return { avgBytes: 0, activeCount: 0, peakBucket: null as TrafficUsageChartBucket | null, defaultIdx: 0 };
    }
    let peak = buckets[0];
    let activeCount = 0;
    let lastActiveIdx = buckets.length - 1;
    buckets.forEach((b, idx) => {
      if (b.total_bytes > 0) {
        activeCount++;
        lastActiveIdx = idx;
      }
      if (b.total_bytes > peak.total_bytes) {
        peak = b;
      }
    });
    const sum = buckets.reduce((acc, b) => acc + b.total_bytes, 0);
    return {
      avgBytes: Math.round(sum / buckets.length),
      activeCount,
      peakBucket: peak,
      defaultIdx: lastActiveIdx,
    };
  }, [buckets]);

  if (buckets.length === 0) {
    return (
      <div className="flex flex-1 min-h-[14rem] items-center justify-center text-xs text-slate-400">
        当前时间范围暂无趋势数据
      </div>
    );
  }

  const activeIdx = hoveredIdx !== null && buckets[hoveredIdx] ? hoveredIdx : stats.defaultIdx;
  const activeBucket = buckets[activeIdx] ?? buckets[buckets.length - 1];
  const activeUserRx = Math.max(0, activeBucket.rx_bytes - activeBucket.admin_bytes);
  const step = Math.max(1, Math.ceil(buckets.length / 6));

  const userRxTotal = Math.max(0, totalRxBytes - adminBytes);
  const safeTotal = Math.max(1, totalBytes);
  const rxShare = (userRxTotal / safeTotal) * 100;
  const txShare = (totalTxBytes / safeTotal) * 100;
  const adminShare = (adminBytes / safeTotal) * 100;
  const ssShare = Math.min(100, Math.max(0, rxShare + txShare));

  return (
    <div className="flex flex-1 flex-col justify-between gap-3">
      {/* 3-Tile Trend Insights Strip */}
      <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-3">
        <div className="rounded-xl border border-slate-200/80 bg-slate-50/70 px-3 py-2 text-xs dark:border-slate-800 dark:bg-slate-800/40">
          <div className="flex items-center justify-between text-slate-500 dark:text-slate-400">
            <span>{granularity === 'hour' ? '小时均值' : '日均流量'}</span>
            <span className="font-mono text-[11px]">
              活跃 {stats.activeCount}/{buckets.length}
            </span>
          </div>
          <div className="mt-1 font-mono text-sm font-semibold text-slate-900 dark:text-slate-100">
            {formatBytes(stats.avgBytes)}
          </div>
        </div>

        <div className="rounded-xl border border-slate-200/80 bg-slate-50/70 px-3 py-2 text-xs dark:border-slate-800 dark:bg-slate-800/40">
          <div className="flex items-center justify-between text-slate-500 dark:text-slate-400">
            <span>峰值{granularity === 'hour' ? '时段' : '单日'}</span>
            {stats.peakBucket && (
              <span className="font-mono text-[11px] text-indigo-600 dark:text-indigo-400">
                {formatBucketLabel(stats.peakBucket.bucket, granularity)}
              </span>
            )}
          </div>
          <div className="mt-1 font-mono text-sm font-semibold text-slate-900 dark:text-slate-100">
            {formatBytes(stats.peakBucket?.total_bytes ?? 0)}
          </div>
        </div>

        <div className="rounded-xl border border-slate-200/80 bg-slate-50/70 px-3 py-2 text-xs dark:border-slate-800 dark:bg-slate-800/40">
          <div className="flex items-center justify-between text-slate-500 dark:text-slate-400">
            <span>流量构成</span>
            <span className="font-mono text-[11px]">
              用户 {ssShare.toFixed(0)}% · Snell {adminShare.toFixed(0)}%
            </span>
          </div>
          <div className="mt-2 flex h-2 w-full overflow-hidden rounded-full bg-slate-200/80 dark:bg-slate-700/70">
            {rxShare > 0 && (
              <div className="h-full bg-emerald-500" style={{ width: `${rxShare}%` }} />
            )}
            {txShare > 0 && (
              <div className="h-full bg-indigo-500" style={{ width: `${txShare}%` }} />
            )}
            {adminShare > 0 && (
              <div className="h-full bg-amber-500" style={{ width: `${adminShare}%` }} />
            )}
          </div>
        </div>
      </div>

      {/* Flexible Plot Canvas with Y-Axis Scale & Reference Gridlines */}
      <div className="flex flex-1 flex-col justify-end rounded-xl border border-slate-200/70 bg-slate-50/60 p-3 dark:border-slate-800/80 dark:bg-slate-800/35">
        <div className="flex flex-1 min-h-[12.5rem] gap-2">
          {/* Y-Axis Labels */}
          <div className="hidden sm:flex flex-col justify-between py-0.5 text-right font-mono text-[10px] text-slate-400 select-none shrink-0 w-14">
            <span>{formatBytes(maxVal)}</span>
            <span>{formatBytes(Math.round(maxVal * 0.5))}</span>
            <span>0 B</span>
          </div>

          {/* Bars + Horizontal Dashed Grid */}
          <div className="relative flex flex-1 items-end gap-1 sm:gap-1.5 pt-2 pb-0.5">
            <div className="pointer-events-none absolute inset-0 flex flex-col justify-between py-1" aria-hidden>
              <div className="border-t border-dashed border-slate-200/90 dark:border-slate-700/60" />
              <div className="border-t border-dashed border-slate-200/90 dark:border-slate-700/60" />
              <div className="border-t border-slate-200 dark:border-slate-700/80" />
            </div>

            {buckets.map((b, idx) => {
              const totalH = Math.max(b.total_bytes > 0 ? 4 : 0, (b.total_bytes / maxVal) * 100);
              const rxRatio =
                b.total_bytes > 0 ? (Math.max(0, b.rx_bytes - b.admin_bytes) / b.total_bytes) * 100 : 0;
              const txRatio = b.total_bytes > 0 ? (b.tx_bytes / b.total_bytes) * 100 : 0;
              const isSelected = activeIdx === idx;
              const isDimmed = hoveredIdx !== null && hoveredIdx !== idx;
              return (
                <button
                  key={b.bucket}
                  type="button"
                  onClick={() => setHoveredIdx(idx)}
                  onFocus={() => setHoveredIdx(idx)}
                  onBlur={() => setHoveredIdx((prev) => (prev === idx ? null : prev))}
                  onPointerDown={() => setHoveredIdx(idx)}
                  onMouseEnter={() => setHoveredIdx(idx)}
                  onMouseLeave={() => setHoveredIdx((prev) => (prev === idx ? null : prev))}
                  aria-label={`${formatBucketLabel(b.bucket, granularity)} 合计 ${formatBytes(b.total_bytes)}`}
                  className="group relative z-10 flex h-full min-w-0 flex-1 cursor-pointer flex-col justify-end rounded-t border-0 bg-transparent p-0 focus:outline-none"
                >
                  <div
                    className={`flex w-full flex-col overflow-hidden rounded-t-md transition-all ${
                      isDimmed ? 'opacity-50' : 'opacity-100'
                    } ${isSelected ? 'ring-2 ring-indigo-500/60 dark:ring-indigo-400/70' : ''}`}
                    style={{ height: `${totalH}%` }}
                  >
                    {b.admin_bytes > 0 && (
                      <div
                        className="w-full bg-amber-500"
                        style={{ height: `${(b.admin_bytes / b.total_bytes) * 100}%` }}
                      />
                    )}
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
                </button>
              );
            })}
          </div>
        </div>

        <div className="mt-2 flex justify-between sm:pl-16 font-mono text-[10px] text-slate-500 dark:text-slate-400">
          {buckets.map((b, idx) =>
            idx === 0 || idx === buckets.length - 1 || idx % step === 0 ? (
              <span key={b.bucket} className="truncate">
                {formatBucketLabel(b.bucket, granularity)}
              </span>
            ) : null
          )}
        </div>
      </div>

      {/* Persistent Selected / Latest Period Breakdown Footer */}
      <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-slate-200/80 bg-slate-50/80 px-3 py-2 text-xs dark:border-slate-800 dark:bg-slate-800/50">
        <div className="flex items-center gap-2">
          <span className="rounded bg-indigo-50 px-1.5 py-0.5 text-[11px] font-medium text-indigo-700 dark:bg-indigo-950/70 dark:text-indigo-300">
            {hoveredIdx !== null ? '选中时段' : '最近活跃'}
          </span>
          <span className="font-mono font-semibold text-slate-800 dark:text-slate-100">
            {formatBucketLabel(activeBucket.bucket, granularity)}
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-x-4 gap-y-1 font-mono text-xs">
          <span className="text-emerald-600 dark:text-emerald-400">
            下载 ↓ {formatBytes(activeUserRx)}
          </span>
          <span className="text-indigo-600 dark:text-indigo-400">
            上传 ↑ {formatBytes(activeBucket.tx_bytes)}
          </span>
          <span className="text-amber-600 dark:text-amber-400">
            Snell {formatBytes(activeBucket.admin_bytes)}
          </span>
          <span className="font-semibold text-slate-900 dark:text-white">
            合计 {formatBytes(activeBucket.total_bytes)}
          </span>
        </div>
      </div>
    </div>
  );
}

const MIN_MERGED_SESSION_BYTES = 1024 * 1024; // 1 MiB: hide background probes / keepalive noise
const MIN_RAW_MINUTE_BYTES = 100 * 1024; // 100 KiB per minute when viewing unmerged slices
const MIN_RANKING_ITEM_BYTES = 1024 * 1024; // 1 MiB minimum in Top Nodes / Top Users when total >= 1 MiB

export function TrafficPage() {
  const toast = useToast();
  const [nodes, setNodes] = useState<NodeDTO[]>(() => cachedMeta?.nodes ?? []);
  const [users, setUsers] = useState<UserDTO[]>(() => cachedMeta?.users ?? []);
  const [nodeId, setNodeId] = useState('');
  const [userId, setUserId] = useState('');
  const [activePreset, setActivePreset] = useState<PresetKey>('7d');
  const [fromTime, setFromTime] = useState(() => buildPresetFrom('7d'));
  const [toTime, setToTime] = useState('');
  const [merge, setMerge] = useState(true);
  const query = useMemo(() => ({
    node_id: nodeId ? Number(nodeId) : undefined,
    user_id: userId !== '' ? Number(userId) : undefined,
    from: fromTime || undefined,
    to: toTime || undefined,
    merge,
    min_bytes: merge ? MIN_MERGED_SESSION_BYTES : MIN_RAW_MINUTE_BYTES,
  }), [nodeId, userId, fromTime, toTime, merge]);
  const { page, loading, refreshing, loadingMore, failed, loadLogs, handleLoadMore } = useTrafficHistory(query);
  const entries = page?.items ?? [];
  const summary = page?.summary;
  const hasMore = page?.has_more;
  const totalStored = page?.total_stored ?? null;
  const maxEntries = page?.max_entries;
  const [zone, setZone] = useState('');
  useEffect(() => {
    if (page?.billing_zone) setZone(page.billing_zone);
  }, [page?.billing_zone]);
  const formatDateTimeMinute = useMemo(() => billingClock(zone || 'UTC'), [zone]);

  const loadMeta = useCallback(async () => {
    if (cachedMeta && Date.now() - cachedMeta.at < 30_000) return;
    try {
      const [n, u] = await Promise.all([api.listNodes(), api.listUsers()]);
      cachedMeta = { nodes: n, users: u, at: Date.now() };
      setNodes(n);
      setUsers(u);
    } catch {
      if (!cachedMeta) toast.error('暂时无法获取筛选选项');
    }
  }, [toast]);

  useEffect(() => {
    void loadMeta();
  }, [loadMeta]);

  const selectPreset = (key: Exclude<PresetKey, 'custom'>) => {
    setActivePreset(key);
    setFromTime(buildPresetFrom(key));
    setToTime('');
  };

  const matchedLabel =
    page && page.matched >= 0 ? `${entries.length}/${page.matched}` : `${entries.length}`;

  return (
    <div className="space-y-4">
      <div className="admin-sticky-header flex flex-wrap items-center justify-between gap-3">
        <h1 className="text-base sm:text-xl font-bold text-slate-900 dark:text-white">流量统计</h1>
        <button
          type="button"
          onClick={() => void loadLogs()}
          className="btn-secondary"
          disabled={loading || refreshing}
        >
          <RefreshCw className={loading || refreshing ? 'animate-spin' : ''} />
          刷新
        </button>
      </div>

      {/* Compact Filters */}
      <div className="card space-y-2.5 p-3 sm:p-3.5">
        <div className="grid grid-cols-1 gap-2.5 min-[360px]:grid-cols-2 lg:grid-cols-4">
          <div>
            <label htmlFor="traffic-nodeId" className="mb-1 block text-xs font-medium text-slate-600 dark:text-slate-300">筛选节点</label>
            <select
              className="input-field py-1.5 text-xs sm:text-sm"
              id="traffic-nodeId"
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
            <label htmlFor="traffic-userId" className="mb-1 block text-xs font-medium text-slate-600 dark:text-slate-300">筛选用户</label>
            <select
              className="input-field py-1.5 text-xs sm:text-sm"
              id="traffic-userId"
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

          <div className="max-sm:col-span-full">
            <label htmlFor="traffic-fromTime" className="mb-1 block text-xs font-medium text-slate-600 dark:text-slate-300">开始时间</label>
            <input
              type="datetime-local"
              className="input-field py-1.5 text-xs"
              id="traffic-fromTime"
              value={formatDateTimeMinute(fromTime).replace(' ', 'T')}
              onChange={(e) => {
                setActivePreset('custom');
                setFromTime(e.target.value);
              }}
            />
          </div>

          <div className="max-sm:col-span-full">
            <label htmlFor="traffic-toTime" className="mb-1 block text-xs font-medium text-slate-600 dark:text-slate-300">结束时间</label>
            <input
              type="datetime-local"
              className="input-field py-1.5 text-xs"
              id="traffic-toTime"
              value={formatDateTimeMinute(toTime).replace(' ', 'T')}
              onChange={(e) => {
                setActivePreset('custom');
                setToTime(e.target.value);
              }}
            />
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2 border-t border-slate-100 pt-2.5 text-xs dark:border-slate-800">
          <div className="flex flex-wrap items-center gap-1.5">
            {([
              ['1h', '近 1 小时'],
              ['24h', '24 小时'],
              ['7d', '近 7 天'],
              ['30d', '近 30 天'],
              ['all', '全部'],
            ] as const).map(([key, label]) => (
              <button
                key={key}
                type="button"
                onClick={() => selectPreset(key)}
                className={`inline-flex h-8 items-center justify-center rounded-lg border px-3 text-xs font-medium leading-none transition-colors ${
                  activePreset === key
                    ? 'border-indigo-600 bg-indigo-50 text-indigo-700 dark:border-indigo-400 dark:bg-indigo-950/70 dark:text-indigo-300'
                    : 'border-slate-300 bg-white text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700/70'
                }`}
              >
                {label}
              </button>
            ))}
          </div>

          <div className="flex flex-wrap items-center gap-3 text-slate-500 dark:text-slate-400">
            <label className="inline-flex cursor-pointer items-center gap-1.5 text-slate-600 dark:text-slate-300">
              <input type="checkbox" checked={merge} onChange={(event) => setMerge(event.target.checked)} />
              <span>合并 5 分钟内连续记录</span>
            </label>
            {!failed && totalStored !== null && (
              <span className="font-mono text-[11px]">
                {zone || 'UTC'} · 趋势永久保留 · 明细 {totalStored}/{maxEntries}
              </span>
            )}
          </div>
        </div>
      </div>
      {failed ? (
        <div role="alert" className="card flex flex-wrap items-center justify-between gap-3 p-5">
          暂时无法读取流量明细
          <button type="button" className="btn-secondary" onClick={loadLogs}>重新加载</button>
        </div>
      ) : <>
      {/* Compact Summary KPIs */}
      <div className="grid grid-cols-2 gap-2.5 lg:grid-cols-4 sm:gap-3">
        {loading ? (
          [0, 1, 2, 3].map((i) => (
            <div key={i} className="card space-y-1.5 px-3.5 py-3">
              <div className="h-3 w-20 animate-pulse rounded bg-slate-200 dark:bg-slate-800" />
              <div className="h-6 w-28 animate-pulse rounded bg-slate-200 dark:bg-slate-800" />
            </div>
          ))
        ) : (
          <>
            <div className="card px-3.5 py-2.5">
              <span className="text-xs font-medium text-slate-500">普通用户下载</span>
              <p className="mt-0.5 font-mono text-lg font-bold text-emerald-600 dark:text-emerald-400">
                {formatBytes((summary?.total_rx_bytes ?? 0) - (summary?.admin_bytes ?? 0))}
              </p>
            </div>
            <div className="card px-3.5 py-2.5">
              <span className="text-xs font-medium text-slate-500">普通用户上传</span>
              <p className="mt-0.5 font-mono text-lg font-bold text-indigo-600 dark:text-indigo-400">
                {formatBytes(summary?.total_tx_bytes ?? 0)}
              </p>
            </div>
            <div className="card px-3.5 py-2.5" title="管理员 Snell 通道按进程总读写量估算">
              <span className="text-xs font-medium text-slate-500">管理员 · Snell</span>
              <p className="mt-0.5 font-mono text-lg font-bold text-amber-700 dark:text-amber-400">
                {formatBytes(summary?.admin_bytes ?? 0)}
              </p>
            </div>
            <div className="card px-3.5 py-2.5">
              <span className="text-xs font-medium text-slate-500">
                筛选合计 · {matchedLabel} {merge ? '段' : '条'}
              </span>
              <p className="mt-0.5 font-mono text-lg font-bold text-slate-900 dark:text-white">
                {formatBytes(summary?.total_bytes ?? 0)}
              </p>
            </div>
          </>
        )}
      </div>

      {/* Charts Section */}
      {loading ? (
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
          <div className="card h-64 animate-pulse p-5 lg:col-span-2" />
          <div className="card h-64 animate-pulse p-5" />
        </div>
      ) : summary && summary.total_bytes > 0 ? (
        <div className="grid grid-cols-1 items-stretch gap-4 lg:grid-cols-3">
          <div className="card flex flex-col p-4 sm:p-5 lg:col-span-2">
            <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <h2 className="flex items-center gap-2 text-sm font-semibold text-slate-900 dark:text-white">
                  <TrendingUp className="h-4 w-4 text-indigo-500" aria-hidden />
                  {summary.granularity === 'hour' ? '小时级流量趋势' : '每日流量趋势'}
                </h2>
                <span className="rounded-full bg-slate-100 px-2 py-0.5 text-[11px] font-medium text-slate-600 dark:bg-slate-800 dark:text-slate-300">
                  共 {summary.buckets.length} 个{summary.granularity === 'hour' ? '小时' : '自然日'}
                </span>
              </div>

              <div className="flex flex-wrap items-center gap-3 text-xs text-slate-500 dark:text-slate-400">
                <span className="inline-flex items-center gap-1.5">
                  <span className="h-2.5 w-2.5 rounded-sm bg-emerald-500" />
                  下载
                </span>
                <span className="inline-flex items-center gap-1.5">
                  <span className="h-2.5 w-2.5 rounded-sm bg-indigo-500" />
                  上传
                </span>
                <span className="inline-flex items-center gap-1.5">
                  <span className="h-2.5 w-2.5 rounded-sm bg-amber-500" />
                  Snell 估算
                </span>
              </div>
            </div>
            <TrafficTrendChart
              buckets={summary.buckets}
              granularity={summary.granularity}
              totalBytes={summary.total_bytes}
              totalRxBytes={summary.total_rx_bytes}
              totalTxBytes={summary.total_tx_bytes}
              adminBytes={summary.admin_bytes}
            />
          </div>

          <div className="card flex flex-col justify-between gap-4 p-4 sm:p-5">
            <div>
              <div className="mb-2.5 flex items-center justify-between gap-2">
                <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
                  Top 节点（点击筛选）
                </h3>
                {nodeId !== '' && (
                  <button
                    type="button"
                    onClick={() => setNodeId('')}
                    className="text-[11px] font-medium text-indigo-600 hover:underline dark:text-indigo-400"
                  >
                    取消节点筛选
                  </button>
                )}
              </div>
              <div className="space-y-2">
                {summary.top_nodes
                  .filter(
                    (item) =>
                      summary.total_bytes < MIN_RANKING_ITEM_BYTES ||
                      item.total_bytes >= MIN_RANKING_ITEM_BYTES ||
                      nodeId === String(item.id)
                  )
                  .slice(0, 5)
                  .map((item) => {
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
                      className={`block w-full rounded-lg px-2 py-1.5 text-left transition-colors ${
                        active
                          ? 'bg-indigo-50 ring-1 ring-indigo-300 dark:bg-indigo-950/50 dark:ring-indigo-700'
                          : 'hover:bg-slate-50 dark:hover:bg-slate-800/50'
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2 text-xs">
                        <span className="truncate font-medium text-slate-800 dark:text-slate-200">
                          {item.name}
                        </span>
                        <span className="shrink-0 font-mono text-[11px] text-slate-500 dark:text-slate-400">
                          {formatBytes(item.total_bytes)} · {pct.toFixed(0)}%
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

            <div className="border-t border-slate-100 pt-3 dark:border-slate-800/80">
              <div className="mb-2.5 flex items-center justify-between gap-2">
                <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
                  Top 用户（点击筛选）
                </h3>
                {userId !== '' && (
                  <button
                    type="button"
                    onClick={() => setUserId('')}
                    className="text-[11px] font-medium text-indigo-600 hover:underline dark:text-indigo-400"
                  >
                    取消用户筛选
                  </button>
                )}
              </div>
              <div className="space-y-2">
                {summary.top_users
                  .filter(
                    (item) =>
                      summary.total_bytes < MIN_RANKING_ITEM_BYTES ||
                      item.total_bytes >= MIN_RANKING_ITEM_BYTES ||
                      userId === String(item.id)
                  )
                  .slice(0, 5)
                  .map((item) => {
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
                      className={`block w-full rounded-lg px-2 py-1.5 text-left transition-colors ${
                        active
                          ? 'bg-indigo-50 ring-1 ring-indigo-300 dark:bg-indigo-950/50 dark:ring-indigo-700'
                          : 'hover:bg-slate-50 dark:hover:bg-slate-800/50'
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2 text-xs">
                        <span className="truncate font-medium text-slate-800 dark:text-slate-200">
                          {item.name}
                        </span>
                        <span className="shrink-0 font-mono text-[11px] text-slate-500 dark:text-slate-400">
                          {formatBytes(item.total_bytes)} · {pct.toFixed(0)}%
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
                    <th className="px-3.5 py-2.5">开始时间</th>
                    <th className="px-3.5 py-2.5">结束时间</th>
                    <th className="px-3.5 py-2.5">节点</th>
                    <th className="px-3.5 py-2.5">用户</th>
                    <th className="px-3.5 py-2.5">下载 (RX)</th>
                    <th className="px-3.5 py-2.5">上传 (TX)</th>
                    <th className="px-3.5 py-2.5">合计</th>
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
                        <td className="px-3.5 py-2 whitespace-nowrap font-mono text-xs text-slate-700 dark:text-slate-300">
                          {startText}
                        </td>
                        <td className="px-3.5 py-2 whitespace-nowrap font-mono text-xs text-slate-700 dark:text-slate-300">
                          {endText}
                        </td>
                        <td className="px-3.5 py-2 whitespace-nowrap text-xs font-medium">
                          <span className="text-slate-900 dark:text-white">{entry.node_name}</span>
                          {entry.region_tag && (
                            <span className="ml-1.5 rounded bg-slate-100 px-1.5 py-0.5 text-[11px] font-semibold uppercase text-slate-600 dark:bg-slate-800 dark:text-slate-300">
                              {entry.region_tag}
                            </span>
                          )}
                        </td>
                        <td className="px-3.5 py-2 whitespace-nowrap text-xs">
                          <span className="inline-flex items-center gap-1 rounded-md bg-violet-50 px-2 py-0.5 font-medium text-violet-700 dark:bg-violet-950/60 dark:text-violet-300">
                            {isSnellAdmin ? (
                              <span>{entry.username || '管理员 (Snell)'}</span>
                            ) : (
                              <>
                                <span>{entry.username}</span>
                                <span className="font-mono text-[11px]">#{entry.user_id}</span>
                              </>
                            )}
                          </span>
                        </td>
                        <td
                          className="px-3.5 py-2 whitespace-nowrap font-mono text-xs text-emerald-600 dark:text-emerald-400"
                          title={isSnellAdmin ? 'Snell 内核仅统计双向总流量，不区分上下行' : undefined}
                        >
                          {isSnellAdmin ? (
                            <span className="text-slate-400">—</span>
                          ) : (
                            formatBytes(entry.rx_bytes)
                          )}
                        </td>
                        <td
                          className="px-3.5 py-2 whitespace-nowrap font-mono text-xs text-indigo-600 dark:text-indigo-400"
                          title={isSnellAdmin ? 'Snell 内核仅统计双向总流量，不区分上下行' : undefined}
                        >
                          {isSnellAdmin ? (
                            <span className="text-slate-400">—</span>
                          ) : (
                            formatBytes(entry.tx_bytes)
                          )}
                        </td>
                        <td className="px-3.5 py-2 whitespace-nowrap font-mono text-xs font-semibold">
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
                className="btn-secondary px-5"
              >
                <ChevronDown />
                {loadingMore ? '正在加载更多...' : '加载更多历史时段'}
              </button>
            </div>
          )}
        </>
      )}
      </>}
    </div>
  );
}

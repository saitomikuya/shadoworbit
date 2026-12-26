import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  Activity,
  AlertTriangle,
  ArrowDown,
  ArrowRight,
  ArrowUp,
  Bell,
  Server,
  Users,
} from 'lucide-react';
import { api, ApiError } from '../../api/client';
import type { Overview } from '../../types/api';
import { NodeHealthBadge, HealthPill } from '../../components/Badge';
import { AutoRefreshControl } from '../../components/AutoRefreshControl';
import { formatBytes, formatSpeed } from '../../utils/format';

export function OverviewPage() {
  const [overview, setOverview] = useState<Overview>();
  const nodes = overview?.nodes ?? [];
  const health = overview?.scheduler;
  const current = useRef<AbortController>();
  const [loading, setLoading] = useState(true);
  const [lastUpdated, setLastUpdated] = useState<Date | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async (silent = false) => {
    if (silent && current.current) return;
    current.current?.abort();
    const controller = new AbortController();
    current.current = controller;
    if (!silent) setLoading(true);
    try {
      const data = await api.getOverview(controller.signal);
      if (controller.signal.aborted) return;
      setOverview(data);
      setError(data.users && data.webhooks ? null : '部分统计暂不可用，节点状态已更新');
      setLastUpdated(new Date());
    } catch (err) {
      if (!controller.signal.aborted) {
        setError(err instanceof ApiError ? err.message : '加载失败，已保留上次数据');
      }
    } finally {
      if (controller === current.current) {
        current.current = undefined;
        setLoading(false);
      }
    }
  }, []);

  useEffect(() => {
    void load();
    return () => current.current?.abort();
  }, [load]);

  const { onlineCount, pausedCount, offlineCount, rxTotal, txTotal } = useMemo(() => {
    let online = 0, paused = 0, offline = 0, rx = 0, tx = 0;
    for (const n of nodes) {
      if (n.status === 'online') online++;
      else if (n.status === 'traffic_paused') paused++;
      else if (n.status === 'offline') offline++;
      rx += n.rx_bps || 0;
      tx += n.tx_bps || 0;
    }
    return { onlineCount: online, pausedCount: paused, offlineCount: offline, rxTotal: rx, txTotal: tx };
  }, [nodes]);
  const activeUsers = overview?.users?.usable ?? '—';
  const enabledHooks = overview?.webhooks?.enabled ?? '—';
  const isPartialWarning = Boolean(error && overview && (!overview.users || !overview.webhooks));
  const hasSchedulerIssue = Boolean(
    health && (health.failed || health.lag_ms > 5000 || (overview?.pending_batches ?? 0) > 1)
  );

  return (
    <div className="space-y-4">
      <div className="admin-sticky-header flex flex-wrap items-center justify-between gap-2.5">
        <h1 className="text-base sm:text-xl font-bold text-slate-900 dark:text-white">系统概览</h1>
        <AutoRefreshControl
          onRefresh={load}
          loading={loading}
          defaultSeconds={5}
          lastUpdated={lastUpdated}
          compact
        />
      </div>

      {error && (
        <div
          className={`rounded-xl border px-4 py-3 text-sm ${
            isPartialWarning
              ? 'border-amber-200 bg-amber-50 text-amber-800 dark:border-amber-900/60 dark:bg-amber-950/40 dark:text-amber-200'
              : 'border-rose-200 bg-rose-50 text-rose-700 dark:border-rose-900/60 dark:bg-rose-950/50 dark:text-rose-300'
          }`}
        >
          {error}
        </div>
      )}

      <div className="grid grid-cols-2 gap-2.5 sm:gap-3.5 xl:grid-cols-4">
        <Link to="/admin/nodes" className="card p-3 sm:p-4 transition-colors hover:border-indigo-300 dark:hover:border-indigo-700">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-slate-500 dark:text-slate-400">节点在线数</span>
            <Server className="h-4 w-4 shrink-0 text-indigo-500" />
          </div>
          <p className="mt-1.5 text-xl font-bold text-slate-900 dark:text-white">
            {onlineCount} <span className="text-xs font-normal text-slate-500">/ {nodes.length} 在线</span>
          </p>
          <p className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400">
            {pausedCount} 暂停 · {offlineCount} 离线
          </p>
        </Link>

        <Link to="/admin/users" className="card p-3 sm:p-4 transition-colors hover:border-emerald-300 dark:hover:border-emerald-700">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-slate-500 dark:text-slate-400">用户数</span>
            <Users className="h-4 w-4 shrink-0 text-emerald-500" />
          </div>
          <p className="mt-1.5 text-xl font-bold text-slate-900 dark:text-white">
            {activeUsers} <span className="text-xs font-normal text-slate-500">/ {overview?.users?.total ?? '—'} 可用</span>
          </p>
          <p className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400">
            累计已用：{overview?.users ? formatBytes(overview.users.used_bytes) : loading ? '—' : '暂不可用'}
          </p>
        </Link>

        <div className="card p-3 sm:p-4">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-slate-500 dark:text-slate-400">实时总带宽</span>
            <Activity className="h-4 w-4 shrink-0 text-sky-500" />
          </div>
          <div className="mt-1.5 space-y-0.5 font-mono text-xs sm:text-sm font-semibold">
            <div className="flex items-center gap-1.5 text-emerald-600 dark:text-emerald-400">
              <ArrowDown className="h-3.5 w-3.5 shrink-0" /> {formatSpeed(rxTotal)}
            </div>
            <div className="flex items-center gap-1.5 text-indigo-600 dark:text-indigo-400">
              <ArrowUp className="h-3.5 w-3.5 shrink-0" /> {formatSpeed(txTotal)}
            </div>
          </div>
        </div>

        <div className="card p-3 sm:p-4">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-slate-500 dark:text-slate-400">告警通知通道</span>
            <Bell className="h-4 w-4 shrink-0 text-amber-500" />
          </div>
          <p className="mt-1.5 text-xl font-bold text-slate-900 dark:text-white">
            {enabledHooks} <span className="text-xs font-normal text-slate-500">/ {overview?.webhooks?.total ?? '—'} 启用</span>
          </p>
          <Link
            to="/admin/settings?tab=webhooks"
            className="mt-0.5 inline-flex items-center gap-1 text-[11px] font-medium text-indigo-600 hover:underline dark:text-indigo-400"
          >
            管理告警通道 <ArrowRight className="h-3 w-3" />
          </Link>
        </div>
      </div>

      {hasSchedulerIssue && health && (
        <details open className="card border-amber-200 px-4 text-sm text-slate-700 dark:border-amber-900/60 dark:text-slate-200">
          <summary className="cursor-pointer py-2.5 font-medium text-amber-800 dark:text-amber-300">
            运行诊断提醒
            <span className="ml-2 text-xs">
              {health.failed ? '上轮巡检有错误' : health.lag_ms > 5000 ? '巡检延迟' :
                `巡检 ${(health.last_us / 1000).toFixed(1)} ms`}
              {' · '}待确认 {overview?.pending_batches ?? '—'} 批
            </span>
          </summary>
          <div className="grid gap-1.5 border-t border-slate-200 py-2.5 text-xs leading-5 tabular-nums sm:grid-cols-2 dark:border-slate-700">
            <div>调度 · {health.sweeps} 轮，滞后 {(health.lag_ms / 1000).toFixed(1)} 秒</div>
            <div>配置 · 已发送 {health.config_sent} 次，合并 {health.config_merged} 次</div>
            <div>DNS · 待处理 {health.dns_pending} 项，队满 {health.dns_overflow} 次</div>
            <div>数据库 · 写等待 {overview?.database?.writer_wait_ms ?? '—'} ms，事务 {overview?.database?.transactions ?? '—'} 次</div>
          </div>
        </details>
      )}

      {pausedCount > 0 && (
        <div className="flex items-center gap-3 rounded-xl border border-amber-200 bg-amber-50 px-4 py-3 text-sm text-amber-900 dark:border-amber-900/60 dark:bg-amber-950/40 dark:text-amber-200">
          <AlertTriangle className="h-4 w-4 shrink-0 text-amber-600 dark:text-amber-400" />
          <span>
            {pausedCount} 个节点已触发流量保护暂停 ·{' '}
            <Link to="/admin/nodes" className="font-semibold underline">
              前往处理 →
            </Link>
          </span>
        </div>
      )}

      <div className="card overflow-hidden">
        <div className="flex items-center justify-between border-b border-slate-200 px-4 py-3 sm:px-5 sm:py-3.5 dark:border-slate-800">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-white">节点状态快照</h2>
          <Link to="/admin/nodes" className="text-xs font-medium text-indigo-600 hover:underline dark:text-indigo-400">
            前往节点管理 →
          </Link>
        </div>

        {/* Mobile Snapshot Cards */}
        <div className="divide-y divide-slate-100 md:hidden dark:divide-slate-800">
          {nodes.length === 0 ? (
            <div className="px-4 py-8 text-center text-xs text-slate-500">
              暂未添加任何节点。
            </div>
          ) : (
            nodes.map((n) => {
              const isSynced = n.config_revision > 0 && n.reported_config_revision === n.config_revision;
              return (
                <div key={n.id} className="space-y-2.5 p-4 text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex min-w-0 items-center gap-2 font-medium text-slate-900 dark:text-white">
                      <Link
                        to={`/admin/nodes?syncNodeId=${n.id}`}
                        className="truncate text-sm font-semibold hover:text-indigo-600 dark:hover:text-indigo-300"
                      >
                        {n.name}
                      </Link>
                      {n.region_tag && (
                        <span className="shrink-0 rounded bg-slate-100 px-1.5 py-0.5 text-[11px] uppercase text-slate-600 dark:bg-slate-800 dark:text-slate-300">
                          {n.region_tag}
                        </span>
                      )}
                    </div>
                    <div className="flex items-center gap-1.5">
                      <NodeHealthBadge node={n} />
                      {isSynced ? (
                        <span className="inline-flex whitespace-nowrap items-center rounded-full bg-emerald-100 px-2 py-0.5 text-[11px] font-medium text-emerald-800 dark:bg-emerald-950/70 dark:text-emerald-300">
                          已同步
                        </span>
                      ) : (
                        <Link
                          to={`/admin/nodes?syncNodeId=${n.id}`}
                          className="inline-flex whitespace-nowrap items-center gap-1 rounded-full bg-amber-100 px-2 py-0.5 text-[11px] font-medium text-amber-800 dark:bg-amber-950/70 dark:text-amber-300"
                        >
                          去同步 →
                        </Link>
                      )}
                    </div>
                  </div>
                  <div className="flex flex-wrap items-center justify-between gap-2 font-mono text-[11px] text-slate-500 dark:text-slate-400">
                    <span>
                      {n.status === 'online' ? (
                        <>
                          <span className="text-emerald-600 dark:text-emerald-400">↓ {formatSpeed(n.rx_bps)}</span>
                          <span className="mx-1 text-slate-400">/</span>
                          <span className="text-indigo-600 dark:text-indigo-400">↑ {formatSpeed(n.tx_bps)}</span>
                        </>
                      ) : (
                        '离线'
                      )}
                      {n.agent_arch ? ` · ${n.agent_arch}` : ''}
                    </span>
                    <span className="text-slate-600 dark:text-slate-300">
                      ↓ {formatBytes(n.cycle_rx_bytes)} / ↑ {formatBytes(n.cycle_tx_bytes)}
                    </span>
                  </div>
                  {(n.enabled && (n.snell_enabled || n.ss_enabled)) && (
                    <div className="flex flex-wrap gap-1.5 pt-0.5">
                      {n.snell_enabled && <HealthPill label="Snell + ShadowTLS" healthy={n.core_a_healthy} />}
                      {n.ss_enabled && <HealthPill label="sing-box" healthy={n.core_b_healthy} />}
                    </div>
                  )}
                </div>
              );
            })
          )}
        </div>

        {/* Desktop Snapshot Table */}
        <div className="hidden overflow-x-auto md:block">
          <table className="min-w-full divide-y divide-slate-200 text-sm dark:divide-slate-800">
            <thead className="bg-slate-50 text-left text-xs font-semibold whitespace-nowrap text-slate-500 dark:bg-slate-800/50 dark:text-slate-400">
              <tr>
                <th className="px-4 py-2.5">节点</th>
                <th className="px-4 py-2.5">状态</th>
                <th className="px-4 py-2.5">实时速率</th>
                <th className="px-4 py-2.5">代理核心</th>
                <th className="px-4 py-2.5">周期入站 / 出站</th>
                <th className="px-4 py-2.5">配置同步</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
              {nodes.length === 0 ? (
                <tr>
                  <td colSpan={6} className="px-4 py-8 text-center text-xs text-slate-500">
                    暂未添加任何节点。
                  </td>
                </tr>
              ) : (
                nodes.map((n) => {
                  const isSynced = n.config_revision > 0 && n.reported_config_revision === n.config_revision;
                  const online = n.status === 'online';
                  return (
                    <tr key={n.id} className="hover:bg-slate-50/70 dark:hover:bg-slate-800/30">
                      <td className="px-4 py-2 font-medium whitespace-nowrap">
                        <Link
                          to={`/admin/nodes?syncNodeId=${n.id}`}
                          className="hover:text-indigo-600 dark:hover:text-indigo-300"
                        >
                          {n.name}
                        </Link>
                        {n.region_tag && (
                          <span className="ml-1.5 rounded bg-slate-100 px-1.5 py-0.5 text-[11px] uppercase text-slate-600 dark:bg-slate-800 dark:text-slate-300">
                            {n.region_tag}
                          </span>
                        )}
                      </td>
                      <td className="px-4 py-2">
                        <NodeHealthBadge node={n} />
                      </td>
                      <td className="px-4 py-2 font-mono text-xs whitespace-nowrap">
                        {online ? (
                          <>
                            <span className="text-emerald-600 dark:text-emerald-400">↓{formatSpeed(n.rx_bps)}</span>
                            <span className="mx-1 text-slate-400">/</span>
                            <span className="text-indigo-600 dark:text-indigo-400">↑{formatSpeed(n.tx_bps)}</span>
                          </>
                        ) : (
                          <span className="text-slate-400">—</span>
                        )}
                      </td>
                      <td className="px-4 py-2">
                        <div className="flex flex-wrap gap-1.5">
                          {n.enabled && n.snell_enabled && <HealthPill label="Snell + ShadowTLS" healthy={n.core_a_healthy} />}
                          {n.enabled && n.ss_enabled && <HealthPill label="sing-box" healthy={n.core_b_healthy} />}
                        </div>
                      </td>
                      <td className="px-4 py-2 font-mono text-xs whitespace-nowrap">
                        ↓ {formatBytes(n.cycle_rx_bytes)} / ↑ {formatBytes(n.cycle_tx_bytes)}
                      </td>
                      <td className="px-4 py-2 text-xs">
                        {isSynced ? (
                          <span className="inline-flex whitespace-nowrap items-center rounded-full bg-emerald-100 px-2 py-0.5 text-[11px] font-medium text-emerald-800 dark:bg-emerald-950/70 dark:text-emerald-300">
                            已同步
                          </span>
                        ) : (
                          <Link
                            to={`/admin/nodes?syncNodeId=${n.id}`}
                            className="inline-flex whitespace-nowrap items-center gap-1 rounded-full bg-amber-100 px-2 py-0.5 text-[11px] font-medium text-amber-800 hover:bg-amber-200 dark:bg-amber-950/70 dark:text-amber-300 dark:hover:bg-amber-900/70"
                          >
                            去同步 →
                          </Link>
                        )}
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}

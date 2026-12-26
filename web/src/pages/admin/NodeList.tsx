import { createContext, useContext, useLayoutEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import { ChevronDown, CircleAlert, Plus, Search, SlidersHorizontal } from 'lucide-react';
import type { NodeDTO } from '../../types/api';
import { formatBytes, formatDateTimeMinute, formatSpeed } from '../../utils/format';
import { healthLabels, nodeHealth, isIssue } from '../../utils/health';
import { AutoRefreshControl } from '../../components/AutoRefreshControl';
import { Modal } from '../../components/Modal';
import { NodeHealthBadge } from '../../components/Badge';

const filters = {...healthLabels, all: '全部', issues: '异常', unsynced: '待同步'};
type Filter = keyof typeof filters;

type View = {
  search: string;
  status: Filter;
  region: string | null;
  rows: Set<number>;
  groups: Set<number>;
  scrollY: number;
};
const defaults: View = {search: '', status: 'all', region: null, rows: new Set(), groups: new Set(), scrollY: 0};
const NodeListContext = createContext({current: defaults});

// Keep query text (which can contain IP addresses) in this admin session only.
export function NodeListProvider({children}: {children: ReactNode}) {
  const last = useRef(defaults);
  return <NodeListContext.Provider value={last}>{children}</NodeListContext.Provider>;
}

export function synced(n: NodeDTO) {
  return n.config_revision > 0 && n.config_revision === n.reported_config_revision;
}

function toggle(set: Set<number>, id: number) {
  const next = new Set(set);
  if (!next.delete(id)) next.add(id);
  return next;
}

export function useNodeList(nodes: NodeDTO[], loading: boolean, target: number) {
  const last = useContext(NodeListContext);
  const [view, setView] = useState(target ? defaults : last.current);
  const restore = useRef(true);
  const latest = useRef(view);
  // When navigating to /admin/nodes?syncNodeId=X while already mounted, clear filters and reveal target.
  const prevTargetRef = useRef(target);
  useLayoutEffect(() => {
    if (target && target !== prevTargetRef.current) {
      setView(defaults);
      restore.current = true;
    }
    prevTargetRef.current = target;
  }, [target]);
  useLayoutEffect(() => { latest.current = view; }, [view]);
  useLayoutEffect(() => () => { last.current = {...latest.current, scrollY: window.scrollY}; }, [last]);
  useLayoutEffect(() => {
    if (loading || !restore.current) return;
    restore.current = false;
    if (target) document.getElementById('node-' + target)?.scrollIntoView({block: 'center'});
    else window.scrollTo(0, view.scrollY);
  }, [loading, target, view.scrollY]);

  const {search, region, status} = view;
  const data = useMemo(() => {
    const tags = new Map<string, number>();
    const counts = new Map<Filter, number>();
    const add = (filter: Filter) => counts.set(filter, (counts.get(filter) ?? 0) + 1);
    const q = search.toLowerCase().trim();
    const filteredNodes = nodes.filter(n => {
      const tag = n.region_tag.trim();
      const state = nodeHealth(n);
      tags.set(tag, (tags.get(tag) ?? 0) + 1);
      add('all');
      add(state);
      if (isIssue(state)) add('issues');
      if (!synced(n)) add('unsynced');
      if (region !== null && tag !== region) return false;
      if (status === 'issues' ? !isIssue(state) :
        status === 'unsynced' ? synced(n) : status !== 'all' && state !== status) return false;
      return !q || [n.name, tag, n.public_ip, n.public_ipv6, n.custom_entry_host, n.ddns_domain,
        n.lb_group_name, '#' + n.id].join(' ').toLowerCase().includes(q);
    });
    return {
      tags: [...tags].sort(([a], [b]) => a.localeCompare(b, 'zh-CN')), counts, filteredNodes,
      canReorder: !q && region === null && status === 'all',
    };
  }, [nodes, search, region, status]);
  const patch = (edits: Partial<View>) => setView(old => ({...old, ...edits}));
  const clear = () => patch({search: '', status: 'all', region: null});
  return { ...data, view, patch, clear,
    toggleRow: (id: number) => setView(old => ({...old, rows: toggle(old.rows, id)})),
    toggleGroup: (id: number) => setView(old => ({...old, groups: toggle(old.groups, id)})),
  };
}

export function NodeToolbar({list, onAdd, ...refresh}: {
  list: ReturnType<typeof useNodeList>; onAdd: () => void;
} & React.ComponentProps<typeof AutoRefreshControl>) {
  const [open, setOpen] = useState(false);
  const {view: {status, search, region}, filteredNodes, counts, canReorder, patch, clear} = list;
  const issues = status === 'issues';
  const issueCount = counts.get('issues') || 0;
  const selected = region !== null || (!issues && status !== 'all');
  return (
    <>
      <div className="admin-sticky-header node-toolbar space-y-2">
        <div className="flex items-center gap-1.5 sm:gap-2">
          <h1 className="mr-auto text-base font-bold sm:text-xl">节点管理</h1>
          {(issueCount > 0 || issues) && (
            <button type="button" className={'btn-secondary ' + (issues ? 'border-indigo-600 bg-indigo-50 dark:border-indigo-300' : '')}
              onClick={() => patch({status: issues ? 'all' : 'issues'})} aria-pressed={issues}>
              <CircleAlert className="hidden text-rose-700 sm:block dark:text-rose-300"/>
              异常 {issueCount}
            </button>
          )}
          <AutoRefreshControl {...refresh} compact paused={open || refresh.paused}/>
          <button type="button" aria-label="添加节点" className="btn-primary" onClick={onAdd}>
            <Plus aria-hidden/><span>添加<span className="hidden sm:inline">节点</span></span>
          </button>
        </div>
        <div className="flex items-center gap-2">
          <label className="relative min-w-0 flex-1">
            <Search size={15} className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-slate-500 dark:text-slate-400"/>
            <input type="search" aria-label="搜索节点" className="input-field pl-9" placeholder="名称、IP 或域名"
              value={search} onChange={e => patch({search: e.target.value})}/>
          </label>
          <button type="button" className={'btn-secondary ' + (selected ? 'border-indigo-600 text-indigo-700 dark:text-indigo-300' : '')}
            aria-label="筛选节点" aria-haspopup="dialog" onClick={() => setOpen(true)}>
            <SlidersHorizontal />筛选{selected && ' · ' + filteredNodes.length}
          </button>
        </div>
      </div>
      {!canReorder && <div className="flex items-center gap-2 break-all text-sm text-slate-600 dark:text-slate-300">
        {filters[status]} · {region === null ? '全部地区' : region || '未分地区'} · {filteredNodes.length} 个节点
        <button onClick={clear} className="btn-secondary ml-auto shrink-0">清空筛选</button>
      </div>}
      <Modal open={open} title="筛选节点" maxWidthClass="max-w-md" onClose={() => setOpen(false)}
        footer={<><button className="btn-secondary" onClick={clear}>重置</button>
          <button className="btn-primary" onClick={() => setOpen(false)}>查看 {filteredNodes.length} 个节点</button></>}>
        <div className="so-filters">
          <fieldset>
            <legend>节点与配置状态</legend>
            {(['all','online','issues','offline','unsynced','degraded','paused','maintenance','pending','disabled'] as Filter[]).map(key =>
              <button key={key} aria-pressed={status === key} onClick={() => patch({status: key})}>
                {filters[key]} {counts.get(key) || 0}
              </button>)}
          </fieldset>
          <fieldset>
            <legend>地区</legend>
            <button aria-pressed={region === null} onClick={() => patch({region: null})}>全部</button>
            {list.tags.map(([tag, count]) =>
              <button key={tag} aria-pressed={region === tag} onClick={() => patch({region: tag})}>
                {tag || '未分地区'} {count}
              </button>)}
          </fieldset>
        </div>
      </Modal>
    </>
  );
}

const modes = {both: '双向', tx_only: '仅上行', rx_only: '仅下行', max_dir: '取较大方向'};
function usage(n: NodeDTO) {
  const {cycle_rx_bytes: rx, cycle_tx_bytes: tx} = n;
  const values = {both: rx + tx, tx_only: tx, rx_only: rx, max_dir: Math.max(rx, tx)};
  return formatBytes(values[n.traffic_count_mode] ?? rx + tx);
}

export function NodeSummary({node: n, expanded, toggle}: {node: NodeDTO; expanded: boolean; toggle: () => void}) {
  const applied = synced(n);
  const progress = applied ? '已应用' : n.failed_config_revision === n.config_revision && n.config_revision > 0 ? '应用失败' :
    n.sent_config_revision === n.config_revision && n.config_revision > 0 ? '已发送' : '待同步';
  const isOnline = n.status === 'online';
  return (
    <button type="button" className="node-summary" aria-expanded={expanded} aria-controls={'details-' + n.id} onClick={toggle}>
      <span className="node-caption">
        <strong>{n.name}</strong>
        {!!n.meter_interrupted_at && <span className="text-xs text-amber-800 dark:text-amber-300">核对用量</span>}
        {n.region_tag && <span className="rounded bg-slate-100 px-1.5 py-0.5 text-[11px] text-slate-600 dark:bg-slate-800 dark:text-slate-300">{n.region_tag}</span>}
        {n.dns_unlock_enabled && (
          <span
            className={
              n.dns_unlock_mode === 'socks5'
                ? 'rounded bg-violet-100 px-1.5 py-0.5 text-[11px] font-medium text-violet-700 dark:bg-violet-950/60 dark:text-violet-300'
                : 'rounded bg-sky-100 px-1.5 py-0.5 text-[11px] font-medium text-sky-700 dark:bg-sky-950/60 dark:text-sky-300'
            }
            title={
              n.dns_unlock_mode === 'socks5'
                ? `SOCKS5 解锁分流: ${n.socks5_unlock_config?.server || '-'}:${n.socks5_unlock_config?.port || 0}`
                : `DNS 解锁: ${n.dns_unlock_server || '规则匹配'}`
            }
          >
            {n.dns_unlock_mode === 'socks5' ? 'SOCKS5 解锁' : 'DNS 解锁'}
          </span>
        )}
      </span>
      <NodeHealthBadge node={n}/>
      {applied && isOnline ? (
        <span className="whitespace-nowrap font-mono text-xs" title={`配置已同步 (${n.reported_config_revision}/${n.config_revision})`}>
          <span className="text-emerald-600 dark:text-emerald-400">↓{formatSpeed(n.rx_bps)}</span>
          <span className="mx-1 text-slate-400">·</span>
          <span className="text-indigo-600 dark:text-indigo-400">↑{formatSpeed(n.tx_bps)}</span>
        </span>
      ) : (
        <span className={applied ? 'text-xs' : 'text-xs font-medium text-amber-800 dark:text-amber-300'}>
          {progress} {n.reported_config_revision || 0}/{n.config_revision}
        </span>
      )}
      <span title={modes[n.traffic_count_mode]}>周期 {usage(n)}{n.traffic_limit_bytes > 0 ?
        ' / ' + formatBytes(n.traffic_limit_bytes) : n.traffic_threshold_bytes > 0 ? ' · 仅阈值' : ' · 不限'}</span>
      <span className="node-last text-xs text-slate-500 dark:text-slate-400">
        {isOnline && n.uptime_seconds > 0
          ? `CPU ${n.cpu_percent.toFixed(0)}%${n.mem_total_bytes > 0 ? ` · 内存 ${Math.round((n.mem_used_bytes / n.mem_total_bytes) * 100)}%` : ''}`
          : n.last_seen_at
            ? formatDateTimeMinute(n.last_seen_at)
            : '等待首次上报'}
      </span>
      <ChevronDown size={16} className={expanded ? 'rotate-180' : ''} aria-hidden/>
    </button>
  );
}

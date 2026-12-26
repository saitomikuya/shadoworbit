import { useEffect, useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  Activity, ArrowDown, ArrowUp, ChevronDown, CircleAlert, LayoutGrid, List, Megaphone,
  Moon, Orbit, RefreshCw, Search, Server, Shield, SlidersHorizontal, Sun, WifiOff,
} from 'lucide-react';
import { Modal } from '../../components/Modal';
import { useTheme } from '../../contexts/ThemeContext';
import type { PublicNodeView } from '../../types/api';
import { formatBytes, formatSpeed } from '../../utils/format';
import { healthLabels, isIssue, nodeHealth, type Health } from '../../utils/health';
import { StatusNode } from './StatusNode';
import { useStatusFeed } from './useStatusFeed';
import './status.css';

const connectionText = {connecting: '连接中', live: '实时', polling: '定时更新', offline: '连接中断'};
const available: Health[] = ['online', 'pending', 'degraded', 'offline', 'paused', 'maintenance'];

function summarize(nodes: PublicNodeView[], now: number) {
  let online = 0, issues = 0, rx = 0, tx = 0, used = 0, totalRx = 0, totalTx = 0;
  const regions = new Map<string, number>();
  const counts = new Map<Health, number>();
  const rows = nodes.map(n => {
    const region = n.region_tag.trim();
    regions.set(region, (regions.get(region) ?? 0) + 1);
    const health = nodeHealth(n, now);
    counts.set(health, (counts.get(health) ?? 0) + 1);
    if (isIssue(health)) issues++;
    if (n.status === 'online') {
      online++;
      rx += n.rx_bps;
      tx += n.tx_bps;
    }
    used += n.traffic_used_bytes;
    totalRx += n.total_rx_bytes;
    totalTx += n.total_tx_bytes;
    return {node: n, region, health, keywords: (n.name + ' ' + region).toLowerCase()};
  });
  const tags = [...regions].sort(([a], [b]) => a.localeCompare(b, 'zh-CN'));
  return {rows, online, issues, counts, tags, rx, tx, used, totalRx, totalTx};
}

function Summary({stats, privateMode}: {stats: ReturnType<typeof summarize>; privateMode: boolean}) {
  return (
    <section className="so-summary" aria-label="全部节点概览">
      <div className="so-summary-row">
        <div className="so-kpi">
          <span className="so-kpi-icon so-kpi-nodes" aria-hidden><Server size={16}/></span>
          <div>
            <span className="so-kpi-label">在线节点</span>
            <b>{stats.online}<small> / {stats.rows.length}</small></b>
          </div>
        </div>
        <div className="so-kpi">
          <span className="so-kpi-icon so-kpi-rx" aria-hidden><ArrowDown size={16}/></span>
          <div>
            <span className="so-kpi-label">实时下行</span>
            <b>{formatSpeed(stats.rx)}</b>
          </div>
        </div>
        <div className="so-kpi">
          <span className="so-kpi-icon so-kpi-tx" aria-hidden><ArrowUp size={16}/></span>
          <div>
            <span className="so-kpi-label">实时上行</span>
            <b>{formatSpeed(stats.tx)}</b>
          </div>
        </div>
        {!privateMode && (
          <div className="so-kpi so-kpi-traffic">
            <span className="so-kpi-icon so-kpi-vol" aria-hidden><Activity size={16}/></span>
            <div>
              <span className="so-kpi-label">周期已用 <em className="so-kpi-sub">· 累计 {formatBytes(stats.totalRx + stats.totalTx)}</em></span>
              <b>{formatBytes(stats.used)}</b>
            </div>
          </div>
        )}
      </div>
    </section>
  );
}

function Announcement({message}: {message: string}) {
  const [expanded, setExpanded] = useState(false);
  const [overflowing, setOverflowing] = useState(false);
  const textRef = useMemo(() => ({ current: null as HTMLSpanElement | null }), []);
  useEffect(() => {
    const el = textRef.current;
    if (!el || expanded) return;
    setOverflowing(el.scrollHeight > el.clientHeight + 2);
  }, [message, expanded, textRef]);
  if (!overflowing && !expanded) {
    return (
      <div className="so-announcement">
        <Megaphone size={16} aria-hidden/><span ref={el => { textRef.current = el; }}>{message}</span>
      </div>
    );
  }
  return (
    <button type="button" className="so-announcement" aria-expanded={expanded}
      onClick={() => setExpanded(v => !v)}>
      <Megaphone size={16} aria-hidden/><span ref={el => { textRef.current = el; }}>{message}</span>
      <ChevronDown size={16} className="so-chevron" aria-hidden/>
    </button>
  );
}

export function StatusPage() {
  const { theme, toggleTheme } = useTheme();
  const {snapshot, lastUpdated, connection, refreshing, reload} = useStatusFeed();
  const [search, setSearch] = useState('');
  const [issuesOnly, setIssuesOnly] = useState(false);
  const [region, setRegion] = useState<string | null>(null);
  const [state, setState] = useState<Health | null>(null);
  const [filters, setFilters] = useState(false);
  const [table, setTable] = useState(false);
  const [wide, setWide] = useState(() => window.matchMedia('(min-width: 960px)').matches);
  const title = snapshot?.site_title || 'ShadowOrbit';
  useEffect(() => { document.title = title; }, [title]);
  useEffect(() => {
    const mq = window.matchMedia('(min-width: 960px)');
    const resize = () => setWide(mq.matches);
    mq.addEventListener('change', resize);
    return () => mq.removeEventListener('change', resize);
  }, []);

  // Maintenance can expire without telemetry (for example, all nodes offline).
  const [clock, setClock] = useState(0);
  useEffect(() => {
    const now = Date.now();
    let next = Infinity;
    for (const node of snapshot?.nodes ?? []) {
      const until = Date.parse(node.maintenance_until);
      if (until > now) next = Math.min(next, until);
    }
    if (!Number.isFinite(next)) return;
    const timer = window.setTimeout(() => setClock(Date.now()), Math.min(2_000_000_000, next - now + 1));
    return () => window.clearTimeout(timer);
  }, [snapshot, clock]);
  const stats = useMemo(() => summarize(snapshot?.nodes ?? [], Date.now()), [snapshot, clock]);
  const matches = useMemo(() => {
    const q = search.trim().toLowerCase();
    return stats.rows.filter(row =>
      (region === null || row.region === region) &&
      (!issuesOnly || isIssue(row.health)) &&
      (state === null || row.health === state) &&
      (!q || row.keywords.includes(q)));
  }, [stats, search, region, state, issuesOnly]);

  const activeFilters = region !== null || state !== null || issuesOnly || search.trim() !== '';
  const modalFilters = region !== null || state !== null;
  const privateMode = !!snapshot?.percentage_only || !!snapshot?.nodes.some(n => n.percentage_only);
  const asTable = wide && table;
  const clear = () => { setSearch(''); setRegion(null); setState(null); setIssuesOnly(false); };
  const time = lastUpdated?.toLocaleTimeString('zh-CN', {hour12: false});
  const stale = connection === 'offline';
  const rows = matches.map(({node, health}) => (
    <StatusNode key={node.id} node={node} table={asTable} privateMode={privateMode} health={health}/>
  ));
  return (
    <main className="so-status">
      <header className="so-masthead">
        <div className="so-brand" aria-hidden><Orbit size={22}/></div>
        <h1 title={title}>{title}</h1>
        <div className={'so-connection so-' + connection}>
          <span role="status">{connectionText[connection]}</span>
          {!stale && time && <time dateTime={lastUpdated?.toISOString()}>{time}</time>}
        </div>
        <button aria-label="刷新状态" title="刷新状态" onClick={reload} aria-busy={refreshing}>
          <RefreshCw size={18} className={refreshing ? 'motion-safe:animate-spin' : ''}/>
        </button>
        <button aria-label={'切换至' + (theme === 'dark' ? '浅色' : '深色') + '模式'} onClick={toggleTheme}>
          {theme === 'dark' ? <Sun size={19}/> : <Moon size={19}/>}
        </button>
        <Link to="/admin" className="so-admin-link" aria-label="管理后台" title="管理后台">
          <Shield size={17} aria-hidden/>
          <span>管理后台</span>
        </Link>
      </header>

      {stale && (
        <div className="so-lost" role="alert">
          <WifiOff size={18}/><span>{lastUpdated ? '数据可能已过期，上次更新 ' + lastUpdated.toLocaleString('zh-CN') :
            '暂时无法连接，正在自动重试。'}</span>
          <button onClick={reload}>重试</button>
        </div>
      )}
      {!snapshot ? (
        <section className="so-panel so-empty" role="status">
          {stale ? <><WifiOff/>暂未获取到节点状态</> :
            <><RefreshCw className="motion-safe:animate-spin"/>正在获取节点状态…</>}
        </section>
      ) : <>
        {stats.rows.length > 0 && <Summary stats={stats} privateMode={privateMode}/>}
        {snapshot.announcement.trim() && <Announcement message={snapshot.announcement}/>}
        {stats.rows.length === 0 ? (
          <section className="so-panel so-empty"><Server/><h2>暂无公开节点</h2></section>
        ) : (
          <section aria-label="节点状态">
            <div className="so-tools">
              <label className="so-search">
                <Search size={17} aria-hidden/>
                <input type="search" placeholder="搜索节点或地区" aria-label="搜索节点或地区" value={search}
                  onChange={e => setSearch(e.target.value)}/>
              </label>
              {(stats.issues > 0 || issuesOnly) && (
                <button className="so-alerts" aria-pressed={issuesOnly} onClick={() => {
                  setIssuesOnly(v => !v);
                  setState(null);
                }}>
                  <CircleAlert size={16} aria-hidden/>仅看异常 <b>{stats.issues}</b>
                </button>
              )}
              <button aria-label="筛选节点" title="筛选节点" aria-haspopup="dialog"
                className={modalFilters ? 'so-selected' : ''} onClick={() => setFilters(true)}>
                <SlidersHorizontal size={18}/><span>筛选</span>
              </button>
              {wide && <button className="so-view" onClick={() => setTable(v => !(wide && v))}
                aria-label={asTable ? '切换卡片视图' : '切换表格视图'}>
                {asTable ? <LayoutGrid size={18}/> : <List size={18}/>}{asTable ? '卡片' : '表格'}
              </button>}
            </div>
            {activeFilters && (
              <div className="so-active">
                <span>{[
                  issuesOnly ? '仅看异常' : null,
                  region === null ? null : region || '未分地区',
                  state && healthLabels[state],
                  search.trim() ? `“${search.trim()}”` : null,
                ].filter(Boolean).join(' · ')}
                  {' · '}{matches.length} 个节点</span>
                <button onClick={clear}>清空筛选</button>
              </div>
            )}
            {!matches.length ? (
              <div className="so-panel so-empty" role="status">
                <Search/>{issuesOnly && !activeFilters && !search ? '暂无异常节点' : '没有符合条件的节点'}
                <button className="btn-secondary" onClick={clear}>显示全部节点</button>
              </div>
            ) : asTable ? (
              <div className="so-panel so-table"><table aria-label="节点详情">
                <thead><tr><th>节点</th><th>地区</th><th>状态</th><th>下行</th><th>上行</th><th>CPU / 内存</th><th>在线时长</th><th>流量用量</th></tr></thead>
                {rows}
              </table></div>
            ) : <div className="so-cards">{rows}</div>}
            <Modal open={filters} onClose={() => setFilters(false)} title="筛选节点" maxWidthClass="max-w-md"
              footer={<><button className="btn-secondary" onClick={clear}>重置</button>
                <button className="btn-primary" onClick={() => setFilters(false)}>查看 {matches.length} 个节点</button></>}>
              <div className="so-filters">
                <fieldset>
                  <legend>状态</legend>
                  <button aria-pressed={!state && !issuesOnly} onClick={() => {setState(null); setIssuesOnly(false);}}>全部</button>
                  {available.map(key => <button key={key} aria-pressed={state === key}
                    onClick={() => {setState(key); setIssuesOnly(false);}}>{healthLabels[key]} {stats.counts.get(key) || 0}</button>)}
                </fieldset>
                <fieldset>
                  <legend>地区</legend>
                  <button aria-pressed={region === null} onClick={() => setRegion(null)}>全部</button>
                  {stats.tags.map(([key, count]) => <button key={key} aria-pressed={region === key}
                    onClick={() => setRegion(key)}>{key || '未分地区'} {count}</button>)}
                </fieldset>
              </div>
            </Modal>
          </section>
        )}
      </>}
    </main>
  );
}

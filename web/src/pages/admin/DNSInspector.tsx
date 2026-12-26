import { useEffect, useRef, useState } from 'react';
import { Activity } from 'lucide-react';
import { api, ApiError } from '../../api/client';
import type { DNSInspection, NodeDTO } from '../../types/api';

const routes: Record<string, string> = {normal: '普通上游', special: '指定上游', empty: '本地返回空记录', socks5: 'SOCKS5 本地分流 (Snell 80/443)'};

export function DNSInspector() {
  const [open, setOpen] = useState(false);
  const [nodes, setNodes] = useState<NodeDTO[]>([]);
  const [nodesLoading, setNodesLoading] = useState(false);
  const [node, setNode] = useState(0);
  const [domain, setDomain] = useState('');
  const [kind, setKind] = useState('A');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [result, setResult] = useState<DNSInspection>();
  const current = useRef<AbortController>();

  const clear = () => {
    current.current?.abort();
    setBusy(false);
    setError('');
    setResult(undefined);
  };
  useEffect(() => {
    if (!open || nodes.length > 0) return;
    const abort = new AbortController();
    setNodesLoading(true);
    api.listNodes(abort.signal).then((list) => {
      if (abort.signal.aborted) return;
      setNodes(list);
      setNode(list.find(n => n.status === 'online')?.id ?? list[0]?.id ?? 0);
    }).catch(() => {
      if (!abort.signal.aborted) setError('节点列表暂不可用，请稍后重试。');
    }).finally(() => {
      if (!abort.signal.aborted) setNodesLoading(false);
    });
    return () => {abort.abort(); current.current?.abort();};
  }, [open, nodes.length]);

  async function inspect(evict: boolean) {
    if (busy || !node) return;
    clear();
    const controller = new AbortController();
    current.current = controller;
    setBusy(true);
    try {
      const data = await api.inspectDNS(node, {domain: domain.trim(), type: kind, evict}, controller.signal);
      if (!controller.signal.aborted) setResult(data);
    } catch (err) {
      if (!controller.signal.aborted) setError(err instanceof ApiError ? err.message : '未收到诊断结果，请重试。');
    } finally {
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  return (
    <details className="card px-4 text-sm" onToggle={e => {
      const shown = e.currentTarget.open;
      setOpen(shown);
      if (!shown) {clear(); setDomain('');}
    }}>
      <summary className="cursor-pointer py-3 font-semibold">
        <Activity className="mr-2 inline h-4 w-4 text-indigo-600 dark:text-indigo-300" />
        节点 DNS 诊断
      </summary>
      {open && <form onSubmit={e => {e.preventDefault(); void inspect(false);}} className="space-y-3 pb-4" autoComplete="off">
        <p className="text-xs leading-5 text-slate-600 dark:text-slate-300">仅检查本地规则与缓存（不查上游）；留空查统计。</p>
        <div className="grid gap-3 sm:grid-cols-[1fr_1fr_7rem]">
          <label className="min-w-0 text-xs">节点
            <select className="input-field mt-1" value={node} onChange={e => {clear(); setNode(Number(e.target.value));}}>
              {!nodes.length && <option value={0}>{nodesLoading ? '加载节点中…' : '暂无可用节点'}</option>}
              {nodes.map(n => <option key={n.id} value={n.id}>{n.name}{n.status === 'offline' ? ' · 离线' : ''}</option>)}
            </select>
          </label>
          <label className="text-xs">待检查域名
            <input className="input-field mt-1" value={domain} placeholder="example.org" maxLength={253}
              autoCapitalize="none" autoComplete="off" spellCheck={false} onChange={e => {clear(); setDomain(e.target.value);}} />
          </label>
          <label className="text-xs">记录类型
            <select className="input-field mt-1" value={kind} onChange={e => {clear(); setKind(e.target.value);}}>
              {['A','AAAA','HTTPS','SVCB'].map(q => <option key={q}>{q}</option>)}
            </select>
          </label>
        </div>
        <div className="flex flex-wrap gap-2">
          <button className="btn-primary" disabled={!node || busy} type="submit">{busy ? '等待节点…' : domain.trim() ? '预览规则' : '查看统计'}</button>
          {!!domain.trim() && <button className="btn-secondary" type="button" disabled={busy || !result?.cached || result.evicted}
            onClick={() => void inspect(true)}>清除这条缓存</button>}
        </div>
        {error && <p role="alert" className="text-sm text-rose-700 dark:text-rose-300">{error}</p>}
        {result && <div className="space-y-2 rounded-lg bg-slate-50 p-3 text-sm dark:bg-slate-800" role="status">
          {result.route && <p>{routes[result.route] || result.route} · {result.matched ? '命中规则' : '未匹配规则'} · {
            result.evicted ? '已清除，下次由实际查询刷新' : result.cached ? `缓存剩余 ${result.expires_in} 秒` : '无缓存'
          }</p>}
          <p className="text-xs leading-6 tabular-nums">
            配置 v{result.revision} · 查询 {result.queries} 次 · 缓存 {result.capacity ? `${result.entries} / ${result.capacity}` : '已停用'}
            {' · '}命中率 {result.hits + result.misses > 0 ? `${(100 * result.hits / (result.hits + result.misses)).toFixed(1)}%` : '—'}
            {' · '}上游超时 {result.timeouts} 次 · 其他错误 {result.errors} 次
          </p>
        </div>}
      </form>}
    </details>
  );
}

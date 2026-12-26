import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { CloudDownload, Cpu, GitFork, Plus, RefreshCw, Rocket, Trash2 } from 'lucide-react';
import { api, ApiError } from '../../api/client';
import type {
  KernelCatalog,
  KernelName,
  KernelUpdateBatchResult,
  NodeDTO,
} from '../../types/api';
import { useToast } from '../../contexts/ToastContext';
import { Modal } from '../../components/Modal';
import { ConfirmDialog } from '../../components/ConfirmDialog';
import { NodeStatusBadge } from '../../components/Badge';
import { formatBytes, formatDateTime, formatKernelVersion } from '../../utils/format';

function normVer(v?: string | null): string {
  const cleaned = formatKernelVersion(v);
  if (cleaned === '—') return '';
  return cleaned.trim().replace(/^v/i, '').toLowerCase();
}

const stageNames = {
  waiting: '等待前序节点', dispatched: '正在更新', verified: '运行验证通过', inactive: '已安装 · 未启动',
  offline: '节点离线', failed: '更新失败', halted: '已中止',
};
const digestLabels = {project: '项目固定', upstream: '上游摘要', missing: '需手填摘要'};

export function KernelsPage() {
  const toast = useToast();
  const [catalog, setCatalog] = useState<KernelCatalog | null>(null);
  const [nodes, setNodes] = useState<NodeDTO[]>([]);
  const [loading, setLoading] = useState(true);
  const [syncing, setSyncing] = useState(false);

  // Batch update form
  const [selectedNodeIds, setSelectedNodeIds] = useState<number[]>([]);
  const [kernel, setKernel] = useState<KernelName>('sing-box');
  const [version, setVersion] = useState('');
  const [downloadUrl, setDownloadUrl] = useState('');
  const [sha256, setSha256] = useState('');
  const [updating, setUpdating] = useState(false);
  const [batchResult, setBatchResult] = useState<KernelUpdateBatchResult | null>(null);

  // Add custom snell version modal
  const [snellModalOpen, setSnellModalOpen] = useState(false);
  const [snellVer, setSnellVer] = useState('');
  const [snellAmd64, setSnellAmd64] = useState('');
  const [snellArm64, setSnellArm64] = useState('');
  const [snellSaving, setSnellSaving] = useState(false);
  const [deleteSnellVer, setDeleteSnellVer] = useState<string | null>(null);
  const [deleteSnellBusy, setDeleteSnellBusy] = useState(false);
  const autoSyncedRef = useRef(false);
  const [statusError, setStatusError] = useState(false);
  const [confirmUpdateOpen, setConfirmUpdateOpen] = useState(false);
  const pollFailCountRef = useRef(0);
  const skipNextPollRef = useRef(false);

  // Reload the active/last rollout after navigation with backoff on failures.
  useEffect(() => {
    if (updating || (batchResult && !batchResult.active)) return;
    if (skipNextPollRef.current) {
      skipNextPollRef.current = false;
      const timer = window.setTimeout(() => {
        setBatchResult((prev) => (prev ? { ...prev } : prev));
      }, 2000);
      return () => window.clearTimeout(timer);
    }
    const controller = new AbortController();
    let timer: number | undefined;
    let cancelled = false;
    const poll = async () => {
      if (cancelled || document.hidden) {
        if (!cancelled) timer = window.setTimeout(poll, 3000);
        return;
      }
      try {
        const {rollout} = await api.kernelRollout(controller.signal);
        if (controller.signal.aborted || cancelled) return;
        pollFailCountRef.current = 0;
        setStatusError(false);
        setBatchResult(rollout);
        if (rollout && !rollout.active) {
          api.listNodes(controller.signal).then((list) => {
            if (!controller.signal.aborted && !cancelled) setNodes(list);
          }).catch(() => {});
        }
        if (!rollout?.active) return;
        timer = window.setTimeout(poll, 2000);
      } catch {
        if (controller.signal.aborted || cancelled) return;
        setStatusError(true);
        pollFailCountRef.current = Math.min(pollFailCountRef.current + 1, 5);
        const delay = Math.min(30_000, 2000 * 2 ** (pollFailCountRef.current - 1));
        timer = window.setTimeout(poll, delay);
      }
    };
    void poll();
    return () => {
      cancelled = true;
      controller.abort();
      window.clearTimeout(timer);
    };
  }, [updating, batchResult?.id, batchResult?.active]);


  const openSnellModal = () => {
    setSnellVer('');
    setSnellAmd64('');
    setSnellArm64('');
    setSnellModalOpen(true);
  };

  const closeSnellModal = () => {
    setSnellModalOpen(false);
    setSnellVer('');
    setSnellAmd64('');
    setSnellArm64('');
  };

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const [cat, nList] = await Promise.all([api.getKernels(), api.listNodes()]);
      setCatalog(cat);
      setNodes(nList);
      setVersion((prev) => {
        if (prev) return prev;
        const first = cat['sing-box']?.[0]?.version || '';
        return first;
      });
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : '加载内核版本目录失败');
    } finally {
      setLoading(false);
    }
  }, [toast]);

  useEffect(() => {
    void load();
  }, [load]);

  useEffect(() => {
    if (!catalog || autoSyncedRef.current) return;
    if ((catalog['sing-box']?.length ?? 0) === 0 && (catalog['shadow-tls']?.length ?? 0) === 0) {
      autoSyncedRef.current = true;
      void (async () => {
        setSyncing(true);
        try {
          const cat = await api.syncKernels();
          setCatalog(cat);
          setVersion((prev) => prev || cat['sing-box']?.[0]?.version || '');
        } catch {
          // ignore silent cold-start sync failure; manual sync button remains available
        } finally {
          setSyncing(false);
        }
      })();
    }
  }, [catalog]);

  const latestVersions = useMemo(
    () => ({
      'sing-box': catalog?.['sing-box']?.[0]?.version || '',
      'shadow-tls': catalog?.['shadow-tls']?.[0]?.version || '',
      'snell-server': catalog?.['snell-server']?.[0]?.version || '',
    }),
    [catalog]
  );

  const isOutdated = useCallback(
    (k: KernelName, reported?: string | null) => {
      const target = normVer(latestVersions[k]);
      const current = normVer(reported);
      return Boolean(target && current && target !== current);
    },
    [latestVersions]
  );

  const outdatedNodeIds = useMemo(() => {
    return nodes
      .filter((n) => {
        const rep =
          kernel === 'sing-box'
            ? n.reported_versions?.sing_box
            : kernel === 'shadow-tls'
              ? n.reported_versions?.shadow_tls
              : n.reported_versions?.snell_server;
        return isOutdated(kernel, rep);
      })
      .map((n) => n.id);
  }, [nodes, kernel, isOutdated]);

  const handleKernelChange = (nextKernel: KernelName) => {
    setKernel(nextKernel);
    setDownloadUrl('');
    setSha256('');
    if (!catalog) {
      setVersion('');
      return;
    }
    if (nextKernel === 'sing-box') {
      setVersion(catalog['sing-box']?.[0]?.version || '');
    } else if (nextKernel === 'shadow-tls') {
      setVersion(catalog['shadow-tls']?.[0]?.version || '');
    } else {
      setVersion(catalog['snell-server']?.[0]?.version || '');
    }
  };

  const handleSync = async () => {
    setSyncing(true);
    try {
      const cat = await api.syncKernels();
      setCatalog(cat);
      toast.success('已从 GitHub 同步最新版本信息');
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : 'GitHub 版本同步失败');
    } finally {
      setSyncing(false);
    }
  };

  const handleAddSnell = async (e: React.FormEvent) => {
    e.preventDefault();
    const urls: Record<string, string> = {};
    if (snellAmd64.trim()) urls.amd64 = snellAmd64.trim();
    if (snellArm64.trim()) urls.arm64 = snellArm64.trim();
    if (!snellVer.trim() || Object.keys(urls).length === 0) {
      toast.error('请填写版本号并至少提供一个架构的下载地址');
      return;
    }
    setSnellSaving(true);
    try {
      await api.addSnellVersion({ version: snellVer.trim(), urls });
      toast.success(`已添加 snell-server ${snellVer.trim()}`);
      setSnellModalOpen(false);
      setSnellVer('');
      setSnellAmd64('');
      setSnellArm64('');
      await load();
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : '添加 snell 版本失败');
    } finally {
      setSnellSaving(false);
    }
  };

  const handleDeleteSnellConfirm = async () => {
    if (!deleteSnellVer) return;
    setDeleteSnellBusy(true);
    try {
      await api.deleteSnellVersion(deleteSnellVer);
      toast.success(`已删除 snell-server ${deleteSnellVer}`);
      setDeleteSnellVer(null);
      await load();
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : '删除 snell 版本失败');
    } finally {
      setDeleteSnellBusy(false);
    }
  };

  const handleBatchUpdate = (e: React.FormEvent) => {
    e.preventDefault();
    if (selectedNodeIds.length === 0) {
      toast.error('请至少选择一个节点');
      return;
    }
    if (!version.trim()) {
      toast.error('请填写目标版本号');
      return;
    }
    const cleanSha = sha256.trim();
    if (downloadUrl.trim() && !/^[a-f0-9]{64}$/i.test(cleanSha)) {
      toast.error('自定义下载地址须填写相同架构的 SHA-256');
      return;
    }
    setConfirmUpdateOpen(true);
  };

  const executeBatchUpdate = async () => {
    setConfirmUpdateOpen(false);
    setUpdating(true);
    setBatchResult(null);
    try {
      const res = await api.updateKernels({
        node_ids: selectedNodeIds,
        kernel,
        version: version.trim(),
        download_url: downloadUrl.trim() || undefined,
        sha256: sha256.trim() || undefined,
      });
      if (res.active) skipNextPollRef.current = true;
      setBatchResult(res);
      if (res.dispatched.length > 0 && res.failed.length === 0) {
        toast.success(`已开始逐台更新 ${kernel} ${version.trim()}，请查看下方验证结果`);
      } else if (res.dispatched.length > 0) {
        toast.info(
          `已向 ${res.dispatched.length} 个节点下发任务，${res.failed.length} 个节点失败或离线`
        );
      } else {
        toast.error('未成功下发到任何节点，请查看下方逐节点结果');
      }
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : '内核更新请求失败');
    } finally {
      setUpdating(false);
    }
  };

  const lbClusters = useMemo(() => {
    const map = new Map<number, { id: number; name: string; memberIds: number[] }>();
    for (const n of nodes) {
      if (n.lb_group_id && n.lb_group_id > 0) {
        const existing = map.get(n.lb_group_id);
        if (existing) {
          existing.memberIds.push(n.id);
        } else {
          map.set(n.lb_group_id, {
            id: n.lb_group_id,
            name: n.lb_group_name || `集群 #${n.lb_group_id}`,
            memberIds: [n.id],
          });
        }
      }
    }
    return Array.from(map.values());
  }, [nodes]);

  const toggleNode = (id: number) => {
    setSelectedNodeIds((prev) =>
      prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]
    );
  };

  const toggleCluster = (memberIds: number[]) => {
    setSelectedNodeIds((prev) => {
      const prevSet = new Set(prev);
      const allSelected = memberIds.every((id) => prevSet.has(id));
      if (allSelected) {
        const removeSet = new Set(memberIds);
        return prev.filter((id) => !removeSet.has(id));
      }
      return Array.from(new Set([...prev, ...memberIds]));
    });
  };

  const availableVersions =
    !catalog
      ? []
      : kernel === 'sing-box'
        ? catalog['sing-box'].map((r) => r.version)
        : kernel === 'shadow-tls'
          ? catalog['shadow-tls'].map((r) => r.version)
          : catalog['snell-server'].map((s) => s.version);

  const nodeNameMap = useMemo(() => new Map(nodes.map((n) => [n.id, n.name])), [nodes]);
  const nodeNameById = (id: number) => nodeNameMap.get(id) || `节点 #${id}`;

  return (
    <div className="space-y-4">
      <div className="admin-sticky-header flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-baseline gap-2.5">
          <h1 className="text-base sm:text-xl font-bold text-slate-900 dark:text-white">内核管理</h1>
          {catalog?.synced_at && (
            <span className="hidden text-xs text-slate-400 sm:inline">
              同步于 {formatDateTime(catalog.synced_at)}
            </span>
          )}
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button type="button" onClick={() => void load()} className="btn-secondary" disabled={loading}>
            <RefreshCw className={`h-4 w-4 ${loading ? 'animate-spin' : ''}`} />
            刷新
          </button>
          <button type="button" onClick={() => void handleSync()} className="btn-primary" disabled={syncing}>
            <CloudDownload className={`h-4 w-4 ${syncing ? 'animate-bounce' : ''}`} />
            {syncing ? '正在同步 GitHub...' : '同步 GitHub 版本'}
          </button>
        </div>
      </div>

      {/* OTA Upgrade Dispatcher */}
      <form onSubmit={handleBatchUpdate} className="card space-y-4 p-5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="flex items-center gap-2 text-sm font-semibold text-slate-900 dark:text-white">
            <Rocket className="h-4 w-4 text-indigo-500" />
            批量下发内核升级（已选 {selectedNodeIds.length} 个节点）
          </h2>
          <div className="flex flex-wrap items-center gap-3 text-xs">
            {outdatedNodeIds.length > 0 && (
              <button
                type="button"
                onClick={() => setSelectedNodeIds(outdatedNodeIds)}
                className="rounded-md bg-amber-50 px-2 py-0.5 font-medium text-amber-700 ring-1 ring-amber-200 hover:bg-amber-100 dark:bg-amber-950/60 dark:text-amber-300 dark:ring-amber-800/70"
              >
                勾选可升级节点 ({outdatedNodeIds.length})
              </button>
            )}
            <button
              type="button"
              onClick={() => setSelectedNodeIds(nodes.map((n) => n.id))}
              className="text-indigo-600 hover:underline dark:text-indigo-400"
            >
              全选
            </button>
            <button
              type="button"
              onClick={() => setSelectedNodeIds([])}
              className="text-slate-500 hover:underline"
            >
              清空
            </button>
          </div>
        </div>

        {lbClusters.length > 0 && (
          <div className="flex flex-wrap items-center gap-1.5 rounded-lg bg-slate-50 px-3 py-2 text-xs dark:bg-slate-800/50">
            <span className="inline-flex items-center gap-1 font-medium text-slate-500 dark:text-slate-400">
              <GitFork className="h-3.5 w-3.5 text-indigo-500" />
              集群快捷勾选：
            </span>
            {lbClusters.map((c) => {
              const selectedCount = c.memberIds.filter((id) => selectedNodeIds.includes(id)).length;
              const allSelected = selectedCount === c.memberIds.length && c.memberIds.length > 0;
              return (
                <button
                  key={c.id}
                  type="button"
                  onClick={() => toggleCluster(c.memberIds)}
                  className={`inline-flex items-center gap-1 rounded-md px-2 py-0.5 font-medium transition-colors ${
                    allSelected
                      ? 'bg-indigo-600 text-white dark:bg-indigo-500'
                      : selectedCount > 0
                        ? 'bg-indigo-100 text-indigo-800 ring-1 ring-indigo-300 dark:bg-indigo-950/70 dark:text-indigo-200 dark:ring-indigo-700'
                        : 'bg-white text-slate-700 ring-1 ring-slate-200 hover:bg-slate-100 dark:bg-slate-900 dark:text-slate-300 dark:ring-slate-700'
                  }`}
                >
                  <span>{c.name}</span>
                  <span className="font-mono text-[10px] opacity-80">
                    ({selectedCount}/{c.memberIds.length})
                  </span>
                </button>
              );
            })}
          </div>
        )}

        <div className="grid grid-cols-1 gap-4 md:grid-cols-4">
          <div>
            <label htmlFor="kernels-kernel" className="mb-1 block text-xs font-medium">目标内核</label>
            <select id="kernels-kernel"
              className="input-field"
              value={kernel}
              onChange={(e) => handleKernelChange(e.target.value as KernelName)}
            >
              <option value="sing-box">sing-box</option>
              <option value="shadow-tls">shadow-tls</option>
              <option value="snell-server">snell-server</option>
            </select>
          </div>
          <div>
            <label htmlFor="kernels-version" className="mb-1 block text-xs font-medium">目标版本 *</label>
            <input id="kernels-version"
              type="text"
              list="kernel-version-suggestions"
              className="input-field font-mono text-xs"
              value={version}
              onChange={(e) => setVersion(e.target.value)}
              placeholder="选择或输入版本号"
              required
            />
            <datalist id="kernel-version-suggestions">
              {availableVersions.map((v) => (
                <option key={v} value={v} />
              ))}
            </datalist>
          </div>
          <div>
            <label htmlFor="kernels-downloadurl" className="mb-1 block text-xs font-medium">下载地址（可选覆盖）</label>
            <input id="kernels-downloadurl"
              type="url"
              className="input-field font-mono text-xs"
              value={downloadUrl}
              onChange={(e) => setDownloadUrl(e.target.value)}
              placeholder="留空则按版本目录自动匹配"
            />
          </div>
          <div>
            <label htmlFor="kernels-sha256" className="mb-1 block text-xs font-medium">SHA-256（目录缺失或自定义时必填）</label>
            <input id="kernels-sha256"
              type="text"
              className="input-field font-mono text-xs"
              value={sha256}
              onChange={(e) => setSha256(e.target.value.trim())}
              pattern="[0-9a-fA-F]{64}" required={!!downloadUrl.trim()} placeholder="64 位十六进制，按架构核对"
            />
          </div>
        </div>

        <div className="space-y-1 rounded-lg bg-slate-50 p-3 text-xs leading-5 text-slate-700 dark:bg-slate-800 dark:text-slate-200">
          <p>按顺序逐台验证更新，遇异常自动中止（建议先选单台测试）。{kernel === 'sing-box' && ' sing-box 需含 with_v2ray_api。'}</p>
          <p>文件校验 · {downloadUrl.trim() ? '自定义 HTTPS 地址，须手填可信摘要' :
            ['amd64','arm64'].map((arch) => {
              const match = (v: string) => normVer(v) === normVer(version);
              const asset = kernel !== 'snell-server' ? catalog?.[kernel]?.find((x) => match(x.version))?.assets?.[arch] : null;
              const entry = kernel === 'snell-server' ? catalog?.[kernel]?.find((x) => match(x.version)) : null;
              const label = asset ? digestLabels[asset.digest_source ?? 'missing'] :
                entry?.sha256?.[arch] ? '项目固定' : entry?.urls?.[arch] ? '需手填摘要' : '目录无文件';
              return `${arch} ${label}`;
            }).join(' · ')}</p>
          {statusError && <p role="alert">暂时无法查询更新结果，正在重试。</p>}
        </div>

        {/* Mobile Node Selection List */}
        <div className="space-y-2 md:hidden">
          {nodes.length === 0 ? (
            <div className="rounded-lg border border-slate-200 px-3 py-6 text-center text-xs text-slate-500 dark:border-slate-800">
              暂无可用节点。
            </div>
          ) : (
            nodes.map((n) => (
              <div
                key={n.id}
                onClick={() => toggleNode(n.id)}
                className="cursor-pointer space-y-2 rounded-lg border border-slate-200 p-3 text-xs hover:bg-slate-50 dark:border-slate-800 dark:hover:bg-slate-800/40"
              >
                <div className="flex items-center justify-between gap-2">
                  <div className="flex min-w-0 items-center gap-2">
                    <input
                      type="checkbox"
                      aria-label={n.name} checked={selectedNodeIds.includes(n.id)}
                      onChange={() => toggleNode(n.id)}
                      onClick={(e) => e.stopPropagation()}
                      className="h-4 w-4 shrink-0 rounded border-slate-300 text-indigo-600"
                    />
                    <span className="truncate font-semibold text-slate-900 dark:text-white">{n.name}</span>
                    {n.lb_group_id && (
                      <span className="shrink-0 rounded bg-indigo-50 px-1.5 py-0.5 text-[10px] font-medium text-indigo-700 dark:bg-indigo-950/70 dark:text-indigo-300">
                        {n.lb_group_name || `集群 #${n.lb_group_id}`}
                      </span>
                    )}
                    {n.agent_arch && (
                      <span className="shrink-0 font-mono text-[11px] text-slate-400">{n.agent_arch}</span>
                    )}
                  </div>
                  <NodeStatusBadge status={n.status} />
                </div>
                {!n.verified_updates && <p>等待支持校验的 Agent 上报</p>}
                <div className="grid grid-cols-3 gap-2 rounded bg-slate-50 p-2 font-mono text-[11px] dark:bg-slate-800/60">
                  <div>
                    <div className="text-[10px] text-slate-400">sing-box</div>
                    <div className="truncate">
                      {formatKernelVersion(n.reported_versions?.sing_box)}
                      {isOutdated('sing-box', n.reported_versions?.sing_box) && <span className="ml-1 text-[10px] font-sans text-amber-700 dark:text-amber-300">↑</span>}
                    </div>
                  </div>
                  <div>
                    <div className="text-[10px] text-slate-400">shadow-tls</div>
                    <div className="truncate">
                      {formatKernelVersion(n.reported_versions?.shadow_tls)}
                      {isOutdated('shadow-tls', n.reported_versions?.shadow_tls) && <span className="ml-1 text-[10px] font-sans text-amber-700 dark:text-amber-300">↑</span>}
                    </div>
                  </div>
                  <div>
                    <div className="text-[10px] text-slate-400">snell</div>
                    <div className="truncate">
                      {formatKernelVersion(n.reported_versions?.snell_server)}
                      {isOutdated('snell-server', n.reported_versions?.snell_server) && <span className="ml-1 text-[10px] font-sans text-amber-700 dark:text-amber-300">↑</span>}
                    </div>
                  </div>
                </div>
              </div>
            ))
          )}
        </div>

        {/* Desktop Node Selection Table */}
        <div className="hidden overflow-x-auto rounded-lg border border-slate-200 dark:border-slate-800 md:block">
          <table className="min-w-full divide-y divide-slate-200 text-xs dark:divide-slate-800">
            <thead className="bg-slate-50 text-left font-semibold whitespace-nowrap text-slate-500 dark:bg-slate-800/60 dark:text-slate-400">
              <tr>
                <th className="w-14 px-3 py-2.5">选择</th>
                <th className="px-3 py-2.5">节点</th>
                <th className="px-3 py-2.5">状态</th>
                <th className="px-3 py-2.5">架构</th>
                <th className="px-3 py-2.5">sing-box</th>
                <th className="px-3 py-2.5">shadow-tls</th>
                <th className="px-3 py-2.5">snell-server</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
              {nodes.length === 0 ? (
                <tr>
                  <td colSpan={7} className="px-3 py-6 text-center text-slate-500">
                    暂无可用节点。
                  </td>
                </tr>
              ) : (
                nodes.map((n) => (
                  <tr
                    key={n.id}
                    className="cursor-pointer hover:bg-slate-50 dark:hover:bg-slate-800/40"
                    onClick={() => toggleNode(n.id)}
                  >
                    <td className="px-3 py-2.5" onClick={(e) => e.stopPropagation()}>
                      <input
                        type="checkbox"
                        aria-label={n.name} checked={selectedNodeIds.includes(n.id)}
                        onChange={() => toggleNode(n.id)}
                        className="h-4 w-4 rounded border-slate-300 text-indigo-600"
                      />
                    </td>
                    <td className="px-3 py-2.5 font-medium text-slate-900 dark:text-white">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span>{n.name}</span>
                        {n.lb_group_id && (
                          <span className="rounded bg-indigo-50 px-1.5 py-0.5 text-[10px] font-medium text-indigo-700 dark:bg-indigo-950/70 dark:text-indigo-300">
                            {n.lb_group_name || `集群 #${n.lb_group_id}`}
                          </span>
                        )}
                      </div>
                    </td>
                    <td className="px-3 py-2.5">
                      <NodeStatusBadge status={n.status} />
                    </td>
                    <td className="px-3 py-2.5 font-mono">{n.agent_arch || '—'}{!n.verified_updates && <div className="font-sans text-xs">待上报升级能力</div>}</td>
                    <td className="px-3 py-2.5 font-mono">
                      <span>{formatKernelVersion(n.reported_versions?.sing_box)}</span>
                      {isOutdated('sing-box', n.reported_versions?.sing_box) && (
                        <span className="ml-1.5 rounded bg-amber-100 px-1.5 py-0.5 font-sans text-[10px] font-medium text-amber-800 dark:bg-amber-950/70 dark:text-amber-300">
                          可升级
                        </span>
                      )}
                    </td>
                    <td className="px-3 py-2.5 font-mono">
                      <span>{formatKernelVersion(n.reported_versions?.shadow_tls)}</span>
                      {isOutdated('shadow-tls', n.reported_versions?.shadow_tls) && (
                        <span className="ml-1.5 rounded bg-amber-100 px-1.5 py-0.5 font-sans text-[10px] font-medium text-amber-800 dark:bg-amber-950/70 dark:text-amber-300">
                          可升级
                        </span>
                      )}
                    </td>
                    <td className="px-3 py-2.5 font-mono">
                      <span>{formatKernelVersion(n.reported_versions?.snell_server)}</span>
                      {isOutdated('snell-server', n.reported_versions?.snell_server) && (
                        <span className="ml-1.5 rounded bg-amber-100 px-1.5 py-0.5 font-sans text-[10px] font-medium text-amber-800 dark:bg-amber-950/70 dark:text-amber-300">
                          可升级
                        </span>
                      )}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>

        <div className="flex justify-end">
          <button type="submit" disabled={updating || batchResult?.active || selectedNodeIds.length === 0} className="btn-primary">
            <Rocket className="h-4 w-4" />
            {batchResult?.active ? '逐台验证中' : updating ? '正在下发...' : `升级选中节点 (${selectedNodeIds.length})`}
          </button>
        </div>

        {batchResult && (
          <div className="space-y-2 rounded-lg border border-slate-200 bg-slate-50 p-3 dark:border-slate-800 dark:bg-slate-800/50">
            <div className="text-xs font-semibold text-slate-700 dark:text-slate-200">
              {batchResult.kernel} {batchResult.version} · {batchResult.active ? "更新中" : "已结束"}（验证通过 {batchResult.results.filter(r => r.status === "verified").length} / {batchResult.results.length}）
            </div>
            <div className="space-y-1">
              {batchResult.results.map((r) => (
                <div
                  key={r.node_id}
                  className="flex flex-wrap items-center justify-between gap-2 rounded bg-white px-2.5 py-1.5 text-xs dark:bg-slate-900"
                >
                  <span className="font-medium">{nodeNameById(r.node_id)}</span>
                  <div className="flex flex-wrap items-center gap-2">
                    {r.error && <span className="break-words text-rose-600 dark:text-rose-400">{r.error}</span>}
                    <span
                      className={`rounded px-2 py-0.5 font-mono text-[11px] font-semibold ${
                        r.status === 'verified'
                          ? 'bg-emerald-100 text-emerald-700 dark:bg-emerald-950 dark:text-emerald-300'
                          : ['inactive', 'dispatched', 'offline', 'waiting'].includes(r.status)
                            ? 'bg-amber-100 text-amber-700 dark:bg-amber-950 dark:text-amber-300'
                            : 'bg-rose-100 text-rose-700 dark:bg-rose-950 dark:text-rose-300'
                      }`}
                    >
                      {stageNames[r.status] || r.status}
                    </span>
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}
      </form>

      {/* Catalog Grid */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        {/* snell-server */}
        <div className="card p-5">
          <div className="mb-3 flex items-center justify-between">
            <h3 className="flex items-center gap-2 text-sm font-semibold">
              <Cpu className="h-4 w-4 text-indigo-500" /> snell-server
            </h3>
            <button type="button" onClick={openSnellModal} className="btn-secondary px-2.5 py-1 text-xs">
              <Plus className="h-3.5 w-3.5" /> 添加源地址
            </button>
          </div>
          <div className="space-y-2.5">
            {(catalog?.['snell-server'] ?? []).map((entry) => (
              <div
                key={entry.version}
                className="rounded-lg border border-slate-200 p-3 text-xs dark:border-slate-800"
              >
                <div className="flex items-center justify-between">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono font-bold text-slate-900 dark:text-white">{entry.version}</span>
                    <span className="rounded bg-slate-100 px-1.5 py-0.5 text-[10px] uppercase dark:bg-slate-800">
                      {entry.major}
                    </span>
                    {entry.built_in && (
                      <span className="rounded bg-indigo-50 px-1.5 py-0.5 text-[10px] text-indigo-700 dark:bg-indigo-950 dark:text-indigo-300">
                        内置
                      </span>
                    )}
                  </div>
                  {!entry.built_in && (
                    <button
                      type="button"
                      onClick={() => setDeleteSnellVer(entry.version)}
                      className="inline-flex h-7 w-7 items-center justify-center rounded-md text-rose-600 hover:bg-rose-50 dark:text-rose-400 dark:hover:bg-rose-950/50"
                      title="删除自定义版本"
                      aria-label={`删除自定义版本 ${entry.version}`}
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  )}
                </div>
                <div className="mt-1.5 space-y-0.5 font-mono text-[10px] text-slate-500 dark:text-slate-400">
                  {Object.entries(entry.urls).map(([arch, u]) => (
                    <div key={arch} className="truncate" title={u}>
                      {arch} · {entry.sha256?.[arch] ? '项目固定' : '需手填摘要'} · {u}
                    </div>
                  ))}
                </div>
              </div>
            ))}
          </div>
        </div>

        {/* sing-box */}
        <div className="card p-5">
          <h3 className="mb-3 flex items-center gap-2 text-sm font-semibold">
            <Cpu className="h-4 w-4 text-emerald-500" /> sing-box 发行版
          </h3>
          {(catalog?.['sing-box'] ?? []).length === 0 ? (
            <p className="text-xs text-slate-500">暂无版本，请先同步 GitHub</p>
          ) : (
            <div className="max-h-96 space-y-2 overflow-y-auto pr-1">
              {(catalog?.['sing-box'] ?? []).map((rel) => (
                <button
                  key={rel.version}
                  type="button"
                  onClick={() => { setKernel('sing-box'); setVersion(rel.version); setDownloadUrl(''); setSha256(''); }}
                  className="block w-full rounded-lg border border-slate-200 p-3 text-left text-xs transition-colors hover:border-indigo-400 dark:border-slate-800 dark:hover:border-indigo-600"
                >
                  <div className="flex items-center justify-between">
                    <span className="font-mono font-bold">{rel.version}</span>
                    <span className="text-[11px] text-slate-400">{rel.tag_name}</span>
                  </div>
                  <div className="mt-1 flex flex-wrap gap-1.5 text-[10px] font-mono text-slate-500">
                    {Object.entries(rel.assets || {}).map(([arch, asset]) => (
                      <span key={arch} className="rounded bg-slate-100 px-1.5 py-0.5 dark:bg-slate-800">
                        {arch} ({formatBytes(asset.size)}) · {digestLabels[asset.digest_source ?? 'missing']}
                      </span>
                    ))}
                  </div>
                </button>
              ))}
            </div>
          )}
        </div>

        {/* shadow-tls */}
        <div className="card p-5">
          <h3 className="mb-3 flex items-center gap-2 text-sm font-semibold">
            <Cpu className="h-4 w-4 text-amber-500" /> shadow-tls 发行版
          </h3>
          {(catalog?.['shadow-tls'] ?? []).length === 0 ? (
            <p className="text-xs text-slate-500">暂无版本，请先同步 GitHub</p>
          ) : (
            <div className="max-h-96 space-y-2 overflow-y-auto pr-1">
              {(catalog?.['shadow-tls'] ?? []).map((rel) => (
                <button
                  key={rel.version}
                  type="button"
                  onClick={() => { setKernel('shadow-tls'); setVersion(rel.version); setDownloadUrl(''); setSha256(''); }}
                  className="block w-full rounded-lg border border-slate-200 p-3 text-left text-xs transition-colors hover:border-indigo-400 dark:border-slate-800 dark:hover:border-indigo-600"
                >
                  <div className="flex items-center justify-between">
                    <span className="font-mono font-bold">{rel.version}</span>
                    <span className="text-[11px] text-slate-400">{rel.tag_name}</span>
                  </div>
                  <div className="mt-1 flex flex-wrap gap-1.5 text-[10px] font-mono text-slate-500">
                    {Object.entries(rel.assets || {}).map(([arch, asset]) => (
                      <span key={arch} className="rounded bg-slate-100 px-1.5 py-0.5 dark:bg-slate-800">
                        {arch} ({formatBytes(asset.size)}) · {digestLabels[asset.digest_source ?? 'missing']}
                      </span>
                    ))}
                  </div>
                </button>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* Add Custom Snell Version Modal */}
      <Modal
        busy={snellSaving}
        open={snellModalOpen}
        onClose={closeSnellModal}
        title="添加自定义 snell-server 版本"
        subtitle="至少填写一个架构的 zip 下载地址"
        maxWidthClass="max-w-lg"
        footer={
          <>
            <button type="button" data-modal-dismiss className="btn-secondary">
              取消
            </button>
            <button type="submit" form="snell-ver-form" disabled={snellSaving} className="btn-primary">
              {snellSaving ? '保存中...' : '添加版本'}
            </button>
          </>
        }
      >
        <form id="snell-ver-form" onSubmit={handleAddSnell} className="space-y-4">
          <div>
            <label htmlFor="kernels-snellver" className="mb-1 block text-xs font-medium">版本号 *</label>
            <input id="kernels-snellver"
              type="text"
              className="input-field font-mono"
              value={snellVer}
              onChange={(e) => setSnellVer(e.target.value)}
              placeholder="例如：v5.0.2 或 v4.1.2"
              required
            />
          </div>
          <div>
            <label htmlFor="kernels-snellamd64" className="mb-1 block text-xs font-medium">amd64 下载地址</label>
            <input id="kernels-snellamd64"
              type="url"
              className="input-field font-mono text-xs"
              value={snellAmd64}
              onChange={(e) => setSnellAmd64(e.target.value)}
              placeholder="https://dl.nssurge.com/snell/snell-server-v5.0.2-linux-amd64.zip"
            />
          </div>
          <div>
            <label htmlFor="kernels-snellarm64" className="mb-1 block text-xs font-medium">arm64 下载地址</label>
            <input id="kernels-snellarm64"
              type="url"
              className="input-field font-mono text-xs"
              value={snellArm64}
              onChange={(e) => setSnellArm64(e.target.value)}
              placeholder="https://dl.nssurge.com/snell/snell-server-v5.0.2-linux-aarch64.zip"
            />
          </div>
        </form>
      </Modal>

      <ConfirmDialog
        open={Boolean(deleteSnellVer)}
        onClose={() => setDeleteSnellVer(null)}
        onConfirm={handleDeleteSnellConfirm}
        busy={deleteSnellBusy}
        danger
        title={`确认删除自定义 snell-server 版本「${deleteSnellVer ?? ''}」`}
        description="删除后该版本将从下载源目录中移除，不影响已安装该版本的节点运行。"
        confirmText="确认删除"
      />

      <ConfirmDialog
        open={confirmUpdateOpen}
        onClose={() => setConfirmUpdateOpen(false)}
        onConfirm={executeBatchUpdate}
        busy={updating}
        danger={false}
        title={`确认更新 ${selectedNodeIds.length} 个节点`}
        description={`将按顺序逐台把 ${kernel} 更新至 ${version.trim()}，遇到异常自动中止并回滚。`}
        confirmText="开始更新"
      />
    </div>
  );
}

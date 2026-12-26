import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  BarChart3,
  CheckSquare,
  Edit3,
  ExternalLink,
  GitFork,
  KeyRound,
  Link2,
  Plus,
  RefreshCw,
  RotateCcw,
  Save,
  Shield,
  Sparkles,
  Trash2,
} from 'lucide-react';
import { api, ApiError, buildAdminSubUrl, buildUserSubUrl } from '../../api/client';
import type {
  AdminTrafficResponse,
  LBGroupDTO,
  NodeDTO,
  SubMode,
  SubTarget,
  SubTemplate,
  UserDTO,
  UserTrafficBreakdownResponse,
} from '../../types/api';
import { usePrivateDetail } from './usePrivateDetail';
import { useToast } from '../../contexts/ToastContext';
import { Modal } from '../../components/Modal';
import { ConfirmDialog } from '../../components/ConfirmDialog';
import { ActionMenu } from '../../components/ActionMenu';
import { QrCodeBox } from '../../components/QrCodeBox';
import { CopyButton } from '../../components/CopyButton';
import { ByteSizeInput } from '../../components/ByteSizeInput';
import { NumericInput } from '../../components/NumericInput';
import {
  formatBytes,
  formatDateTime,
  localDateTimeToRFC3339,
  randomHex,
  toLocalDateTimeInput,
  toLocalDateTimeOffset,
} from '../../utils/format';

function toBase64Utf8(str: string): string {
  const bytes = new TextEncoder().encode(str);
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

interface AuthClusterChoice {
  group: LBGroupDTO;
  members: NodeDTO[];
  memberIds: number[];
}

function ClusterNodeAccessPicker({
  clusters,
  standaloneNodes,
  selectedIds,
  onChange,
  compact = false,
}: {
  clusters: AuthClusterChoice[];
  standaloneNodes: NodeDTO[];
  selectedIds: number[];
  onChange: (next: number[]) => void;
  compact?: boolean;
}) {
  const selectedSet = useMemo(() => new Set(selectedIds), [selectedIds]);
  const allValidIds = useMemo(
    () => [
      ...clusters.flatMap((c) => c.memberIds),
      ...standaloneNodes.map((n) => n.id),
    ],
    [clusters, standaloneNodes]
  );

  const selectedClusterCount = clusters.filter((c) =>
    c.memberIds.some((id) => selectedSet.has(id))
  ).length;
  const selectedStandaloneCount = standaloneNodes.filter((n) =>
    selectedSet.has(n.id)
  ).length;

  const toggleCluster = (memberIds: number[]) => {
    const anyChecked = memberIds.some((id) => selectedSet.has(id));
    if (anyChecked) {
      const removeSet = new Set(memberIds);
      onChange(selectedIds.filter((id) => !removeSet.has(id)));
    } else {
      onChange(Array.from(new Set([...selectedIds, ...memberIds])));
    }
  };

  const toggleStandalone = (nodeId: number) => {
    if (selectedSet.has(nodeId)) {
      onChange(selectedIds.filter((id) => id !== nodeId));
    } else {
      onChange([...selectedIds, nodeId]);
    }
  };

  return (
    <div className="space-y-2.5">
      <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
        <span className="font-medium text-slate-600 dark:text-slate-300">
          {clusters.length > 0
            ? `已选 ${selectedClusterCount} 个集群、${selectedStandaloneCount} 个独立节点（共 ${selectedIds.length} / ${allValidIds.length} 台底层节点）`
            : `已选 ${selectedIds.length} / ${allValidIds.length} 个可用节点`}
        </span>
        <div className="flex gap-3">
          <button
            type="button"
            onClick={() => onChange(allValidIds)}
            className="text-indigo-600 hover:underline dark:text-indigo-400"
          >
            全选
          </button>
          <button
            type="button"
            onClick={() => onChange([])}
            className="text-slate-500 hover:underline"
          >
            清空
          </button>
        </div>
      </div>

      <div
        className={`space-y-3 overflow-y-auto rounded-xl border border-slate-200 p-3 dark:border-slate-800 ${
          compact ? 'max-h-60' : 'max-h-96'
        }`}
      >
        {allValidIds.length === 0 ? (
          <div className="py-4 text-center text-xs text-slate-400">
            暂无已启用 sing-box 用户通道的可用节点
          </div>
        ) : (
          <>
            {clusters.length > 0 && (
              <div className="space-y-2">
                <div className="flex items-center gap-1.5 text-[11px] font-semibold text-indigo-700 dark:text-indigo-300">
                  <GitFork className="h-3.5 w-3.5" />
                  <span>负载均衡集群（同集群共享入口，仅支持整组勾选）</span>
                </div>
                <div className="space-y-2">
                  {clusters.map((cluster) => {
                    const checked = cluster.memberIds.some((id) => selectedSet.has(id));
                    return (
                      <label
                        key={cluster.group.id}
                        className={`block cursor-pointer rounded-xl border p-2.5 transition-colors ${
                          checked
                            ? 'border-indigo-400 bg-indigo-50/60 dark:border-indigo-700 dark:bg-indigo-950/30'
                            : 'border-slate-200 bg-white hover:bg-slate-50 dark:border-slate-800 dark:bg-slate-900/50 dark:hover:bg-slate-800/50'
                        }`}
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex min-w-0 items-center gap-2">
                            <input
                              type="checkbox"
                              checked={checked}
                              onChange={() => toggleCluster(cluster.memberIds)}
                              className="h-4 w-4 shrink-0 rounded border-slate-300 text-indigo-600"
                            />
                            <span className="truncate text-xs font-semibold text-slate-900 dark:text-white">
                              {cluster.group.name}
                            </span>
                            <span className="shrink-0 rounded bg-indigo-100 px-1.5 py-0.5 text-[10px] font-medium text-indigo-700 dark:bg-indigo-950/80 dark:text-indigo-300">
                              整组联动 · {cluster.members.length} 台
                            </span>
                            {cluster.group.region_tag && (
                              <span className="shrink-0 rounded bg-slate-100 px-1.5 py-0.5 text-[10px] font-mono uppercase text-slate-600 dark:bg-slate-800 dark:text-slate-300">
                                {cluster.group.region_tag}
                              </span>
                            )}
                            {!cluster.group.enabled && (
                              <span className="shrink-0 rounded bg-amber-100 px-1.5 py-0.5 text-[10px] font-medium text-amber-800 dark:bg-amber-950/70 dark:text-amber-300">
                                分组已禁用
                              </span>
                            )}
                          </div>
                          <span className="truncate font-mono text-[11px] text-slate-500 dark:text-slate-400">
                            统一入口: {cluster.group.dns_domain}
                          </span>
                        </div>

                        <div className="mt-2 flex flex-wrap gap-1.5 pl-6">
                          {cluster.members.map((m) => {
                            const dotClass =
                              m.status === 'online'
                                ? 'bg-emerald-500'
                                : m.status === 'traffic_paused'
                                  ? 'bg-amber-500'
                                  : 'bg-slate-400';
                            return (
                              <span
                                key={m.id}
                                className="inline-flex items-center gap-1.5 rounded-md border border-slate-200/80 bg-white/90 px-2 py-0.5 text-[11px] text-slate-700 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-300"
                              >
                                <span className={`h-1.5 w-1.5 rounded-full ${dotClass}`} />
                                <span className="font-medium">{m.name}</span>
                                <span className="font-mono text-[10px] text-slate-400">
                                  {m.public_ip || `#${m.id}`}
                                </span>
                              </span>
                            );
                          })}
                        </div>
                      </label>
                    );
                  })}
                </div>
              </div>
            )}

            {standaloneNodes.length > 0 && (
              <div className="space-y-2">
                {clusters.length > 0 && (
                  <div className="text-[11px] font-semibold text-slate-500 dark:text-slate-400">
                    独立节点
                  </div>
                )}
                <div className="grid grid-cols-1 gap-1.5 sm:grid-cols-2">
                  {standaloneNodes.map((n) => (
                    <label
                      key={n.id}
                      className={`flex cursor-pointer items-center justify-between gap-2 rounded-lg border px-2.5 py-1.5 text-xs transition-colors ${
                        selectedSet.has(n.id)
                          ? 'border-indigo-300 bg-indigo-50/40 dark:border-indigo-800 dark:bg-indigo-950/20'
                          : 'border-slate-200 hover:bg-slate-50 dark:border-slate-800 dark:hover:bg-slate-800/60'
                      }`}
                    >
                      <span className="flex min-w-0 items-center gap-2">
                        <input
                          type="checkbox"
                          checked={selectedSet.has(n.id)}
                          onChange={() => toggleStandalone(n.id)}
                          className="h-3.5 w-3.5 rounded border-slate-300 text-indigo-600"
                        />
                        <span className="truncate font-medium">{n.name}</span>
                      </span>
                      <span className="flex shrink-0 items-center gap-1.5">
                        {n.region_tag && (
                          <span className="font-mono text-[10px] uppercase text-slate-400">
                            {n.region_tag}
                          </span>
                        )}
                      </span>
                    </label>
                  ))}
                </div>
              </div>
            )}
          </>
        )}
      </div>
    </div>
  );
}

function UserAvailability({ user }: {user: UserDTO}) {
  const labels = { disabled: '已停用', expired: '已过期', quota: '配额耗尽', no_entry: '无可用入口' };
  return (
    <div className="flex flex-wrap gap-1">
      {user.usable ? (
        <span className="rounded-full bg-emerald-100 px-2.5 py-1 text-xs font-medium text-emerald-800 dark:bg-emerald-950 dark:text-emerald-300">可用</span>
      ) : user.reasons?.map(code => (
        <span key={code} className="whitespace-nowrap rounded-full bg-rose-100 px-2.5 py-1 text-xs font-medium text-rose-800 dark:bg-rose-950 dark:text-rose-300">{labels[code]}</span>
      )) ?? '暂未获取'}
    </div>
  );
}

export function UsersPage() {
  const toast = useToast();
  const { fetchDetail, cancel: cancelDetail } = usePrivateDetail();
  const [users, setUsers] = useState<UserDTO[]>([]);
  const [nodes, setNodes] = useState<NodeDTO[]>([]);
  const [lbGroups, setLbGroups] = useState<LBGroupDTO[]>([]);
  const ssEnabledNodes = useMemo(
    () => nodes.filter((n) => Boolean(n.ss_config?.enabled)),
    [nodes]
  );
  const ssEnabledNodeIdSet = useMemo(
    () => new Set(ssEnabledNodes.map((n) => n.id)),
    [ssEnabledNodes]
  );
  const authAccessChoices = useMemo(() => {
    const ssMap = new Map(ssEnabledNodes.map((n) => [n.id, n]));
    const clusteredNodeIds = new Set<number>();
    const clusters: AuthClusterChoice[] = [];

    for (const g of lbGroups) {
      const members: NodeDTO[] = [];
      for (const nid of g.member_node_ids || []) {
        const node = ssMap.get(nid);
        if (node) {
          members.push(node);
          clusteredNodeIds.add(nid);
        }
      }
      if (members.length > 0) {
        clusters.push({
          group: g,
          members,
          memberIds: members.map((m) => m.id),
        });
      }
    }

    const standaloneNodes = ssEnabledNodes.filter((n) => !clusteredNodeIds.has(n.id));
    return { clusters, standaloneNodes };
  }, [ssEnabledNodes, lbGroups]);

  const summarizeUserAccess = useCallback(
    (authorizedIds: number[]) => {
      const set = new Set(authorizedIds);
      const { clusters, standaloneNodes } = authAccessChoices;
      if (clusters.length === 0) {
        return {
          badgeText: `${authorizedIds.length} / ${ssEnabledNodes.length}`,
          tooltip: `已授权 ${authorizedIds.length} / ${ssEnabledNodes.length} 个节点`,
        };
      }
      const selectedClusters = clusters.filter((c) => c.memberIds.some((id) => set.has(id))).length;
      const selectedStandalone = standaloneNodes.filter((n) => set.has(n.id)).length;
      const totalEntries = clusters.length + standaloneNodes.length;
      const selectedEntries = selectedClusters + selectedStandalone;
      return {
        badgeText: `${selectedEntries} / ${totalEntries} 入口`,
        tooltip: `已选 ${selectedClusters} 个集群、${selectedStandalone} 个独立节点（共 ${authorizedIds.length} / ${ssEnabledNodes.length} 台底层节点）`,
      };
    },
    [authAccessChoices, ssEnabledNodes.length]
  );
  const [templates, setTemplates] = useState<SubTemplate[]>([]);
  const [adminTraffic, setAdminTraffic] = useState<AdminTrafficResponse | null>(null);
  const [loading, setLoading] = useState(true);

  // Admin Surge subscription modal & settings
  const [adminSubModalOpen, setAdminSubModalOpen] = useState(false);
  const [adminBreakdownOpen, setAdminBreakdownOpen] = useState(false);
  const [adminSubToken, setAdminSubToken] = useState('');
  const [adminSubTokenSaving, setAdminSubTokenSaving] = useState(false);
  const [adminMode, setAdminMode] = useState<SubMode>('full');
  const [adminTplId, setAdminTplId] = useState<string>('');
  const [adminPreview, setAdminPreview] = useState<string | null>(null);
  const [adminPreviewLoading, setAdminPreviewLoading] = useState(false);

  // Create/Edit Modal
  const [editOpen, setEditOpen] = useState(false);
  const [editingUser, setEditingUser] = useState<UserDTO | null>(null);
  const [username, setUsername] = useState('');
  const [enabled, setEnabled] = useState(true);
  const [quotaBytes, setQuotaBytes] = useState(0);
  const [resetDay, setResetDay] = useState(1);
  const [expireInput, setExpireInput] = useState('');
  const [selectedNodeIds, setSelectedNodeIds] = useState<number[]>([]);
  const [saving, setSaving] = useState(false);

  // Node Access Matrix Modal
  const [matrixUser, setMatrixUser] = useState<UserDTO | null>(null);
  const [matrixNodeIds, setMatrixNodeIds] = useState<number[]>([]);
  const [matrixSaving, setMatrixSaving] = useState(false);

  // Reset Keys Modal
  const [keysUser, setKeysUser] = useState<UserDTO | null>(null);
  const [resetUpsk, setResetUpsk] = useState(true);
  const [resetStlsPwd, setResetStlsPwd] = useState(true);
  const [resetSubToken, setResetSubToken] = useState(false);
  const [keysBusy, setKeysBusy] = useState(false);

  // Subscription Copy & Preview Modal
  const [subUser, setSubUser] = useState<UserDTO | null>(null);
  const [subTarget, setSubTarget] = useState<SubTarget>('mihomo');
  const [subMode, setSubMode] = useState<SubMode>('full');
  const [subTplId, setSubTplId] = useState<string>('');
  const [subPreview, setSubPreview] = useState<string | null>(null);
  const [previewLoading, setPreviewLoading] = useState(false);

  // User Traffic Breakdown Modal
  const [breakdownUser, setBreakdownUser] = useState<UserDTO | null>(null);
  const [breakdownData, setBreakdownData] = useState<UserTrafficBreakdownResponse | null>(null);
  const [breakdownLoading, setBreakdownLoading] = useState(false);
  const breakdownCtrlRef = useRef<AbortController>();
  const [userSearch, setUserSearch] = useState('');
  const [userFilter, setUserFilter] = useState<'all' | 'usable' | 'disabled' | 'expired' | 'quota'>('all');
  const [confirmAdminTokenReset, setConfirmAdminTokenReset] = useState(false);

  // Confirm Dialog
  const [confirmState, setConfirmState] = useState<
    | { type: 'reset_admin_traffic' }
    | { type: 'delete_user'; user: UserDTO }
    | { type: 'reset_user_traffic'; user: UserDTO }
    | null
  >(null);
  const [confirmBusy, setConfirmBusy] = useState(false);

  const filteredUsers = useMemo(() => {
    const q = userSearch.trim().toLowerCase();
    return users.filter((u) => {
      if (q && !u.username.toLowerCase().includes(q) && !('#' + u.id).includes(q)) return false;
      if (userFilter === 'usable') return Boolean(u.usable);
      if (userFilter !== 'all') return Boolean(u.reasons?.includes(userFilter));
      return true;
    });
  }, [users, userSearch, userFilter]);

  const activeLoad = useRef<AbortController>();
  const load = useCallback(async () => {
    activeLoad.current?.abort();
    const controller = new AbortController();
    const {signal} = controller;
    activeLoad.current = controller;
    setLoading(true);
    try {
      const [uList, nList, gList, tList, adminTraf] = await Promise.all([
        api.listUsers(signal),
        api.listNodes(signal),
        api.listLBGroups(signal),
        api.listTemplateChoices(signal).catch(() => null),
        api.getAdminTraffic(signal).catch(() => null),
      ]);
      if (signal.aborted) return;
      setUsers(uList);
      setNodes(nList);
      setLbGroups(gList);
      if (tList) setTemplates(tList);
      if (!adminTraf || !tList) toast.info('部分统计或模板暂时无法读取');
      setAdminTraffic(adminTraf);
    } catch (err) {
      if (!signal.aborted) toast.error(err instanceof ApiError ? err.message : '加载用户数据失败');
    } finally {
      if (!signal.aborted) setLoading(false);
    }
  }, [toast]);

  useEffect(() => {
    void load();
    return () => activeLoad.current?.abort();
  }, [load]);

  const showUser = async (id: number, display: (user: UserDTO) => void) => {
    const user = await fetchDetail(signal => api.getUser(id, signal));
    if (user) display(user);
  };
  const showAdminSubscription = async () => {
    const data = await fetchDetail(api.getAdminSubscription);
    if (!data) return;
    setAdminSubToken(data.admin_sub_token);
    setAdminSubModalOpen(true);
  };
  const closeAdminSubscription = () => {
    cancelDetail();
    setAdminSubModalOpen(false);
    setAdminSubToken('');
    setAdminPreview(null);
  };
  const closeSubscription = () => {
    cancelDetail();
    setSubUser(null);
    setSubPreview(null);
  };

  const handleSaveAdminToken = async (nextToken?: string) => {
    const token = (nextToken ?? adminSubToken).trim();
    if (!token || /\s/.test(token)) {
      toast.error('管理员订阅 Token 不能为空且不能包含空格');
      return;
    }
    setAdminSubTokenSaving(true);
    try {
      await api.updateSettings({ admin_sub_token: token });
      setAdminSubToken(token);
      setAdminPreview(null);
      toast.success('管理员订阅 Token 已更新');
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : '保存管理员订阅 Token 失败');
    } finally {
      setAdminSubTokenSaving(false);
    }
  };

  const handlePreviewAdminSub = async () => {
    if (adminPreview !== null) {
      setAdminPreview(null);
      return;
    }
    if (!adminSubUrl) return;
    setAdminPreviewLoading(true);
    try {
      const preview = await fetchDetail(async (signal) => {
        const res = await fetch(adminSubUrl, { signal, cache: 'no-store' });
        return `HTTP ${res.status}\n${await res.text()}`;
      });
      if (preview) setAdminPreview(preview);
    } finally {
      setAdminPreviewLoading(false);
    }
  };

  const handleConfirmAction = async () => {
    if (!confirmState) return;
    setConfirmBusy(true);
    try {
      if (confirmState.type === 'reset_admin_traffic') {
        await api.resetAdminTraffic();
        toast.success('已清零管理员流量统计');
      } else if (confirmState.type === 'delete_user') {
        await api.deleteUser(confirmState.user.id);
        toast.success(`已删除用户 "${confirmState.user.username}"`);
      } else {
        await api.resetUserTraffic(confirmState.user.id);
        toast.success(`已重置 "${confirmState.user.username}" 的已用流量`);
      }
      setConfirmState(null);
      await load();
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : '操作失败');
    } finally {
      setConfirmBusy(false);
    }
  };

  const openTrafficBreakdown = async (u: UserDTO) => {
    breakdownCtrlRef.current?.abort();
    const controller = new AbortController();
    breakdownCtrlRef.current = controller;
    setBreakdownUser(u);
    setBreakdownData(null);
    setBreakdownLoading(true);
    try {
      const data = await api.getUserTrafficBreakdown(u.id);
      if (controller.signal.aborted || breakdownCtrlRef.current !== controller) return;
      setBreakdownData(data);
    } catch (err) {
      if (controller.signal.aborted || breakdownCtrlRef.current !== controller) return;
      toast.error(err instanceof ApiError ? err.message : '加载节点流量明细失败');
      setBreakdownUser(null);
    } finally {
      if (breakdownCtrlRef.current === controller) {
        setBreakdownLoading(false);
      }
    }
  };
  useEffect(() => () => breakdownCtrlRef.current?.abort(), []);

  const openCreate = () => {
    setEditingUser(null);
    setUsername('');
    setEnabled(true);
    setQuotaBytes(0);
    setResetDay(1);
    setExpireInput('');
    setSelectedNodeIds(ssEnabledNodes.map((n) => n.id));
    setEditOpen(true);
  };

  const openEdit = (u: UserDTO) => {
    setEditingUser(u);
    setUsername(u.username);
    setEnabled(u.enabled);
    setQuotaBytes(u.traffic_quota_bytes);
    setResetDay(u.billing_reset_day);
    setExpireInput(toLocalDateTimeInput(u.expire_at));
    setSelectedNodeIds((u.node_ids || []).filter((id) => ssEnabledNodeIdSet.has(id)));
    setEditOpen(true);
  };

  const handleSaveUser = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!username.trim()) {
      toast.error('请填写用户名');
      return;
    }
    if (!Number.isInteger(resetDay) || resetDay < 0 || resetDay > 31) {
      toast.error('账单重置日必须为 0 到 31 之间的整数');
      return;
    }
    const expireAt = expireInput.trim() ? localDateTimeToRFC3339(expireInput) : null;
    if (expireInput.trim() && expireAt === null) {
      toast.error('过期时间格式无效');
      return;
    }

    const filteredNodeIds = selectedNodeIds.filter((id) => ssEnabledNodeIdSet.has(id));
    setSaving(true);
    try {
      if (editingUser === null) {
        await api.createUser({
          username: username.trim(),
          enabled,
          traffic_quota_bytes: quotaBytes,
          billing_reset_day: resetDay,
          expire_at: expireAt,
          node_ids: filteredNodeIds,
        });
        toast.success(`已创建用户 "${username.trim()}"`);
      } else {
        const hiddenDisabledIds = (editingUser.node_ids || []).filter(
          (id) => !ssEnabledNodeIdSet.has(id)
        );
        const mergedNodeIds = Array.from(new Set([...filteredNodeIds, ...hiddenDisabledIds]));
        await api.updateUser(editingUser.id, {
          username: username.trim(),
          enabled,
          traffic_quota_bytes: quotaBytes,
          billing_reset_day: resetDay,
          expire_at: expireAt,
          node_ids: mergedNodeIds,
        });
        toast.success(`已更新用户 "${username.trim()}"`);
      }
      setEditOpen(false);
      await load();
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : '保存用户失败');
    } finally {
      setSaving(false);
    }
  };

  const handleSaveMatrix = async () => {
    if (!matrixUser) return;
    setMatrixSaving(true);
    try {
      const filteredNodeIds = matrixNodeIds.filter((id) => ssEnabledNodeIdSet.has(id));
      const hiddenDisabledIds = (matrixUser.node_ids || []).filter(
        (id) => !ssEnabledNodeIdSet.has(id)
      );
      const mergedNodeIds = Array.from(new Set([...filteredNodeIds, ...hiddenDisabledIds]));
      await api.setUserNodes(matrixUser.id, mergedNodeIds);
      toast.success(`已更新 "${matrixUser.username}" 的可用节点权限`);
      setMatrixUser(null);
      await load();
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : '更新节点权限失败');
    } finally {
      setMatrixSaving(false);
    }
  };

  const handleResetKeys = async () => {
    if (!keysUser || (!resetUpsk && !resetStlsPwd && !resetSubToken)) return;
    setKeysBusy(true);
    try {
      await api.resetUserKeys(keysUser.id, {
        reset_sub_token: resetSubToken,
        reset_upsk: resetUpsk,
        reset_stls_password: resetStlsPwd,
      });
      toast.success(`已重置 "${keysUser.username}" 的所选密钥凭证`);
      setKeysUser(null);
      await load();
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : '重置密钥失败');
    } finally {
      setKeysBusy(false);
    }
  };

  const adminSurgeTemplates = templates.filter((t) => t.client_type === 'surge_admin');
  const adminSubUrl = adminSubToken
    ? buildAdminSubUrl(adminSubToken, adminMode, adminTplId ? Number(adminTplId) : null)
    : '';
  const snellNodesCount = nodes.filter((n) => n.enabled && n.snell_config?.enabled).length;
  const adminUsedBytes = adminTraffic?.total_bytes ?? 0;

  const matchingTemplates = templates.filter((t) =>
    subTarget === 'mihomo'
      ? t.client_type === 'mihomo_user'
      : subTarget === 'surge'
        ? t.client_type === 'surge_user'
        : false
  );

  const subUrl = subUser
    ? buildUserSubUrl(
        subUser.sub_token,
        subTarget,
        subMode,
        subTarget !== 'shadowrocket' && subTplId ? Number(subTplId) : null
      )
    : '';

  const handlePreviewSub = async () => {
    if (subPreview !== null) {
      setSubPreview(null);
      return;
    }
    if (!subUrl) return;
    setPreviewLoading(true);
    try {
      const preview = await fetchDetail(async (signal) => {
        const res = await fetch(subUrl, { signal, cache: 'no-store' });
        return `HTTP ${res.status}\n${await res.text()}`;
      });
      if (preview) setSubPreview(preview);
    } finally {
      setPreviewLoading(false);
    }
  };

  return (
    <div className="space-y-4">
      <div className="admin-sticky-header space-y-2.5">
        <div className="flex flex-wrap items-center justify-between gap-2.5">
          <h1 className="text-base sm:text-xl font-bold text-slate-900 dark:text-white">用户管理</h1>
          <div className="flex flex-wrap items-center gap-2">
            <button type="button" onClick={() => void load()} className="btn-secondary max-sm:w-11 max-sm:px-0" disabled={loading}>
              <RefreshCw className={`h-4 w-4 ${loading ? 'animate-spin' : ''}`} />
              <span className="max-sm:sr-only">刷新</span>
            </button>
            <button type="button" onClick={openCreate} className="btn-primary max-sm:px-2.5">
              <Plus className="h-4 w-4" />
              添加用户
            </button>
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <input
            type="search"
            aria-label="搜索用户"
            className="input-field min-w-0 flex-1"
            placeholder="搜索用户名或 #ID"
            value={userSearch}
            onChange={(e) => setUserSearch(e.target.value)}
          />
          <select
            aria-label="筛选用户状态"
            className="input-field w-28 shrink-0 sm:w-32"
            value={userFilter}
            onChange={(e) => setUserFilter(e.target.value as typeof userFilter)}
          >
            <option value="all">全部状态</option>
            <option value="usable">可用</option>
            <option value="disabled">已停用</option>
            <option value="expired">已过期</option>
            <option value="quota">配额耗尽</option>
          </select>
        </div>
      </div>

      {/* Mobile Cards (Admin + Regular Users) */}
      <div className="space-y-3 md:hidden">
        {/* Pinned Admin Mobile Card */}
        <div className="card space-y-3 border-indigo-200/80 bg-indigo-50/30 p-4 dark:border-indigo-900/60 dark:bg-indigo-950/20">
          <div className="flex items-start justify-between gap-2">
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <span className="inline-flex items-center gap-1 rounded-md bg-indigo-100 px-2 py-0.5 text-[11px] font-semibold text-indigo-700 dark:bg-indigo-950/80 dark:text-indigo-300">
                  <Shield className="h-3 w-3" />
                  管理员
                </span>
              </div>
              <div className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400">
                Snell + ShadowTLS v3 专属通道
              </div>
            </div>
            <span className="inline-flex whitespace-nowrap rounded-full bg-emerald-100 px-2.5 py-0.5 text-xs font-medium text-emerald-700 dark:bg-emerald-950/70 dark:text-emerald-300">
              正常
            </span>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg bg-white/80 px-3 py-2 text-xs dark:bg-slate-900/70">
            <button
              type="button"
              onClick={() => setAdminBreakdownOpen(true)}
              className="inline-flex items-center gap-1.5 font-mono text-indigo-600 underline decoration-dotted underline-offset-4 dark:text-indigo-400"
            >
              <BarChart3 className="h-3.5 w-3.5" />
              <span>{adminTraffic ? formatBytes(adminUsedBytes) : loading ? '—' : '暂不可用'} / 不限</span>
            </button>
            <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400">
              Snell 节点 {snellNodesCount} / {nodes.length}
            </span>
          </div>

          <div className="flex flex-wrap items-center justify-end gap-2 border-t border-slate-200/70 pt-2.5 text-xs dark:border-slate-800">
            <div className="flex flex-wrap gap-1.5">
              <button
                type="button"
                onClick={() => {
                  setAdminPreview(null);
                  void showAdminSubscription();
                }}
                className="btn-secondary"
              >
                <Link2 className="h-3.5 w-3.5" />
                订阅
              </button>
              <button
                type="button"
                onClick={() => setConfirmState({ type: 'reset_admin_traffic' })}
                className="btn-secondary"
                title="清零管理员流量统计"
              >
                <RotateCcw className="h-3.5 w-3.5" />
                清零
              </button>
            </div>
          </div>
        </div>

        {filteredUsers.length === 0 && !loading ? (
          <div className="card flex flex-col items-center justify-center py-10 text-center">
            <p className="text-sm font-medium text-slate-700 dark:text-slate-300">
              {users.length === 0 ? '暂无普通用户' : '没有符合筛选条件的用户'}
            </p>
            {users.length === 0 && (
              <button type="button" onClick={openCreate} className="btn-primary mt-3 text-xs">
                <Plus className="h-4 w-4" /> 添加第一个用户
              </button>
            )}
          </div>
        ) : (
          filteredUsers.map((u) => {
            const used = u.used_up_bytes + u.used_down_bytes;
            const pct =
              u.traffic_quota_bytes > 0
                ? Math.min(100, (used / u.traffic_quota_bytes) * 100)
                : 0;
            const authorizedSSNodeIds = (u.node_ids || []).filter((id) => ssEnabledNodeIdSet.has(id));
            const accessSummary = summarizeUserAccess(authorizedSSNodeIds);
            return (
              <div key={u.id} className="card space-y-3 p-4">
                <div className="flex items-start justify-between gap-2">
                  <div>
                    <div className="flex items-center gap-2">
                      <span className="text-sm font-semibold text-slate-900 dark:text-white">{u.username}</span>
                      <span className="font-mono text-[11px] text-slate-400">#{u.id}</span>
                    </div>
                    <div className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400">
                      {u.next_reset ? `下次重置 ${u.next_reset}` : '不自动重置'} ·{' '}
                      {u.expire_at ? `到期 ${formatDateTime(u.expire_at)}` : '永不过期'}
                    </div>
                  </div>
                  <UserAvailability user={u} />
                </div>

                <div className="space-y-1.5 rounded-lg bg-slate-50 p-3 text-xs dark:bg-slate-800/60">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <button
                      type="button"
                      onClick={() => void openTrafficBreakdown(u)}
                      className="inline-flex items-center gap-1.5 font-mono text-indigo-600 underline decoration-dotted underline-offset-4 dark:text-indigo-400"
                    >
                      <BarChart3 className="h-3.5 w-3.5" />
                      <span>
                        {formatBytes(used)} /{' '}
                        {u.traffic_quota_bytes === 0 ? '不限' : formatBytes(u.traffic_quota_bytes)}
                      </span>
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        setMatrixUser(u);
                        setMatrixNodeIds(authorizedSSNodeIds);
                      }}
                      title={accessSummary.tooltip}
                      className="inline-flex items-center gap-1 rounded border border-slate-200 bg-white px-2 py-0.5 text-[11px] font-medium dark:border-slate-700 dark:bg-slate-900"
                    >
                      <CheckSquare className="h-3 w-3 text-indigo-500" />
                      {accessSummary.badgeText}
                    </button>
                  </div>
                  {u.traffic_quota_bytes > 0 && (
                    <div className="h-1.5 w-full overflow-hidden rounded-full bg-slate-200 dark:bg-slate-700">
                      <div
                        className={`h-full rounded-full ${pct >= 95 ? 'bg-rose-500' : 'bg-indigo-500'}`}
                        style={{ width: `${pct}%` }}
                      />
                    </div>
                  )}
                </div>

                <div className="user-actions flex justify-end gap-1.5 border-t border-slate-100 pt-2.5 dark:border-slate-800">
                  <button
                    type="button"
                    onClick={() => {
                      void showUser(u.id, setSubUser);
                      setSubTarget('mihomo');
                      setSubMode('full');
                      setSubTplId('');
                      setSubPreview(null);
                    }}
                    className="btn-secondary flex-1"
                  >
                    <Link2 className="h-3.5 w-3.5" />
                    订阅
                  </button>
                  <button
                    type="button"
                    onClick={() => openEdit(u)}
                    className="btn-secondary flex-1"
                    title="编辑用户"
                    aria-label="编辑用户"
                  >
                    <Edit3 className="h-3.5 w-3.5" />
                    编辑
                  </button>
                  <ActionMenu
                    size="sm"
                    label="更多"
                    ariaLabel={`更多操作 · ${u.username}`}
                    items={[
                      {
                        key: 'keys',
                        label: '密钥与订阅令牌',
                        description: '查看或轮换 SS2022 密钥与订阅地址',
                        icon: <KeyRound size={14} aria-hidden />,
                        onClick: () => {
                          void showUser(u.id, setKeysUser);
                          setResetUpsk(true);
                          setResetStlsPwd(true);
                          setResetSubToken(false);
                        },
                      },
                      {
                        key: 'reset-traffic',
                        label: '清零已用流量',
                        description: '重置该用户当前累计上下行统计',
                        icon: <RotateCcw size={14} aria-hidden />,
                        tone: 'danger',
                        dividerBefore: true,
                        onClick: () => setConfirmState({ type: 'reset_user_traffic', user: u }),
                      },
                      {
                        key: 'delete-user',
                        label: '删除用户',
                        description: '永久移除账号并吊销节点授权',
                        icon: <Trash2 size={14} aria-hidden />,
                        tone: 'danger',
                        onClick: () => setConfirmState({ type: 'delete_user', user: u }),
                      },
                    ]}
                  />
                </div>
              </div>
            );
          })
        )}
      </div>

      {/* Desktop Table (Pinned Admin Row + Regular Users) */}
      <div className="card hidden overflow-hidden md:block">
        <div className="overflow-x-auto">
          <table className="min-w-full divide-y divide-slate-200 text-sm dark:divide-slate-800">
            <thead className="bg-slate-50 text-left text-xs font-semibold whitespace-nowrap text-slate-500 dark:bg-slate-800/50 dark:text-slate-400">
              <tr>
                <th className="px-3 py-3">用户</th>
                <th className="px-3 py-3">状态</th>
                <th className="px-3 py-3">已用流量 / 配额</th>
                <th className="px-3 py-3">重置日</th>
                <th className="px-3 py-3">到期时间</th>
                <th className="px-3 py-3">可用节点</th>
                <th className="px-3 py-3 text-right">操作</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
              {/* Pinned Admin Row */}
              <tr className="bg-indigo-50/40 hover:bg-indigo-50/70 dark:bg-indigo-950/20 dark:hover:bg-indigo-950/35">
                <td className="px-3 py-3">
                  <div className="flex items-center gap-2">
                    <span className="inline-flex items-center gap-1 rounded-md bg-indigo-100 px-1.5 py-0.5 text-[11px] font-semibold text-indigo-700 dark:bg-indigo-950/80 dark:text-indigo-300">
                      <Shield className="h-3 w-3" />
                      管理员
                    </span>
                  </div>
                  <div className="text-[11px] text-slate-400">Snell + ShadowTLS v3</div>
                </td>
                <td className="px-3 py-3">
                  <span className="inline-flex whitespace-nowrap rounded-full bg-emerald-100 px-2.5 py-0.5 text-xs font-medium text-emerald-700 dark:bg-emerald-950/70 dark:text-emerald-300">
                    正常
                  </span>
                </td>
                <td className="px-3 py-3 font-mono text-xs">
                  <button
                    type="button"
                    onClick={() => setAdminBreakdownOpen(true)}
                    className="group text-left hover:text-indigo-600 dark:hover:text-indigo-400"
                    title="点击查看管理员各节点 Snell 流量使用分布"
                  >
                    <div className="inline-flex items-center gap-1.5 underline decoration-dotted underline-offset-4">
                      <BarChart3 className="h-3.5 w-3.5 text-indigo-500 opacity-75 group-hover:opacity-100" />
                      <span>{adminTraffic ? formatBytes(adminUsedBytes) : loading ? '—' : '暂不可用'} / 不限</span>
                    </div>
                  </button>
                </td>
                <td className="px-3 py-3 whitespace-nowrap text-xs text-slate-500 dark:text-slate-400">不自动重置</td>
                <td className="px-3 py-3 whitespace-nowrap text-xs text-slate-500 dark:text-slate-400">永不过期</td>
                <td className="px-3 py-3">
                  <span className="inline-flex whitespace-nowrap items-center gap-1 rounded-lg border border-indigo-200 bg-white/80 px-2 py-1 text-xs font-medium text-indigo-700 dark:border-indigo-900 dark:bg-slate-900/70 dark:text-indigo-300">
                    <Shield className="h-3.5 w-3.5" />
                    {snellNodesCount} / {nodes.length} (Snell)
                  </span>
                </td>
                <td className="px-3 py-3">
                  <div className="flex flex-nowrap justify-end gap-1">
                    <button
                      type="button"
                      onClick={() => {
                        setAdminPreview(null);
                        void showAdminSubscription();
                      }}
                      className="btn-secondary px-2.5 py-1 text-xs"
                    >
                      <Link2 className="h-3.5 w-3.5" />
                      订阅
                    </button>
                    <button
                      type="button"
                      onClick={() => setConfirmState({ type: 'reset_admin_traffic' })}
                      className="btn-secondary text-rose-600 hover:bg-rose-50 dark:text-rose-400 dark:hover:bg-rose-950/50"
                      title="清零管理员流量统计"
                    >
                      <RotateCcw className="h-3.5 w-3.5" />
                      清零
                    </button>
                  </div>
                </td>
              </tr>

              {filteredUsers.length === 0 && !loading ? (
                <tr>
                  <td colSpan={7} className="px-3 py-10 text-center text-xs text-slate-500">
                    {users.length === 0 ? '暂无普通用户，点击右上角“添加用户”创建账号。' : '没有符合筛选条件的用户。'}
                  </td>
                </tr>
              ) : (
                filteredUsers.map((u) => {
                  const used = u.used_up_bytes + u.used_down_bytes;
                  const pct =
                    u.traffic_quota_bytes > 0
                      ? Math.min(100, (used / u.traffic_quota_bytes) * 100)
                      : 0;
                  return (
                    <tr key={u.id} className="hover:bg-slate-50/70 dark:hover:bg-slate-800/30">
                      <td className="px-3 py-3">
                        <div className="font-semibold text-slate-900 dark:text-white">{u.username}</div>
                        <div className="font-mono text-[11px] text-slate-400">#{u.id}</div>
                      </td>
                      <td className="px-3 py-3">
                        <UserAvailability user={u} />
                      </td>
                      <td className="px-3 py-3 font-mono text-xs whitespace-nowrap">
                        <button
                          type="button"
                          onClick={() => void openTrafficBreakdown(u)}
                          className="group text-left hover:text-indigo-600 dark:hover:text-indigo-400"
                          title="点击查看各节点流量使用分布"
                        >
                          <div className="inline-flex items-center gap-1.5 underline decoration-dotted underline-offset-4">
                            <BarChart3 className="h-3.5 w-3.5 text-indigo-500 opacity-75 group-hover:opacity-100" />
                            <span>
                              {formatBytes(used)} /{' '}
                              {u.traffic_quota_bytes === 0 ? '不限' : formatBytes(u.traffic_quota_bytes)}
                            </span>
                          </div>
                          {u.traffic_quota_bytes > 0 && (
                            <div className="mt-1 h-1.5 w-28 overflow-hidden rounded-full bg-slate-200 dark:bg-slate-700">
                              <div
                                className={`h-full rounded-full ${pct >= 95 ? 'bg-rose-500' : 'bg-indigo-500'}`}
                                style={{ width: `${pct}%` }}
                              />
                            </div>
                          )}
                        </button>
                      </td>
                      <td className="px-3 py-3 whitespace-nowrap text-xs">
                        {u.next_reset ? `下次重置 ${u.next_reset}` : '不自动重置'}
                      </td>
                      <td className="px-3 py-3 whitespace-nowrap text-xs text-slate-500 dark:text-slate-400">
                        {u.expire_at ? formatDateTime(u.expire_at) : '永不过期'}
                      </td>
                      <td className="px-3 py-3">
                        {(() => {
                          const tableAuthorizedSSIds = (u.node_ids || []).filter((id) =>
                            ssEnabledNodeIdSet.has(id)
                          );
                          const accessSummary = summarizeUserAccess(tableAuthorizedSSIds);
                          return (
                            <button
                              type="button"
                              onClick={() => {
                                setMatrixUser(u);
                                setMatrixNodeIds(tableAuthorizedSSIds);
                              }}
                              title={accessSummary.tooltip}
                              className="inline-flex whitespace-nowrap items-center gap-1 rounded-lg border border-slate-200 px-2 py-1 text-xs font-medium hover:bg-slate-100 dark:border-slate-700 dark:hover:bg-slate-800"
                            >
                              <CheckSquare className="h-3.5 w-3.5 text-indigo-500" />
                              {accessSummary.badgeText}
                            </button>
                          );
                        })()}
                      </td>
                      <td className="px-3 py-3">
                        <div className="flex flex-nowrap justify-end gap-1">
                          <button
                            type="button"
                            onClick={() => {
                              void showUser(u.id, setSubUser);
                              setSubTarget('mihomo');
                              setSubMode('full');
                              setSubTplId('');
                              setSubPreview(null);
                            }}
                            className="btn-secondary px-2.5 py-1 text-xs"
                          >
                            <Link2 className="h-3.5 w-3.5" />
                            订阅
                          </button>
                          <button
                            type="button"
                            onClick={() => openEdit(u)}
                            className="btn-secondary px-2.5 py-1 text-xs"
                            title="编辑用户"
                            aria-label="编辑用户"
                          >
                            <Edit3 className="h-3.5 w-3.5" />
                            编辑
                          </button>
                          <ActionMenu
                            size="sm"
                            label="更多"
                            ariaLabel={`更多操作 · ${u.username}`}
                            items={[
                              {
                                key: 'keys',
                                label: '密钥与订阅令牌',
                                description: '查看或轮换 SS2022 密钥与订阅地址',
                                icon: <KeyRound size={14} aria-hidden />,
                                sectionLabel: '低频管理',
                                onClick: () => {
                                  void showUser(u.id, setKeysUser);
                                  setResetUpsk(true);
                                  setResetStlsPwd(true);
                                  setResetSubToken(false);
                                },
                              },
                              {
                                key: 'reset-traffic',
                                label: '清零已用流量',
                                description: '重置该用户当前累计上下行统计',
                                icon: <RotateCcw size={14} aria-hidden />,
                                tone: 'danger',
                                dividerBefore: true,
                                sectionLabel: '危险操作',
                                onClick: () => setConfirmState({ type: 'reset_user_traffic', user: u }),
                              },
                              {
                                key: 'delete-user',
                                label: '删除用户',
                                description: '永久移除账号并吊销所有节点授权',
                                icon: <Trash2 size={14} aria-hidden />,
                                tone: 'danger',
                                onClick: () => setConfirmState({ type: 'delete_user', user: u }),
                              },
                            ]}
                          />
                        </div>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Admin Surge Subscription Config Modal */}
      <Modal
        open={adminSubModalOpen}
        onClose={closeAdminSubscription}
        title="管理员专属 Surge 订阅设置"
        subtitle="仅含 Snell 节点（管理员专属）"
        maxWidthClass="max-w-2xl"
        footer={
          <button type="button" onClick={closeAdminSubscription} className="btn-primary">
            关闭
          </button>
        }
      >
        <div className="space-y-4">
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div>
              <label htmlFor="users-adminmode" className="mb-1 block text-xs font-medium">输出模式</label>
              <select id="users-adminmode"
                className="input-field"
                value={adminMode}
                onChange={(e) => {
                  setAdminMode(e.target.value as SubMode);
                  setAdminPreview(null);
                }}
              >
                <option value="full">full（完整托管配置 #!MANAGED-CONFIG）</option>
                <option value="proxy">proxy（仅 Snell 节点列表）</option>
              </select>
            </div>
            <div>
              <label htmlFor="users-admintplid" className="mb-1 block text-xs font-medium">Admin Surge 模板</label>
              <select id="users-admintplid"
                className="input-field"
                value={adminTplId}
                onChange={(e) => {
                  setAdminTplId(e.target.value);
                  setAdminPreview(null);
                }}
              >
                <option value="">默认 surge_admin 模板</option>
                {adminSurgeTemplates.map((t) => (
                  <option key={t.id} value={String(t.id)}>
                    {t.name} {t.is_default ? '(默认)' : ''}
                  </option>
                ))}
              </select>
            </div>
          </div>

          <div>
            <label htmlFor="users-adminsubtoken" className="mb-1 block text-xs font-medium">管理员订阅 Token</label>
            <div className="flex flex-col gap-2 sm:flex-row">
              <input id="users-adminsubtoken"
                type="text"
                className="input-field font-mono text-xs"
                value={adminSubToken}
                onChange={(e) => {
                  setAdminSubToken(e.target.value);
                  setAdminPreview(null);
                }}
              />
              <div className="flex shrink-0 gap-2">
                <button
                  type="button"
                  disabled={adminSubTokenSaving}
                  onClick={() => setConfirmAdminTokenReset(true)}
                  className="btn-secondary flex-1 sm:flex-none px-3 text-xs"
                  title="随机生成并保存新 Token"
                >
                  <Sparkles className="h-3.5 w-3.5" />
                  重置
                </button>
                <button
                  type="button"
                  disabled={adminSubTokenSaving}
                  onClick={() => void handleSaveAdminToken()}
                  className="btn-primary flex-1 sm:flex-none px-3 text-xs"
                  title="保存手动修改的 Token"
                >
                  <Save className="h-3.5 w-3.5" />
                  保存
                </button>
              </div>
            </div>
          </div>

          {adminSubUrl && (
            <div className="flex flex-col gap-4 rounded-lg border border-slate-200 bg-slate-50 p-3.5 sm:flex-row sm:items-center sm:justify-between dark:border-slate-800 dark:bg-slate-800/60">
              <div className="min-w-0 flex-1 space-y-2.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-xs font-semibold text-slate-600 dark:text-slate-300">
                    Admin Surge 订阅地址
                  </span>
                  <div className="flex flex-wrap gap-2">
                    <button
                      type="button"
                      onClick={() => void handlePreviewAdminSub()}
                      disabled={adminPreviewLoading}
                      className="btn-secondary px-2.5 py-1 text-xs"
                    >
                      {adminPreviewLoading ? '加载中...' : adminPreview !== null ? '收起预览' : '预览输出'}
                    </button>
                    <CopyButton text={adminSubUrl} label="复制链接" />
                    <a
                      href={`surge:///install-config?url=${encodeURIComponent(adminSubUrl)}`}
                      className="btn-primary px-2.5 py-1 text-xs"
                    >
                      <ExternalLink className="h-3.5 w-3.5" />
                      一键导入 Surge
                    </a>
                  </div>
                </div>
                <code className="block break-all font-mono text-xs text-indigo-600 dark:text-indigo-400">
                  {adminSubUrl}
                </code>
              </div>
              <div className="flex shrink-0 justify-center">
                <QrCodeBox value={adminSubUrl} size={136} label="Surge 扫码导入" />
              </div>
            </div>
          )}

          {adminPreview !== null && (
            <pre className="max-h-64 overflow-auto rounded-lg bg-slate-900 p-3 font-mono text-xs text-slate-100">
              {adminPreview}
            </pre>
          )}
        </div>
      </Modal>

      {/* Admin Traffic Breakdown Modal */}
      <Modal
        open={adminBreakdownOpen}
        onClose={() => setAdminBreakdownOpen(false)}
        title="管理员节点流量明细"
        subtitle="按节点累计用量降序"
        maxWidthClass="max-w-2xl"
        footer={
          <button type="button" onClick={() => setAdminBreakdownOpen(false)} className="btn-primary">
            关闭
          </button>
        }
      >
        <div className="space-y-4">
          <div className="grid grid-cols-2 gap-3 rounded-xl bg-slate-50 p-3.5 text-xs dark:bg-slate-800/60">
            <div>
              <span className="text-slate-400">管理员 Snell 累计流量</span>
              <p className="mt-0.5 font-mono text-sm font-bold text-slate-900 dark:text-white">
                {adminTraffic ? formatBytes(adminUsedBytes) : '暂未获取'}
              </p>
            </div>
            <div>
              <span className="text-slate-400">记录节点数</span>
              <p className="mt-0.5 font-mono text-sm font-bold text-indigo-600 dark:text-indigo-400">
                {adminTraffic?.items.length ?? 0} 个节点
              </p>
            </div>
          </div>

          {!adminTraffic || adminTraffic.items.length === 0 ? (
            <div className="rounded-xl border border-slate-200 px-4 py-8 text-center text-xs text-slate-500 dark:border-slate-800">
              暂无使用记录
            </div>
          ) : (
            <div className="overflow-x-auto rounded-xl border border-slate-200 dark:border-slate-800">
              <table className="min-w-full divide-y divide-slate-200 text-xs dark:divide-slate-800">
                <thead className="bg-slate-50 text-left font-semibold text-slate-500 dark:bg-slate-800/60 dark:text-slate-400">
                  <tr>
                    <th className="px-3.5 py-2.5">节点</th>
                    <th className="px-3.5 py-2.5">已用流量</th>
                    <th className="px-3.5 py-2.5">占比</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                  {adminTraffic.items.map((item) => {
                    const denom = adminUsedBytes > 0 ? adminUsedBytes : item.total_bytes;
                    const sharePct = denom > 0 ? Math.min(100, (item.total_bytes / denom) * 100) : 0;
                    return (
                      <tr key={item.node_id}>
                        <td className="px-3.5 py-2.5 font-medium text-slate-900 dark:text-white">
                          {item.node_name}
                          {item.region_tag && (
                            <span className="ml-1.5 rounded bg-slate-100 px-1.5 py-0.5 text-[10px] uppercase text-slate-600 dark:bg-slate-800 dark:text-slate-300">
                              {item.region_tag}
                            </span>
                          )}
                        </td>
                        <td className="px-3.5 py-2.5 font-mono font-semibold text-slate-800 dark:text-slate-200">
                          {formatBytes(item.total_bytes)}
                        </td>
                        <td className="w-40 px-3.5 py-2.5">
                          <div className="flex items-center gap-2">
                            <div className="h-1.5 flex-1 overflow-hidden rounded-full bg-slate-100 dark:bg-slate-800">
                              <div
                                className="h-full rounded-full bg-indigo-500"
                                style={{ width: `${Math.max(3, sharePct)}%` }}
                              />
                            </div>
                            <span className="w-11 text-right font-mono text-[11px] text-slate-500">
                              {sharePct.toFixed(1)}%
                            </span>
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </Modal>

      {/* User Traffic Breakdown Modal */}
      <Modal
        open={Boolean(breakdownUser)}
        onClose={() => setBreakdownUser(null)}
        title={`节点流量使用明细 — ${breakdownUser?.username ?? ''}`}
        subtitle="当前周期按节点降序"
        maxWidthClass="max-w-2xl"
        footer={
          <button type="button" onClick={() => setBreakdownUser(null)} className="btn-primary">
            关闭
          </button>
        }
      >
        {breakdownLoading ? (
          <p className="py-8 text-center text-sm text-slate-500">正在加载流量明细...</p>
        ) : breakdownData ? (
          <div className="space-y-4">
            <div className="grid grid-cols-3 gap-2 sm:gap-3 rounded-xl bg-slate-50 p-3 sm:p-3.5 text-xs dark:bg-slate-800/60">
              <div>
                <span className="text-slate-400">总下载</span>
                <p className="mt-0.5 font-mono text-sm font-bold text-emerald-600 dark:text-emerald-400">
                  {formatBytes(breakdownData.total_down_bytes)}
                </p>
              </div>
              <div>
                <span className="text-slate-400">总上传</span>
                <p className="mt-0.5 font-mono text-sm font-bold text-indigo-600 dark:text-indigo-400">
                  {formatBytes(breakdownData.total_up_bytes)}
                </p>
              </div>
              <div>
                <span className="text-slate-400">用户已用合计</span>
                <p className="mt-0.5 font-mono text-sm font-bold text-slate-900 dark:text-white">
                  {formatBytes(breakdownData.total_bytes)}
                </p>
              </div>
            </div>

            {breakdownData.items.length === 0 ? (
              <div className="rounded-xl border border-slate-200 px-4 py-8 text-center text-xs text-slate-500 dark:border-slate-800">
                暂无节点流量记录
              </div>
            ) : (
              <>
                <div className="space-y-2 sm:hidden">
                  {breakdownData.items.map((item) => {
                    const denom = breakdownData.total_bytes > 0 ? breakdownData.total_bytes : item.total_bytes;
                    const sharePct = denom > 0 ? Math.min(100, (item.total_bytes / denom) * 100) : 0;
                    return (
                      <div key={item.node_id} className="rounded-lg border border-slate-200 p-2.5 text-xs dark:border-slate-800">
                        <div className="flex items-center justify-between gap-2">
                          <span className="truncate font-medium text-slate-900 dark:text-white">{item.node_name}</span>
                          <span className="shrink-0 font-mono font-semibold text-slate-800 dark:text-slate-200">
                            {formatBytes(item.total_bytes)} · {sharePct.toFixed(1)}%
                          </span>
                        </div>
                        <div className="mt-1 flex items-center justify-between gap-2 font-mono text-[11px]">
                          <span className="text-emerald-600 dark:text-emerald-400">↓ {formatBytes(item.down_bytes)}</span>
                          <span className="text-indigo-600 dark:text-indigo-400">↑ {formatBytes(item.up_bytes)}</span>
                        </div>
                      </div>
                    );
                  })}
                </div>
                <div className="hidden overflow-x-auto rounded-xl border border-slate-200 sm:block dark:border-slate-800">
                  <table className="min-w-full divide-y divide-slate-200 text-xs dark:divide-slate-800">
                    <thead className="bg-slate-50 text-left font-semibold text-slate-500 dark:bg-slate-800/60 dark:text-slate-400">
                      <tr>
                        <th className="px-3.5 py-2.5">节点</th>
                        <th className="px-3.5 py-2.5">下载</th>
                        <th className="px-3.5 py-2.5">上传</th>
                        <th className="px-3.5 py-2.5">总计</th>
                        <th className="px-3.5 py-2.5">占比</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-100 dark:divide-slate-800">
                      {breakdownData.items.map((item) => {
                        const denom = breakdownData.total_bytes > 0 ? breakdownData.total_bytes : item.total_bytes;
                        const sharePct = denom > 0 ? Math.min(100, (item.total_bytes / denom) * 100) : 0;
                        return (
                          <tr key={item.node_id}>
                            <td className="px-3.5 py-2.5 font-medium text-slate-900 dark:text-white">
                              {item.node_name}
                              {item.region_tag && (
                                <span className="ml-1.5 rounded bg-slate-100 px-1.5 py-0.5 text-[10px] uppercase text-slate-600 dark:bg-slate-800 dark:text-slate-300">
                                  {item.region_tag}
                                </span>
                              )}
                            </td>
                            <td className="px-3.5 py-2.5 font-mono text-emerald-600 dark:text-emerald-400">
                              {formatBytes(item.down_bytes)}
                            </td>
                            <td className="px-3.5 py-2.5 font-mono text-indigo-600 dark:text-indigo-400">
                              {formatBytes(item.up_bytes)}
                            </td>
                            <td className="px-3.5 py-2.5 font-mono font-semibold text-slate-800 dark:text-slate-200">
                              {formatBytes(item.total_bytes)}
                            </td>
                            <td className="w-36 px-3.5 py-2.5">
                              <div className="flex items-center gap-2">
                                <div className="h-1.5 flex-1 overflow-hidden rounded-full bg-slate-100 dark:bg-slate-800">
                                  <div
                                    className="h-full rounded-full bg-indigo-500"
                                    style={{ width: `${Math.max(3, sharePct)}%` }}
                                  />
                                </div>
                                <span className="w-11 text-right font-mono text-[11px] text-slate-500">
                                  {sharePct.toFixed(1)}%
                                </span>
                              </div>
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              </>
            )}
          </div>
        ) : null}
      </Modal>

      {/* Create/Edit User Modal */}
      <Modal
        busy={saving}
        open={editOpen}
        onClose={() => setEditOpen(false)}
        title={editingUser === null ? '添加用户' : `编辑用户 — ${editingUser.username}`}
        footer={
          <>
            <button type="button" data-modal-dismiss className="btn-secondary">
              取消
            </button>
            <button type="submit" form="user-form" disabled={saving} className="btn-primary">
              {saving ? '保存中...' : '保存用户'}
            </button>
          </>
        }
      >
        <form id="user-form" onSubmit={handleSaveUser} className="space-y-4">
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <div>
              <label htmlFor="users-username" className="mb-1 block text-xs font-medium">用户名 *</label>
              <input id="users-username"
                type="text"
                className="input-field"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                required
              />
            </div>
            <div>
              <label htmlFor="users-resetday" className="mb-1 block text-xs font-medium">月度流量重置日（0 = 关闭，1–31）</label>
              <NumericInput id="users-resetday"
                min={0}
                max={31}
                className="input-field"
                value={resetDay}
                onChange={setResetDay}
                required
              />
            </div>
          </div>

          <ByteSizeInput
            label="流量配额"
            value={quotaBytes}
            onChange={setQuotaBytes}
            zeroText="0 = 无限流量配额"
          />

          <div>
            <div className="mb-1 flex flex-wrap items-center justify-between gap-2">
              <label htmlFor="users-expiration" className="text-xs font-medium">过期时间（可选）</label>
              <div className="flex flex-wrap items-center gap-1.5">
                {(
                  [
                    ['+7天', 7],
                    ['+30天', 30],
                    ['+90天', 90],
                    ['+1年', 365],
                  ] as const
                ).map(([lbl, days]) => (
                  <button
                    key={lbl}
                    type="button"
                    onClick={() => setExpireInput(toLocalDateTimeOffset(days * 86400 * 1000))}
                    className="rounded bg-slate-100 px-2 py-1 max-sm:min-h-[36px] max-sm:px-2.5 text-[11px] font-medium text-slate-700 hover:bg-slate-200 dark:bg-slate-800 dark:text-slate-300 dark:hover:bg-slate-700"
                  >
                    {lbl}
                  </button>
                ))}
                {expireInput && (
                  <button
                    type="button"
                    onClick={() => setExpireInput('')}
                    className="text-xs text-indigo-600 hover:underline dark:text-indigo-400"
                  >
                    永不过期
                  </button>
                )}
              </div>
            </div>
            <input id="users-expiration"
              type="datetime-local"
              className="input-field"
              value={expireInput}
              onChange={(e) => setExpireInput(e.target.value)}
            />
          </div>

          <label className="flex items-center gap-2 text-sm font-medium">
            <input
              type="checkbox"
              checked={enabled}
              onChange={(e) => setEnabled(e.target.checked)}
              className="h-4 w-4 rounded border-slate-300 text-indigo-600"
            />
            启用该用户
          </label>

          <div>
            <label className="mb-1.5 block text-xs font-medium">节点与集群访问授权</label>
            <ClusterNodeAccessPicker
              clusters={authAccessChoices.clusters}
              standaloneNodes={authAccessChoices.standaloneNodes}
              selectedIds={selectedNodeIds}
              onChange={setSelectedNodeIds}
              compact
            />
          </div>
        </form>
      </Modal>

      {/* Node Access Matrix Modal */}
      <Modal
        busy={matrixSaving}
        open={Boolean(matrixUser)}
        onClose={() => setMatrixUser(null)}
        title={`节点访问权限 — ${matrixUser?.username ?? ''}`}
        subtitle="保存后立即同步至授权节点"
        maxWidthClass="max-w-2xl"
        footer={
          <>
            <button type="button" data-modal-dismiss className="btn-secondary">
              取消
            </button>
            <button type="button" onClick={() => void handleSaveMatrix()} disabled={matrixSaving} className="btn-primary">
              {matrixSaving ? '保存中...' : '保存权限'}
            </button>
          </>
        }
      >
        <div data-guard-edits>
        <ClusterNodeAccessPicker
          clusters={authAccessChoices.clusters}
          standaloneNodes={authAccessChoices.standaloneNodes}
          selectedIds={matrixNodeIds}
          onChange={setMatrixNodeIds}
        />
        </div>
      </Modal>

      {/* Reset Keys Modal */}
      <Modal
        busy={keysBusy}
        open={Boolean(keysUser)}
        onClose={() => { cancelDetail(); setKeysUser(null); }}
        title={`密钥凭证与重置 — ${keysUser?.username ?? ''}`}
        maxWidthClass="max-w-lg"
        footer={
          <>
            <button type="button" data-modal-dismiss className="btn-secondary">
              关闭
            </button>
            <button
              type="button"
              onClick={() => void handleResetKeys()}
              disabled={keysBusy || (!resetUpsk && !resetStlsPwd && !resetSubToken)}
              className="btn-danger"
            >
              {keysBusy ? '重置中...' : '确认重置密钥'}
            </button>
          </>
        }
      >
        {keysUser && (
          <div className="space-y-4">
            <div className="space-y-2.5 rounded-lg bg-slate-50 p-3 font-mono text-xs dark:bg-slate-800/70">
              {(
                [
                  ['16B uPSK', keysUser.ss_upsk_16],
                  ['32B uPSK', keysUser.ss_upsk_32],
                  ['ShadowTLS 密码', keysUser.stls_password],
                  ['订阅 Token', keysUser.sub_token],
                ] as const
              ).map(([label, val]) => (
                <div key={label} className="flex items-start justify-between gap-2">
                  <div className="min-w-0 flex-1">
                    <span className="text-slate-400">{label}：</span>
                    <span className="break-all text-slate-800 dark:text-slate-200">{val}</span>
                  </div>
                  <CopyButton text={val} label="复制" />
                </div>
              ))}
            </div>

            <p className="text-xs text-slate-500 dark:text-slate-400">
              勾选需要重新生成的凭证；仅重置订阅 Token 不会断开现有节点连接。
            </p>

            <div className="space-y-2">
              <label className="flex items-center gap-2 text-sm font-medium">
                <input
                  type="checkbox"
                  checked={resetUpsk}
                  onChange={(e) => setResetUpsk(e.target.checked)}
                  className="h-4 w-4 rounded border-slate-300 text-rose-600"
                />
                重置 SS2022 密钥 (16B / 32B uPSK)
              </label>
              <label className="flex items-center gap-2 text-sm font-medium">
                <input
                  type="checkbox"
                  checked={resetStlsPwd}
                  onChange={(e) => setResetStlsPwd(e.target.checked)}
                  className="h-4 w-4 rounded border-slate-300 text-rose-600"
                />
                重置 ShadowTLS 密码
              </label>
              <label className="flex items-center gap-2 text-sm font-medium">
                <input
                  type="checkbox"
                  checked={resetSubToken}
                  onChange={(e) => setResetSubToken(e.target.checked)}
                  className="h-4 w-4 rounded border-slate-300 text-rose-600"
                />
                重置订阅链接 Token（旧订阅链接将立即失效）
              </label>
            </div>
          </div>
        )}
      </Modal>

      {/* Subscription URL & Preview Modal */}
      <Modal
        open={Boolean(subUser)}
        onClose={closeSubscription}
        title={`用户订阅链接 — ${subUser?.username ?? ''}`}
        subtitle="仅含已授权的 SS2022 节点"
        maxWidthClass="max-w-2xl"
        footer={
          <button type="button" onClick={closeSubscription} className="btn-primary">
            关闭
          </button>
        }
      >
        {subUser && (
          <div className="space-y-4">
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
              <div>
                <label htmlFor="users-subtarget" className="mb-1 block text-xs font-medium">客户端类型</label>
                <select id="users-subtarget"
                  className="input-field"
                  value={subTarget}
                  onChange={(e) => {
                    const next = e.target.value as SubTarget;
                    setSubTarget(next);
                    setSubTplId('');
                    setSubPreview(null);
                  }}
                >
                  <option value="mihomo">Clash Meta / Mihomo</option>
                  <option value="surge">Surge</option>
                  <option value="shadowrocket">Shadowrocket</option>
                </select>
              </div>
              <div>
                <label htmlFor="users-submode" className="mb-1 block text-xs font-medium">输出模式</label>
                <select id="users-submode"
                  className="input-field"
                  value={subMode}
                  disabled={subTarget === 'shadowrocket'}
                  onChange={(e) => {
                    setSubMode(e.target.value as SubMode);
                    setSubPreview(null);
                  }}
                >
                  <option value="full">full（完整托管配置）</option>
                  <option value="proxy">proxy（仅节点列表）</option>
                </select>
              </div>
              <div>
                <label htmlFor="users-subtplid" className="mb-1 block text-xs font-medium">规则模板</label>
                <select id="users-subtplid"
                  className="input-field"
                  value={subTplId}
                  disabled={subTarget === 'shadowrocket'}
                  onChange={(e) => {
                    setSubTplId(e.target.value);
                    setSubPreview(null);
                  }}
                >
                  <option value="">默认模板</option>
                  {matchingTemplates.map((t) => (
                    <option key={t.id} value={String(t.id)}>
                      {t.name} {t.is_default ? '(默认)' : ''}
                    </option>
                  ))}
                </select>
              </div>
            </div>

            <div className="flex flex-col gap-4 rounded-lg border border-slate-200 bg-slate-50 p-3.5 sm:flex-row sm:items-center sm:justify-between dark:border-slate-800 dark:bg-slate-800/60">
              <div className="min-w-0 flex-1 space-y-2.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-xs font-semibold text-slate-600 dark:text-slate-300">
                    订阅链接
                  </span>
                  <div className="flex flex-wrap gap-2">
                    <button
                      type="button"
                      onClick={() => void handlePreviewSub()}
                      disabled={previewLoading}
                      className="btn-secondary px-2.5 py-1 text-xs"
                    >
                      {previewLoading ? '加载中...' : subPreview !== null ? '收起预览' : '预览输出'}
                    </button>
                    <CopyButton text={subUrl} label="复制链接" />
                    <a
                      href={
                        subTarget === 'mihomo'
                          ? `clash://install-config?url=${encodeURIComponent(subUrl)}&name=${encodeURIComponent(subUser.username)}`
                          : subTarget === 'surge'
                            ? `surge:///install-config?url=${encodeURIComponent(subUrl)}`
                            : `shadowrocket://add/sub://${toBase64Utf8(subUrl)}?remark=${encodeURIComponent(subUser.username)}`
                      }
                      className="btn-primary px-2.5 py-1 text-xs"
                    >
                      <ExternalLink className="h-3.5 w-3.5" />
                      {subTarget === 'mihomo'
                        ? '导入 Clash'
                        : subTarget === 'surge'
                          ? '导入 Surge'
                          : '导入 Shadowrocket'}
                    </a>
                  </div>
                </div>
                <code className="block break-all font-mono text-xs text-indigo-600 dark:text-indigo-400">
                  {subUrl}
                </code>
              </div>
              <div className="flex shrink-0 justify-center">
                <QrCodeBox
                  value={subUrl}
                  size={136}
                  label={
                    subTarget === 'mihomo'
                      ? 'Clash 扫码导入'
                      : subTarget === 'surge'
                        ? 'Surge 扫码导入'
                        : '小火箭扫码导入'
                  }
                />
              </div>
            </div>

            {subPreview !== null && (
              <pre className="max-h-64 overflow-auto rounded-lg bg-slate-900 p-3 font-mono text-xs text-slate-100">
                {subPreview}
              </pre>
            )}
          </div>
        )}
      </Modal>

      <ConfirmDialog
        open={Boolean(confirmState)}
        onClose={() => setConfirmState(null)}
        onConfirm={handleConfirmAction}
        busy={confirmBusy}
        danger={confirmState?.type === 'delete_user'}
        title={
          confirmState?.type === 'reset_admin_traffic'
            ? '确认清零管理员流量统计'
            : confirmState?.type === 'delete_user'
              ? `确认删除用户「${confirmState.user.username}」`
              : `确认清零「${confirmState?.user.username ?? ''}」的已用流量`
        }
        description={
          confirmState?.type === 'reset_admin_traffic'
            ? '将清空管理员 (Snell) 在各节点的已用流量记录，不影响各节点的总流量统计。'
            : confirmState?.type === 'delete_user'
              ? '删除后该用户的订阅链接和连接密钥将立即失效，并从所有已授权节点同步移除。'
              : '将清零该用户当前周期的已用流量和节点流量分布明细。'
        }
        confirmText={confirmState?.type === 'delete_user' ? '确认删除' : '确认清零'}
      />

      <ConfirmDialog
        open={confirmAdminTokenReset}
        onClose={() => setConfirmAdminTokenReset(false)}
        onConfirm={async () => {
          const next = `adm_${randomHex(16)}`;
          setConfirmAdminTokenReset(false);
          setAdminSubToken(next);
          await handleSaveAdminToken(next);
        }}
        busy={adminSubTokenSaving}
        danger
        title="确认重置管理员订阅 Token"
        description="重置后原管理员 Surge 订阅链接将立即失效，需重新导入。"
        confirmText="确认重置"
      />
    </div>
  );
}

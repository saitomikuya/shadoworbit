import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import {
  ArrowDown,
  ArrowUp,
  ChevronDown,
  Copy,
  Cpu,
  Edit3,
  GitFork,
  Globe,
  Plus,
  RefreshCw,
  RotateCcw,
  Scale,
  Wrench,
  Server,
  SlidersHorizontal,
  Sparkles,
  Terminal,
  Trash2,
  Zap,
} from 'lucide-react';
import { NodeGrants, type GrantMode } from './NodeGrants';
import { UnlockConfigFields } from './UnlockConfigFields';
import { usePrivateDetail } from './usePrivateDetail';
import { api, ApiError } from '../../api/client';
import type {
  DDNSRecordType,
  DNSIPPreference,
  DNSRuleGroup,
  HuaweiCloudZone,
  InstallCmdResponse,
  LBGroupDTO,
  LBStrategy,
  NodeDTO,
  NodeUpsertRequest,
  ServiceCtlAction,
  SnellConfig,
  SnellObfs,
  SnellVersion,
  Socks5UnlockConfig,
  SSConfig,
  SSCipher,
  ThresholdAction,
  TrafficCountMode,
  UnlockMode,
} from '../../types/api';
import { useToast } from '../../contexts/ToastContext';
import { DNSStatus } from './DNSStatus';
import { Modal } from '../../components/Modal';
import { ConfirmDialog } from '../../components/ConfirmDialog';
import { NodeSummary, NodeToolbar, synced, useNodeList } from './NodeList';
import { MaintenanceDialog } from './MaintenanceDialog';
import { isIssue, nodeHealth } from '../../utils/health';
import { HealthPill } from '../../components/Badge';
import { ActionMenu, type ActionMenuItem } from '../../components/ActionMenu';
import { CopyButton } from '../../components/CopyButton';
import { ByteSizeInput } from '../../components/ByteSizeInput';
import { NumericInput } from '../../components/NumericInput';
import {
  formatBytes,
  formatDateTime,
  formatKernelVersion,
  formatSpeed,
  formatUptime,
  randomAlnum,
  randomBase64,
} from '../../utils/format';
import { normalizeSocks5Payload, validateUnlockConfig } from '../../utils/socks5';

const STRATEGY_SHORT_LABELS: Record<LBStrategy, string> = {
  remaining_balance: '动态均衡',
  failover: '主备切换',
  weighted_multi: '多 IP 权重',
};

const DDNS_RECORD_TYPE_LABELS: Record<DDNSRecordType, string> = {
  a: 'A (IPv4)',
  aaaa: 'AAAA (IPv6)',
  dual: 'A + AAAA (双栈)',
};

function makeDefaultForm(sortOrder = 0): NodeUpsertRequest {
  return {
    name: '',
    region_tag: '',
    public_ip: '',
    public_ipv6: '',
    custom_entry_host: '',
    custom_entry_port: 0,
    ddns_enabled: false,
    ddns_zone_id: '',
    ddns_zone_name: '',
    ddns_domain: '',
    ddns_record_type: 'a',
    ddns_ttl: 60,
    sort_order: sortOrder,
    enabled: true,
    snell_config: {
      enabled: true,
      version: 'v5',
      public_port: 18443,
      inner_port: 18444,
      psk: randomAlnum(24),
      obfs: 'off',
      tfo: true,
      dns_ip_preference: 'prefer-ipv4',
      stls_password: randomAlnum(20),
      stls_sni: 'gateway.icloud.com',
    },
    ss_config: {
      enabled: true,
      tcp_port: 28443,
      udp_port: 28444,
      cipher: '2022-blake3-aes-128-gcm',
      ipsk: randomBase64(16),
      stls_sni: 'swdist.apple.com',
      tfo: true,
    },
    dns_unlock_enabled: false,
    dns_unlock_mode: 'dns',
    dns_unlock_server: '',
    socks5_unlock_config: {
      server: '',
      port: 1080,
      username: '',
      password: '',
    },
    dns_rule_group_id: null,
    dns_extra_rules: [],
    traffic_limit_bytes: 0,
    traffic_threshold_bytes: 0,
    traffic_count_mode: 'both',
    threshold_action: 'stop_all',
    billing_reset_day: 1,
  };
}

function nodeToForm(n: NodeDTO): NodeUpsertRequest {
  return {
    name: n.name,
    region_tag: n.region_tag,
    public_ip: n.public_ip,
    public_ipv6: n.public_ipv6,
    custom_entry_host: n.custom_entry_host,
    custom_entry_port: n.custom_entry_port,
    ddns_enabled: Boolean(n.ddns_enabled),
    ddns_zone_id: n.ddns_zone_id || '',
    ddns_zone_name: n.ddns_zone_name || '',
    ddns_domain: n.ddns_domain || '',
    ddns_record_type: n.ddns_record_type || 'a',
    ddns_ttl: n.ddns_ttl || 60,
    sort_order: n.sort_order,
    enabled: n.enabled,
    snell_config: {
      enabled: n.snell_config.enabled,
      version: n.snell_config.version || 'v5',
      public_port: n.snell_config.public_port || 0,
      inner_port: n.snell_config.inner_port || 0,
      psk: n.snell_config.psk || '',
      obfs: n.snell_config.obfs || 'off',
      tfo: Boolean(n.snell_config.tfo),
      dns_ip_preference: n.snell_config.dns_ip_preference || 'prefer-ipv4',
      stls_password: n.snell_config.stls_password || '',
      stls_sni: n.snell_config.stls_sni || '',
    },
    ss_config: {
      enabled: n.ss_config.enabled,
      tcp_port: n.ss_config.tcp_port || 0,
      udp_port: n.ss_config.udp_port || 0,
      cipher: n.ss_config.cipher || '2022-blake3-aes-128-gcm',
      ipsk: n.ss_config.ipsk || '',
      stls_sni: n.ss_config.stls_sni || '',
      tfo: Boolean(n.ss_config.tfo),
    },
    dns_unlock_enabled: n.dns_unlock_enabled,
    dns_unlock_mode: n.dns_unlock_mode === 'socks5' ? 'socks5' : 'dns',
    dns_unlock_server: n.dns_unlock_server,
    socks5_unlock_config: {
      server: n.socks5_unlock_config?.server || '',
      port: n.socks5_unlock_config?.port || 1080,
      username: n.socks5_unlock_config?.username || '',
      password: n.socks5_unlock_config?.password || '',
    },
    dns_rule_group_id: n.dns_rule_group_id,
    dns_extra_rules: n.dns_extra_rules || [],
    traffic_limit_bytes: n.traffic_limit_bytes,
    traffic_threshold_bytes: n.traffic_threshold_bytes,
    traffic_count_mode: n.traffic_count_mode || 'both',
    threshold_action: n.threshold_action || 'stop_all',
    billing_reset_day: n.billing_reset_day >= 1 && n.billing_reset_day <= 31 ? n.billing_reset_day : 1,
  };
}

export function NodesPage() {
  const toast = useToast();
  const { fetchDetail, cancel: cancelDetail } = usePrivateDetail();
  const [searchParams, setSearchParams] = useSearchParams();
  const syncNodeIdParam = Number(searchParams.get('syncNodeId') || 0);

  const [grantMode, setGrantMode] = useState<GrantMode>('all');
  const [grantIds, setGrantIds] = useState<number[]>([]);
  const [nodes, setNodes] = useState<NodeDTO[]>([]);
  const [lbGroups, setLbGroups] = useState<LBGroupDTO[]>([]);
  const [dnsGroups, setDnsGroups] = useState<DNSRuleGroup[]>([]);
  const [zones, setZones] = useState<HuaweiCloudZone[]>([]);
  const [zonesLoading, setZonesLoading] = useState(false);
  const [zonesError, setZonesError] = useState('');
  const [ddnsSyncingId, setDdnsSyncingId] = useState<number | null>(null);
  const [loading, setLoading] = useState(true);
  const [lastUpdated, setLastUpdated] = useState<Date | null>(null);
  const [maintNode, setMaintNode] = useState<NodeDTO | null>(null);
  const list = useNodeList(nodes, loading, syncNodeIdParam);
  const { filteredNodes, canReorder } = list;
  const regionTags = list.tags.map(([key]) => key).filter(Boolean);

  // Create/Edit Modal
  const [editOpen, setEditOpen] = useState(false);
  const [editingId, setEditingId] = useState<number | null>(null);
  const [activeTab, setActiveTab] = useState<'basic' | 'snell' | 'ss' | 'dns' | 'traffic'>('basic');
  const [form, setForm] = useState<NodeUpsertRequest>(() => makeDefaultForm());
  const [ddnsSubdomainPrefix, setDdnsSubdomainPrefix] = useState('');
  const [extraRulesText, setExtraRulesText] = useState('');
  const [saving, setSaving] = useState(false);

  // Cluster Shared Config Modal
  const [clusterEditGroup, setClusterEditGroup] = useState<LBGroupDTO | null>(null);
  const [clusterEditTab, setClusterEditTab] = useState<'snell' | 'ss' | 'dns'>('snell');
  const [clusterSnell, setClusterSnell] = useState<SnellConfig>(() => makeDefaultForm().snell_config);
  const [clusterSS, setClusterSS] = useState<SSConfig>(() => makeDefaultForm().ss_config);
  const [clusterDnsUnlockEnabled, setClusterDnsUnlockEnabled] = useState(false);
  const [clusterDnsUnlockMode, setClusterDnsUnlockMode] = useState<UnlockMode>('dns');
  const [clusterDnsUnlockServer, setClusterDnsUnlockServer] = useState('');
  const [clusterSocks5Unlock, setClusterSocks5Unlock] = useState<Socks5UnlockConfig>({
    server: '',
    port: 1080,
    username: '',
    password: '',
  });
  const [clusterDnsRuleGroupId, setClusterDnsRuleGroupId] = useState<number | null>(null);
  const [clusterDnsExtraRulesText, setClusterDnsExtraRulesText] = useState('');
  const [clusterSaving, setClusterSaving] = useState(false);

  // Install Command Modal
  const [installOpen, setInstallOpen] = useState(false);
  const [installNodeId, setInstallNodeId] = useState<number | null>(null);
  const [installDirInput, setInstallDirInput] = useState('/home/node-agent');
  const [installTab, setInstallTab] = useState<'one_click' | 'compose' | 'docker_run'>('one_click');
  const [installData, setInstallData] = useState<InstallCmdResponse | null>(null);
  const [installLoading, setInstallLoading] = useState(false);

  // Calibrate Traffic Modal
  const [calNode, setCalNode] = useState<NodeDTO | null>(null);
  const [calRx, setCalRx] = useState('0');
  const [calTx, setCalTx] = useState('0');
  const [calSaving, setCalSaving] = useState(false);

  // Service Ctl Modal
  const [ctlNode, setCtlNode] = useState<NodeDTO | null>(null);
  const [ctlBusy, setCtlBusy] = useState(false);

  // Confirm Dialog
  const [confirmState, setConfirmState] = useState<{
    type: 'delete' | 'reset_traffic';
    node: NodeDTO;
  } | null>(null);
  const [confirmBusy, setConfirmBusy] = useState(false);

  const activeLoad = useRef<AbortController>();
  const rulesLoaded = useRef(0);
  const load = useCallback(async (silent = false) => {
    if (silent && activeLoad.current) return;
    activeLoad.current?.abort();
    const controller = new AbortController();
    activeLoad.current = controller;
    const {signal} = controller;
    if (!silent) setLoading(true);
    try {
      const [main, rules, groups] = await Promise.allSettled([
        api.listNodes(signal),
        !silent || Date.now() - rulesLoaded.current > 60_000 ? api.listDnsRules(signal) : null,
        api.listLBGroups(signal),
      ]);
      if (signal.aborted) return;
      if (main.status === 'rejected') throw main.reason;
      setNodes(main.value);
      if (rules.status === 'fulfilled' && rules.value) {
        setDnsGroups(rules.value);
        rulesLoaded.current = Date.now();
      }
      if (groups.status === 'fulfilled') setLbGroups(groups.value);
      if (!silent && (groups.status === 'rejected' || rules.status === 'rejected')) {
        toast.info('部分分组或规则暂时无法获取，节点状态已更新');
      }
      setLastUpdated(new Date());
    } catch (err) {
      if (!silent && !signal.aborted) toast.error(err instanceof ApiError ? err.message : '加载节点列表失败');
    } finally {
      if (activeLoad.current === controller) {
        setLoading(false);
        activeLoad.current = undefined;
      }
    }
  }, [toast]);

  const loadZones = useCallback(async () => {
    setZonesLoading(true);
    setZonesError('');
    try {
      const z = await api.listHuaweiCloudZones();
      setZones(z);
    } catch (err) {
      setZones([]);
      setZonesError(err instanceof ApiError ? err.message : '无法拉取华为云 Zone 列表');
    } finally {
      setZonesLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
    return () => activeLoad.current?.abort();
  }, [load]);

  const targetSyncNode = useMemo(
    () => (syncNodeIdParam > 0 ? nodes.find((n) => n.id === syncNodeIdParam) ?? null : null),
    [nodes, syncNodeIdParam]
  );

  const lbGroupById = useMemo(() => {
    const map = new Map<number, LBGroupDTO>();
    for (const g of lbGroups) {
      map.set(g.id, g);
    }
    return map;
  }, [lbGroups]);

  const editingNode = useMemo(
    () => (editingId !== null ? nodes.find((n) => n.id === editingId) ?? null : null),
    [nodes, editingId]
  );
  const editingLBGroup = useMemo(
    () => (editingNode?.lb_group_id ? lbGroupById.get(editingNode.lb_group_id) ?? null : null),
    [editingNode, lbGroupById]
  );

  type DisplayEntry =
    | { type: 'cluster'; group: LBGroupDTO; members: NodeDTO[] }
    | { type: 'node'; node: NodeDTO };

  const {displayEntries, standaloneNodesList, positions, priority} = useMemo(() => {
    const displayEntries: DisplayEntry[] = [];
    const standaloneNodesList: NodeDTO[] = [];
    const positions = new Map<number, number>();
    const clusters = new Map<number, NodeDTO[]>();
    const priority = new Map<number, number>();
    for (const node of filteredNodes) {
      const group = node.lb_group_id && lbGroupById.get(node.lb_group_id);
      if (!group) {
        positions.set(node.id, standaloneNodesList.length);
        standaloneNodesList.push(node);
        displayEntries.push({type: 'node', node});
        continue;
      }
      let members = clusters.get(group.id);
      if (!members) {
        members = [];
        clusters.set(group.id, members);
        group.member_node_ids?.forEach((id, idx) => priority.set(id, idx));
        displayEntries.push({type: 'cluster', group, members});
      }
      members.push(node);
    }
    for (const members of clusters.values()) {
      members.sort((a,b) => (priority.get(a.id) ?? Infinity) - (priority.get(b.id) ?? Infinity));
    }
    return {displayEntries, standaloneNodesList, positions, priority};
  }, [filteredNodes, lbGroupById]);

  useEffect(() => {
    if (!editOpen) {
      cancelDetail();
      setForm(makeDefaultForm());
    }
  }, [cancelDetail, editOpen]);

  useEffect(() => {
    if (editOpen && form.ddns_enabled && !zones.length) void loadZones();
  }, [editOpen, form.ddns_enabled, loadZones, zones.length]);

  const openCreate = () => {
    cancelDetail();
    const nextSort = nodes.length > 0 ? Math.max(...nodes.map((n) => n.sort_order)) + 1 : 0;
    const def = makeDefaultForm(nextSort);
    if (zones.length > 0) {
      def.ddns_zone_id = zones[0].id;
      def.ddns_zone_name = zones[0].name;
    }
    setGrantMode('all');
    setGrantIds([]);
    setEditingId(null);
    setForm(def);
    setDdnsSubdomainPrefix('');
    setExtraRulesText('');
    setActiveTab('basic');
    setEditOpen(true);
  };

  const openClone = async (node: NodeDTO) => {
    const n = await fetchDetail((signal) => api.getNode(node.id, signal));
    if (!n) return;
    const nextSort = nodes.length > 0 ? Math.max(...nodes.map((x) => x.sort_order)) + 1 : 0;
    const cloned = nodeToForm(n);
    cloned.name = `${n.name}-副本`;
    cloned.public_ip = '';
    cloned.public_ipv6 = '';
    cloned.ddns_enabled = false;
    cloned.ddns_zone_id = '';
    cloned.ddns_zone_name = '';
    cloned.ddns_domain = '';
    cloned.sort_order = nextSort;
    cloned.snell_config.psk = randomAlnum(24);
    cloned.snell_config.stls_password = randomAlnum(20);
    cloned.ss_config.ipsk = randomBase64(
      cloned.ss_config.cipher === '2022-blake3-aes-256-gcm' ? 32 : 16
    );
    setGrantMode('all');
    setGrantIds([]);
    setEditingId(null);
    setForm(cloned);
    setDdnsSubdomainPrefix('');
    setExtraRulesText((n.dns_extra_rules || []).join('\n'));
    setActiveTab('basic');
    setEditOpen(true);
  };

  const openEdit = async ({id}: NodeDTO) => {
    const n = await fetchDetail(signal => api.getNode(id, signal));
    if (!n) return;
    setEditingId(n.id);
    const f = nodeToForm(n);
    setForm(f);
    if (f.ddns_zone_name && f.ddns_domain.endsWith('.' + f.ddns_zone_name)) {
      setDdnsSubdomainPrefix(f.ddns_domain.slice(0, f.ddns_domain.length - f.ddns_zone_name.length - 1));
    } else if (f.ddns_zone_name && f.ddns_domain === f.ddns_zone_name) {
      setDdnsSubdomainPrefix('@');
    } else {
      setDdnsSubdomainPrefix('');
    }
    setExtraRulesText((n.dns_extra_rules || []).join('\n'));
    setActiveTab('basic');
    setEditOpen(true);
  };

  const handleDDNSZoneChange = (zoneId: string) => {
    const z = zones.find((item) => item.id === zoneId);
    const zoneName = z ? z.name : '';
    let nextDomain = form.ddns_domain;
    if (zoneName && ddnsSubdomainPrefix.trim()) {
      const sub = ddnsSubdomainPrefix.trim().replace(/\.+$/, '').toLowerCase();
      nextDomain = sub === '@' ? zoneName : `${sub}.${zoneName}`;
    }
    setForm({
      ...form,
      ddns_zone_id: zoneId,
      ddns_zone_name: zoneName,
      ddns_domain: nextDomain,
    });
  };

  const handleDDNSSubdomainChange = (rawSub: string) => {
    setDdnsSubdomainPrefix(rawSub);
    const sub = rawSub.trim().replace(/\.+$/, '').toLowerCase();
    if (form.ddns_zone_name) {
      const nextDomain =
        sub === '' || sub === '@' ? form.ddns_zone_name : `${sub}.${form.ddns_zone_name}`;
      setForm({ ...form, ddns_domain: nextDomain });
    }
  };

  const handleSyncDDNS = async (node: NodeDTO) => {
    setDdnsSyncingId(node.id);
    try {
      const updated = await api.syncNodeDDNS(node.id);
      setNodes((prev) => prev.map((item) => (item.id === updated.id ? updated : item)));
      const syncedParts = [updated.ddns_last_synced_ipv4, updated.ddns_last_synced_ipv6].filter(Boolean);
      toast.success(
        `DDNS 解析已同步：${updated.ddns_domain}${syncedParts.length > 0 ? ` → ${syncedParts.join(' / ')}` : ''}`
      );
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : 'DDNS 同步失败');
      void load(true);
    } finally {
      setDdnsSyncingId(null);
    }
  };

  const fetchInstallCmd = async (nodeId: number, dir: string, initialOpen = false) => {
    if (initialOpen) {
      setInstallOpen(true);
      setInstallTab('one_click');
      setInstallData(null);
    }
    setInstallNodeId(nodeId);
    setInstallLoading(true);
    try {
      const cmd = await api.getNodeInstallCmd(nodeId, dir);
      setInstallData(cmd);
      if (cmd.install_dir) {
        setInstallDirInput(cmd.install_dir);
      }
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : '获取安装命令失败');
      if (initialOpen) {
        setInstallOpen(false);
      }
    } finally {
      setInstallLoading(false);
    }
  };

  const openInstallCmd = (nodeId: number) => {
    const defaultDir = '/home/node-agent';
    setInstallDirInput(defaultDir);
    void fetchInstallCmd(nodeId, defaultDir, true);
  };

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!form.name.trim()) {
      toast.error('请填写节点名称');
      setActiveTab('basic');
      return;
    }
    const customEntryPort = Number.isNaN(form.custom_entry_port) ? 0 : form.custom_entry_port;
    if (!Number.isInteger(customEntryPort) || customEntryPort < 0 || customEntryPort > 65535) {
      toast.error('自定义入口端口必须为 0 到 65535 之间的整数');
      setActiveTab('basic');
      return;
    }
    const ddnsTTL = Number.isNaN(form.ddns_ttl) ? 60 : form.ddns_ttl;
    if (!Number.isInteger(ddnsTTL) || ddnsTTL < 1 || ddnsTTL > 86400) {
      toast.error('DDNS TTL 必须为 1 到 86400 之间的整数');
      setActiveTab('basic');
      return;
    }
    if (form.ddns_enabled) {
      if (!form.ddns_zone_id.trim()) {
        toast.error('启用 DDNS 时请选择华为云 DNS Zone');
        setActiveTab('basic');
        return;
      }
      if (!form.ddns_domain.trim()) {
        toast.error('启用 DDNS 时请填写绑定域名');
        setActiveTab('basic');
        return;
      }
    }
    const sortOrder = Number.isNaN(form.sort_order) ? 0 : form.sort_order;
    if (!Number.isInteger(sortOrder)) {
      toast.error('排序值必须为整数');
      setActiveTab('basic');
      return;
    }
    const snellPubPort = Number.isNaN(form.snell_config.public_port)
      ? 0
      : form.snell_config.public_port;
    const snellInnerPort = Number.isNaN(form.snell_config.inner_port)
      ? 0
      : form.snell_config.inner_port;
    if (
      !Number.isInteger(snellPubPort) ||
      snellPubPort < 0 ||
      snellPubPort > 65535 ||
      !Number.isInteger(snellInnerPort) ||
      snellInnerPort < 0 ||
      snellInnerPort > 65535
    ) {
      toast.error('Snell 端口必须为 0 到 65535 之间的整数');
      setActiveTab('snell');
      return;
    }
    const ssTcpPort = Number.isNaN(form.ss_config.tcp_port) ? 0 : form.ss_config.tcp_port;
    const ssUdpPort = Number.isNaN(form.ss_config.udp_port) ? 0 : form.ss_config.udp_port;
    if (
      !Number.isInteger(ssTcpPort) ||
      ssTcpPort < 0 ||
      ssTcpPort > 65535 ||
      !Number.isInteger(ssUdpPort) ||
      ssUdpPort < 0 ||
      ssUdpPort > 65535
    ) {
      toast.error('SS2022 端口必须为 0 到 65535 之间的整数');
      setActiveTab('ss');
      return;
    }
    if (
      !Number.isInteger(form.billing_reset_day) ||
      form.billing_reset_day < 1 ||
      form.billing_reset_day > 31
    ) {
      toast.error('月度流量重置日必须为 1 到 31 之间的整数');
      setActiveTab('traffic');
      return;
    }
    const socks5Err = validateUnlockConfig(
      form.dns_unlock_enabled,
      form.dns_unlock_mode,
      form.socks5_unlock_config,
    );
    if (socks5Err) {
      toast.error(socks5Err);
      setActiveTab('dns');
      return;
    }
    const payload: NodeUpsertRequest = {
      ...form,
      name: form.name.trim(),
      region_tag: form.region_tag.trim(),
      public_ip: (form.public_ip ?? '').trim(),
      public_ipv6: (form.public_ipv6 ?? '').trim(),
      custom_entry_host: form.custom_entry_host.trim(),
      custom_entry_port: customEntryPort,
      ddns_enabled: Boolean(form.ddns_enabled),
      ddns_zone_id: form.ddns_zone_id.trim(),
      ddns_zone_name: form.ddns_zone_name.trim().toLowerCase().replace(/\.+$/, ''),
      ddns_domain: form.ddns_domain.trim().toLowerCase().replace(/\.+$/, ''),
      ddns_record_type: form.ddns_record_type || 'a',
      ddns_ttl: ddnsTTL,
      sort_order: sortOrder,
      snell_config: {
        ...form.snell_config,
        public_port: snellPubPort,
        inner_port: snellInnerPort,
      },
      ss_config: {
        ...form.ss_config,
        tcp_port: ssTcpPort,
        udp_port: ssUdpPort,
      },
      dns_unlock_mode: form.dns_unlock_mode,
      dns_unlock_server: form.dns_unlock_server.trim(),
      socks5_unlock_config: normalizeSocks5Payload(form.socks5_unlock_config),
      dns_rule_group_id: form.dns_rule_group_id ?? null,
      dns_extra_rules: extraRulesText
        .split('\n')
        .map((s) => s.trim())
        .filter(Boolean),
    };

    setSaving(true);
    try {
      if (editingId === null) {
        const mode = payload.ss_config.enabled ? grantMode : 'none';
        if (mode === 'selected' && !grantIds.length) {
          toast.error('请勾选用户或选择暂不授权');
          setActiveTab('basic');
          return;
        }
        const created = await api.createNode({
          ...payload, grant_mode: mode, grant_user_ids: mode === 'selected' ? grantIds : undefined,
        });
        toast.success(`已创建节点 "${created.name}"`);
        setEditOpen(false);
        await load();
        void openInstallCmd(created.id);
      } else {
        const updated = await api.updateNode(editingId, payload);
        if (updated.synced_node_ids && updated.synced_node_ids.length > 1) {
          toast.success(
            `已更新节点 "${updated.name}"，并自动同步共享配置至集群「${updated.synced_lb_group_name || editingLBGroup?.name || `#${updated.synced_lb_group_id}`}」全部 ${updated.synced_node_ids.length} 台节点`
          );
        } else {
          toast.success(`已更新节点 "${updated.name}"`);
        }
        setEditOpen(false);
        await load();
      }
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : '保存节点失败');
    } finally {
      setSaving(false);
    }
  };

  useEffect(() => {
    if (!clusterEditGroup) {
      const defaults = makeDefaultForm();
      setClusterSnell(defaults.snell_config);
      setClusterSS(defaults.ss_config);
    }
  }, [clusterEditGroup]);

  const openClusterEdit = async ({id}: LBGroupDTO) => {
    const g = await fetchDetail(signal => api.getLBGroup(id, signal));
    if (!g) return;
    const firstMember = (g.member_node_ids || []).map((id) => nodes.find((n) => n.id === id)).find(Boolean);
    setClusterEditGroup(g);
    setClusterEditTab('snell');
    setClusterSnell({
      enabled: g.snell_config.enabled,
      version: g.snell_config.version || 'v5',
      public_port: g.snell_config.public_port || 18443,
      inner_port: 0,
      psk: g.snell_config.psk || '',
      obfs: g.snell_config.obfs || 'off',
      tfo: Boolean(g.snell_config.tfo),
      dns_ip_preference:
        g.snell_config.dns_ip_preference ||
        firstMember?.snell_config?.dns_ip_preference ||
        'prefer-ipv4',
      stls_password: g.snell_config.stls_password || '',
      stls_sni: g.snell_config.stls_sni || '',
    });
    setClusterSS({
      enabled: g.ss_config.enabled,
      tcp_port: g.ss_config.tcp_port || 28443,
      udp_port: g.ss_config.udp_port || 28444,
      cipher: g.ss_config.cipher || '2022-blake3-aes-128-gcm',
      ipsk: g.ss_config.ipsk || '',
      stls_sni: g.ss_config.stls_sni || '',
      tfo: Boolean(g.ss_config.tfo),
    });
    setClusterDnsUnlockEnabled(Boolean(g.dns_unlock_enabled));
    setClusterDnsUnlockMode(g.dns_unlock_mode === 'socks5' ? 'socks5' : 'dns');
    setClusterDnsUnlockServer(g.dns_unlock_server || '');
    setClusterSocks5Unlock({
      server: g.socks5_unlock_config?.server || '',
      port: g.socks5_unlock_config?.port || 1080,
      username: g.socks5_unlock_config?.username || '',
      password: g.socks5_unlock_config?.password || '',
    });
    setClusterDnsRuleGroupId(g.dns_rule_group_id ?? null);
    setClusterDnsExtraRulesText((g.dns_extra_rules || []).join('\n'));
  };

  const handleSaveClusterEdit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!clusterEditGroup) return;
    const snellPubPort = Number.isNaN(clusterSnell.public_port) ? 0 : clusterSnell.public_port;
    if (!Number.isInteger(snellPubPort) || snellPubPort < 0 || snellPubPort > 65535) {
      toast.error('Snell 端口必须为 0 到 65535 之间的整数');
      setClusterEditTab('snell');
      return;
    }
    const ssTcpPort = Number.isNaN(clusterSS.tcp_port) ? 0 : clusterSS.tcp_port;
    const ssUdpPort = Number.isNaN(clusterSS.udp_port) ? 0 : clusterSS.udp_port;
    if (
      !Number.isInteger(ssTcpPort) ||
      ssTcpPort < 0 ||
      ssTcpPort > 65535 ||
      !Number.isInteger(ssUdpPort) ||
      ssUdpPort < 0 ||
      ssUdpPort > 65535
    ) {
      toast.error('SS2022 端口必须为 0 到 65535 之间的整数');
      setClusterEditTab('ss');
      return;
    }
    const clusterSocks5Err = validateUnlockConfig(
      clusterDnsUnlockEnabled,
      clusterDnsUnlockMode,
      clusterSocks5Unlock,
    );
    if (clusterSocks5Err) {
      toast.error(clusterSocks5Err);
      setClusterEditTab('dns');
      return;
    }
    setClusterSaving(true);
    try {
      const g = clusterEditGroup;
      await api.updateLBGroup(g.id, {
        name: g.name,
        region_tag: g.region_tag,
        enabled: g.enabled,
        sort_order: g.sort_order,
        dns_zone_id: g.dns_zone_id,
        dns_zone_name: g.dns_zone_name,
        dns_domain: g.dns_domain,
        dns_ttl: g.dns_ttl || 60,
        strategy: g.strategy,
        switch_diff_bytes: g.switch_diff_bytes,
        switch_cooldown_minutes: g.switch_cooldown_minutes,
        failover_threshold_percent: g.failover_threshold_percent || 90,
        snell_config: {
          ...clusterSnell,
          public_port: snellPubPort,
          inner_port: 0,
        },
        ss_config: {
          ...clusterSS,
          tcp_port: ssTcpPort,
          udp_port: ssUdpPort,
        },
        dns_unlock_enabled: clusterDnsUnlockEnabled,
        dns_unlock_mode: clusterDnsUnlockMode,
        dns_unlock_server: clusterDnsUnlockServer.trim(),
        socks5_unlock_config: normalizeSocks5Payload(clusterSocks5Unlock),
        dns_rule_group_id: clusterDnsRuleGroupId ?? null,
        dns_extra_rules: clusterDnsExtraRulesText
          .split('\n')
          .map((s) => s.trim())
          .filter(Boolean),
        member_node_ids: g.member_node_ids || [],
      });
      toast.success(
        `已更新集群「${g.name}」共享配置并同步至 ${(g.member_node_ids || []).length} 台成员节点`
      );
      setClusterEditGroup(null);
      await load();
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : '保存集群共享配置失败');
    } finally {
      setClusterSaving(false);
    }
  };

  const handleConfirmAction = async () => {
    if (!confirmState) return;
    setConfirmBusy(true);
    try {
      if (confirmState.type === 'delete') {
        await api.deleteNode(confirmState.node.id);
        toast.success(`已删除节点 "${confirmState.node.name}"`);
      } else {
        await api.resetNodeTraffic(confirmState.node.id);
        toast.success(`已清零 "${confirmState.node.name}" 的本周期流量`);
      }
      setConfirmState(null);
      await load();
    } catch (err) {
      toast.error(
        err instanceof ApiError
          ? err.message
          : confirmState.type === 'delete'
            ? '删除节点失败'
            : '清零周期流量失败'
      );
    } finally {
      setConfirmBusy(false);
    }
  };

  const handleMoveStandalone = async (nodeId: number, delta: -1 | 1) => {
    if (!canReorder) return;
    const standaloneIdx = standaloneNodesList.findIndex((n) => n.id === nodeId);
    if (standaloneIdx < 0) return;
    const targetStandalone = standaloneNodesList[standaloneIdx + delta];
    if (!targetStandalone) return;
    const fromIdx = nodes.findIndex((n) => n.id === nodeId);
    const toIdx = nodes.findIndex((n) => n.id === targetStandalone.id);
    if (fromIdx < 0 || toIdx < 0) return;

    const reordered = [...nodes];
    const [moved] = reordered.splice(fromIdx, 1);
    reordered.splice(toIdx, 0, moved);
    const ids = reordered.map((n) => n.id);
    setNodes(reordered);
    try {
      await api.reorderNodes(ids);
      toast.success('节点排序已更新');
      await load();
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : '更新节点排序失败');
      await load();
    }
  };

  const handleSync = async (n: NodeDTO) => {
    try {
      const res = await api.syncNode(n.id);
      toast.info(
        res.synced
          ? `已向 "${n.name}" 下发最新配置同步`
          : `节点 "${n.name}" 当前离线，已记录待同步配置`
      );
      if (syncNodeIdParam === n.id) {
        setSearchParams({});
      }
      await load();
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : '同步节点配置失败');
    }
  };

  const handleCalibrateSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!calNode) return;
    const rx = Number(calRx);
    const tx = Number(calTx);
    if (!Number.isInteger(rx) || rx < 0 || !Number.isInteger(tx) || tx < 0) {
      toast.error('周期下载和上传字节数必须为非负整数');
      return;
    }
    setCalSaving(true);
    try {
      await api.calibrateNodeTraffic(calNode.id, { cycle_rx_bytes: rx, cycle_tx_bytes: tx });
      toast.success(`已校准 "${calNode.name}" 的周期流量`);
      setCalNode(null);
      await load();
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : '流量校准失败');
    } finally {
      setCalSaving(false);
    }
  };

  const handleServiceCtl = async (action: ServiceCtlAction) => {
    if (!ctlNode) return;
    setCtlBusy(true);
    try {
      const res = await api.serviceCtlNode(ctlNode.id, action);
      toast.success(`已向 "${ctlNode.name}" 发送控制指令 (${res.action})`);
      setCtlNode(null);
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : '发送服务控制指令失败');
    } finally {
      setCtlBusy(false);
    }
  };

  const renderSnellFields = (
    cfg: SnellConfig,
    onChange: (next: SnellConfig) => void,
    opts: { showInnerPort: boolean; showClusterScopeHint?: boolean }
  ) => (
    <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
      <div className="sm:col-span-2">
        <label className="flex items-center gap-2 text-sm font-medium">
          <input
            type="checkbox"
            checked={cfg.enabled}
            onChange={(e) => onChange({ ...cfg, enabled: e.target.checked })}
            className="h-4 w-4 rounded border-slate-300 text-indigo-600"
          />
          启用 Snell + ShadowTLS v3 管理员通道
        </label>
      </div>
      <div>
        <label htmlFor="nodes-version" className="mb-1 block text-xs font-medium">Snell 协议版本</label>
        <select id="nodes-version"
          className="input-field"
          value={cfg.version || 'v5'}
          onChange={(e) => onChange({ ...cfg, version: e.target.value as SnellVersion })}
        >
          <option value="v5">v5</option>
          <option value="v4">v4</option>
        </select>
      </div>
      <div>
        <label htmlFor="nodes-obfs" className="mb-1 block text-xs font-medium">混淆模式 (Obfs)</label>
        <select id="nodes-obfs"
          className="input-field"
          value={cfg.obfs || 'off'}
          onChange={(e) => onChange({ ...cfg, obfs: e.target.value as SnellObfs })}
        >
          <option value="off">off（关闭）</option>
          <option value="http">http</option>
          <option value="tls">tls</option>
        </select>
      </div>
      <div>
        <label htmlFor="nodes-public_port" className="mb-1 block text-xs font-medium">公网监听端口（ShadowTLS 入口）</label>
        <NumericInput id="nodes-public_port"
          min={0}
          max={65535}
          className="input-field"
          value={cfg.public_port}
          onChange={(v) => onChange({ ...cfg, public_port: v })}
        />
      </div>
      {opts.showInnerPort && (
        <div>
          <label htmlFor="nodes-inner_port" className="mb-1 flex items-center gap-1.5 text-xs font-medium">
            <span>内部监听端口（Snell 回环端口）</span>
            {opts.showClusterScopeHint && (
              <span className="rounded bg-slate-100 px-1.5 py-0.5 text-[10px] font-medium text-slate-600 dark:bg-slate-800 dark:text-slate-300">
                仅本节点
              </span>
            )}
          </label>
          <NumericInput id="nodes-inner_port"
            min={0}
            max={65535}
            className="input-field"
            value={cfg.inner_port}
            onChange={(v) => onChange({ ...cfg, inner_port: v })}
          />
        </div>
      )}
      <div>
        <label htmlFor="nodes-psk" className="mb-1 block text-xs font-medium">Snell PSK 密钥</label>
        <div className="flex gap-2">
          <input id="nodes-psk"
            type="text"
            className="input-field font-mono text-xs"
            value={cfg.psk}
            onChange={(e) => onChange({ ...cfg, psk: e.target.value })}
          />
          <button
            type="button"
            onClick={() => onChange({ ...cfg, psk: randomAlnum(24) })}
            className="btn-secondary shrink-0 px-2.5"
            title="随机生成 PSK"
          >
            <Sparkles className="h-3.5 w-3.5" />
          </button>
        </div>
      </div>
      <div>
        <label htmlFor="nodes-stls_password" className="mb-1 block text-xs font-medium">ShadowTLS 密码</label>
        <div className="flex gap-2">
          <input id="nodes-stls_password"
            type="text"
            className="input-field font-mono text-xs"
            value={cfg.stls_password}
            onChange={(e) => onChange({ ...cfg, stls_password: e.target.value })}
          />
          <button
            type="button"
            onClick={() => onChange({ ...cfg, stls_password: randomAlnum(20) })}
            className="btn-secondary shrink-0 px-2.5"
            title="随机生成密码"
          >
            <Sparkles className="h-3.5 w-3.5" />
          </button>
        </div>
      </div>
      <div>
        <label htmlFor="nodes-stls_sni" className="mb-1 block text-xs font-medium">ShadowTLS 伪装域名 (SNI)</label>
        <input id="nodes-stls_sni"
          type="text"
          className="input-field"
          value={cfg.stls_sni}
          onChange={(e) => onChange({ ...cfg, stls_sni: e.target.value })}
          placeholder="gateway.icloud.com"
        />
      </div>
      <div>
        <label htmlFor="nodes-dns_ip_preference" className="mb-1 block text-xs font-medium">DNS IP 优先级</label>
        <select id="nodes-dns_ip_preference"
          className="input-field"
          value={cfg.dns_ip_preference || 'prefer-ipv4'}
          onChange={(e) => onChange({ ...cfg, dns_ip_preference: e.target.value as DNSIPPreference })}
        >
          <option value="prefer-ipv4">prefer-ipv4（优先 IPv4）</option>
          <option value="prefer-ipv6">prefer-ipv6（优先 IPv6）</option>
          <option value="ipv4-only">ipv4-only（仅 IPv4）</option>
          <option value="auto">auto（自动）</option>
        </select>
      </div>
      <div className="sm:col-span-2">
        <label className="flex items-center gap-2 text-sm">
          <input
            type="checkbox"
            checked={cfg.tfo}
            onChange={(e) => onChange({ ...cfg, tfo: e.target.checked })}
            className="h-4 w-4 rounded border-slate-300 text-indigo-600"
          />
          启用 TCP Fast Open (TFO)
        </label>
      </div>
    </div>
  );

  const renderSSFields = (cfg: SSConfig, onChange: (next: SSConfig) => void) => (
    <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
      <div className="sm:col-span-2">
        <label className="flex items-center gap-2 text-sm font-medium">
          <input
            type="checkbox"
            checked={cfg.enabled}
            onChange={(e) => onChange({ ...cfg, enabled: e.target.checked })}
            className="h-4 w-4 rounded border-slate-300 text-indigo-600"
          />
          启用 sing-box SS2022 EIH + ShadowTLS v3 用户通道
        </label>
      </div>
      <div>
        <label htmlFor="nodes-tcp_port" className="mb-1 block text-xs font-medium">TCP 端口（ShadowTLS v3 监听）</label>
        <NumericInput id="nodes-tcp_port"
          min={0}
          max={65535}
          className="input-field"
          value={cfg.tcp_port}
          onChange={(v) => onChange({ ...cfg, tcp_port: v })}
        />
      </div>
      <div>
        <label htmlFor="nodes-udp_port" className="mb-1 block text-xs font-medium">UDP 端口（原生 SS2022 UDP）</label>
        <NumericInput id="nodes-udp_port"
          min={0}
          max={65535}
          className="input-field"
          value={cfg.udp_port}
          onChange={(v) => onChange({ ...cfg, udp_port: v })}
        />
      </div>
      <div>
        <label htmlFor="nodes-cipher" className="mb-1 block text-xs font-medium">加密方式</label>
        <select id="nodes-cipher"
          className="input-field"
          value={cfg.cipher || '2022-blake3-aes-128-gcm'}
          onChange={(e) => {
            const cipher = e.target.value as SSCipher;
            const byteLen = cipher === '2022-blake3-aes-256-gcm' ? 32 : 16;
            onChange({ ...cfg, cipher, ipsk: randomBase64(byteLen) });
          }}
        >
          <option value="2022-blake3-aes-128-gcm">2022-blake3-aes-128-gcm (16B iPSK)</option>
          <option value="2022-blake3-aes-256-gcm">2022-blake3-aes-256-gcm (32B iPSK)</option>
        </select>
      </div>
      <div>
        <label htmlFor="nodes-stls_sni-2" className="mb-1 block text-xs font-medium">ShadowTLS 伪装域名 (SNI)</label>
        <input id="nodes-stls_sni-2"
          type="text"
          className="input-field"
          value={cfg.stls_sni}
          onChange={(e) => onChange({ ...cfg, stls_sni: e.target.value })}
          placeholder="swdist.apple.com"
        />
      </div>
      <div className="sm:col-span-2">
        <label htmlFor="nodes-ipsk" className="mb-1 block text-xs font-medium">服务端 iPSK (Base64)</label>
        <div className="flex gap-2">
          <input id="nodes-ipsk"
            type="text"
            className="input-field font-mono text-xs"
            value={cfg.ipsk}
            onChange={(e) => onChange({ ...cfg, ipsk: e.target.value })}
          />
          <button
            type="button"
            onClick={() => {
              const byteLen = cfg.cipher === '2022-blake3-aes-256-gcm' ? 32 : 16;
              onChange({ ...cfg, ipsk: randomBase64(byteLen) });
            }}
            className="btn-secondary shrink-0 px-3"
          >
            <Sparkles className="h-3.5 w-3.5" />
            重新生成
          </button>
        </div>
      </div>
      <div className="sm:col-span-2">
        <label className="flex items-center gap-2 text-sm font-medium">
          <input
            type="checkbox"
            checked={Boolean(cfg.tfo)}
            onChange={(e) => onChange({ ...cfg, tfo: e.target.checked })}
            className="h-4 w-4 rounded border-slate-300 text-indigo-600"
          />
          启用 TCP Fast Open (TFO)
        </label>
      </div>
    </div>
  );

  const renderDnsFields = (vals: {
    idPrefix: string;
    enabled: boolean;
    mode: UnlockMode;
    server: string;
    socks5: Socks5UnlockConfig;
    ruleGroupId: number | null;
    extraRulesText: string;
    onEnabledChange: (v: boolean) => void;
    onModeChange: (v: UnlockMode) => void;
    onServerChange: (v: string) => void;
    onSocks5Change: (v: Socks5UnlockConfig) => void;
    onRuleGroupChange: (v: number | null) => void;
    onExtraRulesChange: (v: string) => void;
    isCluster?: boolean;
  }) => (
    <UnlockConfigFields
      idPrefix={vals.idPrefix}
      enabled={vals.enabled}
      mode={vals.mode}
      server={vals.server}
      socks5={vals.socks5}
      ruleGroupId={vals.ruleGroupId}
      extraRulesText={vals.extraRulesText}
      dnsGroups={dnsGroups}
      isCluster={vals.isCluster}
      onEnabledChange={vals.onEnabledChange}
      onModeChange={vals.onModeChange}
      onServerChange={vals.onServerChange}
      onSocks5Change={vals.onSocks5Change}
      onRuleGroupChange={vals.onRuleGroupChange}
      onExtraRulesChange={vals.onExtraRulesChange}
    />
  );

  return (
    <div className="space-y-3">
      <NodeToolbar list={list} onAdd={openCreate} onRefresh={load} loading={loading}
        defaultSeconds={10} lastUpdated={lastUpdated}
        paused={!!(editOpen || clusterEditGroup || installOpen || calNode || ctlNode || confirmState || maintNode)}/>
      {maintNode && <MaintenanceDialog node={maintNode} close={() => setMaintNode(null)} refresh={() => load()}/>}

      {/* Sync Prompt Banner when navigated from Overview */}
      {targetSyncNode && (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-amber-300 bg-amber-50 px-4 py-3 text-sm text-amber-950 dark:border-amber-800/70 dark:bg-amber-950/40 dark:text-amber-100">
          <div>
            <strong>{targetSyncNode.name}</strong> 配置尚未同步到最新版本，可点击右侧按钮手动触发配置同步。
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => void handleSync(targetSyncNode)}
              className="btn-primary px-3 py-1.5 text-xs"
            >
              <Zap className="h-3.5 w-3.5" />
              立即同步配置
            </button>
            <button
              type="button"
              onClick={() => setSearchParams({})}
              className="btn-secondary px-3 py-1.5 text-xs"
            >
              忽略
            </button>
          </div>
        </div>
      )}

      {loading && !lastUpdated ? (
        <p role="status" className="card p-8 text-center text-sm">正在加载节点…</p>
      ) : !lastUpdated ? (
        <div role="alert" className="card p-8 text-center text-sm">
          暂时无法获取节点列表 <button className="btn-secondary ml-2" onClick={() => void load()}>重新加载</button>
        </div>
      ) : nodes.length === 0 ? (
        <div className="card flex flex-col items-center justify-center py-16 text-center">
          <Server className="h-10 w-10 text-slate-300 dark:text-slate-600" />
          <p className="mt-3 text-sm font-medium text-slate-700 dark:text-slate-300">暂无节点</p>
          <button type="button" onClick={openCreate} className="btn-primary mt-4">
            <Plus className="h-4 w-4" /> 添加第一个节点
          </button>
        </div>
      ) : filteredNodes.length === 0 ? (
        <div className="card flex flex-col items-center justify-center py-12 text-center">
          <p className="text-sm font-medium text-slate-600 dark:text-slate-300">
            当前筛选条件下没有匹配的节点
          </p>
          <button
            type="button"
            onClick={list.clear}
            className="btn-secondary mt-3 text-xs"
          >
            重置筛选条件
          </button>
        </div>
      ) : (() => {
        const renderNodeCard = (
          node: NodeDTO,
          clusterCtx?: { group: LBGroupDTO; priorityIndex: number }
        ) => {
          const isSyncHighlighted = syncNodeIdParam > 0 && node.id === syncNodeIdParam;
          const isSynced = synced(node);
          const expanded = list.view.rows.has(node.id);
          const isActiveInCluster = clusterCtx
            ? clusterCtx.group.active_records.some((r) => r.node_id === node.id)
            : false;
          const isPinnedInCluster = clusterCtx
            ? clusterCtx.group.pinned_node_id === node.id
            : false;
          const standaloneIdx = positions.get(node.id) ?? -1;
          const baseEntryHost =
            node.custom_entry_host ||
            (node.ddns_enabled && node.ddns_domain) ||
            node.public_ip ||
            node.public_ipv6 ||
            '';
          const entryEndpoint = baseEntryHost
            ? `${baseEntryHost}${node.custom_entry_port > 0 ? `:${node.custom_entry_port}` : ''}`
            : '';
          const memPercent =
            node.mem_total_bytes > 0
              ? Math.min(100, Math.max(0, (node.mem_used_bytes / node.mem_total_bytes) * 100))
              : 0;
          const cpuClamped = Math.min(100, Math.max(0, node.cpu_percent));
          const diskClamped = Math.min(100, Math.max(0, node.disk_used_percent));
          const hasAlerts =
            Boolean(node.maintenance) ||
            Boolean(node.resource_events && node.resource_events.length > 0) ||
            Boolean(node.meter_interrupted_at) ||
            node.meter_delayed ||
            node.pending_batches > 1;

          const secondaryActions: ActionMenuItem[] = [
            {
              key: 'install',
              label: '安装命令',
              description: '查看一键部署或更新 Agent 脚本',
              icon: <Terminal size={14} aria-hidden />,
              sectionLabel: '低频工具',
              onClick: () => void openInstallCmd(node.id),
            },
            {
              key: 'clone',
              label: '克隆节点配置',
              description: '复制当前内核与计费参数新建节点',
              icon: <Copy size={14} aria-hidden />,
              onClick: () => void openClone(node),
            },
            {
              key: 'calibrate',
              label: '流量校准',
              description: '手动对齐当前账期上下行读数',
              icon: <Scale size={14} aria-hidden />,
              onClick: () => {
                setCalNode(node);
                setCalRx(String(node.cycle_rx_bytes));
                setCalTx(String(node.cycle_tx_bytes));
              },
            },
            ...(!clusterCtx
              ? [
                  {
                    key: 'move-up',
                    label: '上移排序',
                    description: !canReorder ? '清空搜索并切回“全部”后可排序' : undefined,
                    icon: <ArrowUp size={14} aria-hidden />,
                    dividerBefore: true,
                    disabled: !canReorder || standaloneIdx <= 0,
                    onClick: () => void handleMoveStandalone(node.id, -1),
                  },
                  {
                    key: 'move-down',
                    label: '下移排序',
                    description: !canReorder ? '清空搜索并切回“全部”后可排序' : undefined,
                    icon: <ArrowDown size={14} aria-hidden />,
                    disabled: !canReorder || standaloneIdx >= standaloneNodesList.length - 1,
                    onClick: () => void handleMoveStandalone(node.id, 1),
                  },
                ]
              : []),
            {
              key: 'reset-traffic',
              label: '重置周期流量',
              description: '清零当前计费周期已统计流量',
              icon: <RotateCcw size={14} aria-hidden />,
              tone: 'danger',
              dividerBefore: true,
              sectionLabel: '危险操作',
              onClick: () => setConfirmState({ type: 'reset_traffic', node }),
            },
            {
              key: 'delete-node',
              label: '删除节点',
              description: '永久移除该节点及其授权绑定',
              icon: <Trash2 size={14} aria-hidden />,
              tone: 'danger',
              onClick: () => setConfirmState({ type: 'delete', node }),
            },
          ];

          return (
            <article key={node.id} id={'node-' + node.id}
              className={'card node-row ' + (isSyncHighlighted ? 'ring-2 ring-amber-400' : '')}>
              <NodeSummary node={node} expanded={expanded} toggle={() => list.toggleRow(node.id)}/>
              <div hidden={!expanded} id={'details-' + node.id}>
                {expanded && (
                  <div className="border-t border-slate-200 p-3 sm:p-4 dark:border-slate-800 space-y-3">
                    {/* Top Operational Header: Core Status + High-Frequency Actions + Secondary Menu */}
                    <div className="flex flex-col gap-2.5 border-b border-slate-100 pb-3 lg:flex-row lg:items-center lg:justify-between dark:border-slate-800/80">
                      <div className="flex min-w-0 flex-wrap items-center gap-1.5">
                        <span className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-[11px] font-semibold text-slate-600 dark:bg-slate-800 dark:text-slate-300">
                          #{node.id}
                        </span>
                        {clusterCtx && clusterCtx.priorityIndex >= 0 && (
                          <span
                            className="rounded bg-indigo-100 px-1.5 py-0.5 font-mono text-[11px] font-semibold text-indigo-700 dark:bg-indigo-950/80 dark:text-indigo-300"
                            title="集群成员优先级"
                          >
                            成员 #{clusterCtx.priorityIndex + 1}
                          </span>
                        )}
                        {isActiveInCluster && (
                          <span className="shrink-0 whitespace-nowrap rounded bg-emerald-100 px-2 py-0.5 text-[11px] font-semibold text-emerald-700 dark:bg-emerald-950/70 dark:text-emerald-300">
                            当前解析生效
                          </span>
                        )}
                        {isPinnedInCluster && (
                          <span className="shrink-0 whitespace-nowrap rounded bg-amber-100 px-2 py-0.5 text-[11px] font-semibold text-amber-800 dark:bg-amber-950/70 dark:text-amber-300">
                            已手动锁定
                          </span>
                        )}
                        {!clusterCtx && node.lb_group_id && (
                          <Link
                            to="/admin/lb-groups"
                            className="shrink-0 whitespace-nowrap rounded bg-indigo-50 px-2 py-0.5 text-[11px] font-medium text-indigo-700 ring-1 ring-indigo-200 hover:bg-indigo-100 dark:bg-indigo-950/60 dark:text-indigo-300 dark:ring-indigo-800/70"
                            title="该节点已加入 DNS 负载均衡分组，对外订阅统一使用分组域名"
                          >
                            分组: {node.lb_group_name || `#${node.lb_group_id}`}
                          </Link>
                        )}
                        {!node.enabled && (
                          <span className="shrink-0 whitespace-nowrap rounded bg-slate-200 px-2 py-0.5 text-[11px] font-medium text-slate-600 dark:bg-slate-800 dark:text-slate-400">
                            已禁用
                          </span>
                        )}
                        {node.snell_config.enabled && (
                          <HealthPill label="Snell + ShadowTLS" healthy={node.core_a_healthy} />
                        )}
                        {node.ss_config.enabled && (
                          <HealthPill label="sing-box" healthy={node.core_b_healthy} />
                        )}
                        {node.dns_unlock_enabled && (
                          <span
                            className={
                              node.dns_unlock_mode === 'socks5'
                                ? 'shrink-0 whitespace-nowrap rounded bg-violet-100 px-2 py-0.5 text-[11px] font-medium text-violet-700 dark:bg-violet-950/60 dark:text-violet-300'
                                : 'shrink-0 whitespace-nowrap rounded bg-sky-100 px-2 py-0.5 text-[11px] font-medium text-sky-700 dark:bg-sky-950/60 dark:text-sky-300'
                            }
                          >
                            {node.dns_unlock_mode === 'socks5'
                              ? `SOCKS5 解锁: ${node.socks5_unlock_config?.server || '-'}:${node.socks5_unlock_config?.port || 0}`
                              : `DNS 解锁${node.dns_unlock_server ? `: ${node.dns_unlock_server}` : ''}`}
                          </span>
                        )}
                        <span className="inline-flex max-w-full items-center gap-1.5 rounded-md bg-slate-100/90 px-2 py-0.5 font-mono text-[11px] text-slate-600 dark:bg-slate-800/80 dark:text-slate-300">
                          <Cpu className="h-3 w-3 shrink-0 text-slate-400" aria-hidden />
                          <span className="min-w-0 truncate" title={`Agent: ${node.reported_versions?.agent || '旧版'} · Snell: ${formatKernelVersion(node.reported_versions?.snell_server)} · ShadowTLS: ${formatKernelVersion(node.reported_versions?.shadow_tls)} · sing-box: ${formatKernelVersion(node.reported_versions?.sing_box)}`}>
                            Agent {node.reported_versions?.agent || '旧版'} · Snell{' '}
                            {formatKernelVersion(node.reported_versions?.snell_server)} · ShadowTLS{' '}
                            {formatKernelVersion(node.reported_versions?.shadow_tls)} · sing-box{' '}
                            {formatKernelVersion(node.reported_versions?.sing_box)}
                          </span>
                        </span>
                      </div>

                      <div className="flex shrink-0 flex-wrap items-center gap-1.5">
                        <button
                          type="button"
                          onClick={() => void handleSync(node)}
                          className={isSynced ? 'btn-secondary' : 'btn-primary'}
                        >
                          <Zap aria-hidden />
                          同步配置
                        </button>
                        <button
                          type="button"
                          onClick={() => openEdit(node)}
                          className="btn-secondary"
                        >
                          <Edit3 aria-hidden />
                          编辑
                        </button>
                        <button
                          type="button"
                          onClick={() => setCtlNode(node)}
                          className="btn-secondary"
                        >
                          <SlidersHorizontal aria-hidden />
                          服务控制
                        </button>
                        <button
                          type="button"
                          onClick={() => setMaintNode(node)}
                          className="btn-secondary"
                        >
                          <Wrench aria-hidden />
                          维护
                        </button>
                        <ActionMenu
                          label="更多"
                          ariaLabel={`更多操作 · ${node.name}`}
                          items={secondaryActions}
                        />
                      </div>
                    </div>

                    {/* Conditional Alert Strip (renders only when maintenance or abnormal telemetry exists) */}
                    {hasAlerts && (
                      <div className="flex flex-wrap items-center gap-x-3 gap-y-1 rounded-lg border border-amber-200/80 bg-amber-50/70 px-3 py-2 text-xs dark:border-amber-900/60 dark:bg-amber-950/30">
                        {node.maintenance && (
                          <span className="font-medium text-indigo-700 dark:text-indigo-300">
                            维护至 {formatDateTime(node.maintenance.until)} ·{' '}
                            {node.maintenance.reason || '无公开原因'}
                            {node.maintenance.mute_alerts && ' · 已暂停部分告警'}
                          </span>
                        )}
                        {node.resource_events?.map((event) => (
                          <span
                            key={event.metric}
                            className={
                              event.active
                                ? 'font-medium text-rose-700 dark:text-rose-300'
                                : 'text-slate-600 dark:text-slate-300'
                            }
                          >
                            {event.metric} 高负载 · {formatDateTime(event.fired_at)}
                            {event.active ? ' · 告警中' : ' · 已恢复 ' + formatDateTime(event.recovered_at)}
                          </span>
                        ))}
                        {!!node.meter_interrupted_at && (
                          <span className="text-amber-800 dark:text-amber-300">
                            {formatDateTime(new Date(node.meter_interrupted_at * 1000).toISOString())}{' '}
                            检测到上次计量中断，已存用量将自动补报。
                          </span>
                        )}
                        {(node.meter_delayed || node.pending_batches > 1) && (
                          <span className="text-amber-800 dark:text-amber-300">
                            计量补报中 · {node.pending_batches} 批
                          </span>
                        )}
                      </div>
                    )}

                    {/* Balanced 2-Column Bento Grid: Network & DNS (Left) + 6-Tile Telemetry (Right) */}
                    <div className="grid grid-cols-1 items-stretch gap-3 lg:grid-cols-12">
                      {/* Left Column: Structured Network Metadata + DDNS / DNS Status */}
                      <div className="flex flex-col justify-between gap-2.5 rounded-xl border border-slate-200/80 bg-slate-50/70 p-3 lg:col-span-6 dark:border-slate-800 dark:bg-slate-800/40">
                        <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 text-xs">
                          <div className="min-w-0 rounded-lg bg-white/90 px-2.5 py-2 ring-1 ring-slate-200/70 dark:bg-slate-900/60 dark:ring-slate-700/60">
                            <div className="flex items-center justify-between gap-1 text-[11px] text-slate-500 dark:text-slate-400">
                              <span>连接入口</span>
                              {entryEndpoint && <CopyButton text={entryEndpoint} label="复制" size="sm" />}
                            </div>
                            <div
                              className="mt-0.5 truncate font-mono font-semibold text-slate-800 dark:text-slate-100"
                              title={entryEndpoint || '等待节点上报'}
                            >
                              {entryEndpoint || '等待节点上报'}
                            </div>
                          </div>

                          <div className="min-w-0 rounded-lg bg-white/90 px-2.5 py-2 ring-1 ring-slate-200/70 dark:bg-slate-900/60 dark:ring-slate-700/60">
                            <div className="flex items-center justify-between gap-1 text-[11px] text-slate-500 dark:text-slate-400">
                              <span>架构 / 最后在线</span>
                              <span className="font-mono font-semibold text-slate-700 dark:text-slate-300">
                                {node.agent_os || '—'}/{node.agent_arch || '—'}
                              </span>
                            </div>
                            <div className="mt-0.5 truncate font-mono text-slate-700 dark:text-slate-200">
                              {formatDateTime(node.last_seen_at)}
                            </div>
                          </div>

                          <div className="min-w-0 rounded-lg bg-white/90 px-2.5 py-2 ring-1 ring-slate-200/70 dark:bg-slate-900/60 dark:ring-slate-700/60">
                            <div className="flex items-center justify-between gap-1 text-[11px] text-slate-500 dark:text-slate-400">
                              <span>公网 IPv4</span>
                              {node.public_ip && <CopyButton text={node.public_ip} label="复制" size="sm" />}
                            </div>
                            <div className="mt-0.5 truncate font-mono text-slate-800 dark:text-slate-200">
                              {node.public_ip || '未上报'}
                            </div>
                          </div>

                          <div className="min-w-0 rounded-lg bg-white/90 px-2.5 py-2 ring-1 ring-slate-200/70 dark:bg-slate-900/60 dark:ring-slate-700/60">
                            <div className="flex items-center justify-between gap-1 text-[11px] text-slate-500 dark:text-slate-400">
                              <span>公网 IPv6</span>
                              {node.public_ipv6 && <CopyButton text={node.public_ipv6} label="复制" size="sm" />}
                            </div>
                            <div
                              className="mt-0.5 truncate font-mono text-slate-800 dark:text-slate-200"
                              title={node.public_ipv6 || '未上报'}
                            >
                              {node.public_ipv6 || '未上报'}
                            </div>
                          </div>
                        </div>

                        {node.ddns_enabled && node.ddns_domain ? (
                          <div className="space-y-1.5 rounded-lg border border-slate-200/80 bg-white px-2.5 py-2 text-xs dark:border-slate-700/70 dark:bg-slate-900/70">
                            <div className="flex flex-wrap items-center gap-2">
                              <span className="inline-flex items-center gap-1 font-medium text-slate-700 dark:text-slate-200">
                                <Globe className="h-3.5 w-3.5 text-indigo-500" aria-hidden />
                                DDNS 出口
                              </span>
                              <code className="rounded bg-slate-50 px-1.5 py-0.5 font-mono font-semibold text-slate-900 ring-1 ring-slate-200 dark:bg-slate-800 dark:text-slate-100 dark:ring-slate-700">
                                {node.ddns_domain}
                              </code>
                              <CopyButton text={node.ddns_domain} label="复制" size="sm" />
                              <span className="rounded bg-indigo-50 px-1.5 py-0.5 font-mono text-[11px] font-medium text-indigo-700 dark:bg-indigo-950/60 dark:text-indigo-300">
                                {DDNS_RECORD_TYPE_LABELS[node.ddns_record_type] || node.ddns_record_type}
                              </span>
                              <button
                                type="button"
                                disabled={ddnsSyncingId === node.id}
                                onClick={() => void handleSyncDDNS(node)}
                                className="ml-auto inline-flex h-6 items-center justify-center gap-1 rounded-md border border-slate-300 bg-white px-2 text-[11px] font-medium leading-none text-slate-700 transition-colors hover:bg-slate-50 disabled:opacity-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
                              >
                                <RefreshCw
                                  className={`h-3 w-3 ${ddnsSyncingId === node.id ? 'animate-spin' : ''}`}
                                  aria-hidden
                                />
                                {ddnsSyncingId === node.id ? '同步中...' : '同步 DDNS'}
                              </button>
                            </div>
                            <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1 text-[11px]">
                              {node.ddns_last_synced_ipv4 || node.ddns_last_synced_ipv6 ? (
                                <span
                                  className="min-w-0 truncate font-mono text-emerald-700 dark:text-emerald-400"
                                  title={`${[node.ddns_last_synced_ipv4, node.ddns_last_synced_ipv6]
                                    .filter(Boolean)
                                    .join(' / ')}${
                                    node.ddns_last_sync_at ? ` (${formatDateTime(node.ddns_last_sync_at)})` : ''
                                  }`}
                                >
                                  已解析:{' '}
                                  {[node.ddns_last_synced_ipv4, node.ddns_last_synced_ipv6]
                                    .filter(Boolean)
                                    .join(' / ')}
                                  {node.ddns_last_sync_at ? ` (${formatDateTime(node.ddns_last_sync_at)})` : ''}
                                </span>
                              ) : (
                                <span className="text-slate-400">待首次同步</span>
                              )}
                              {node.ddns_last_sync_error ? (
                                <span
                                  className="rounded bg-rose-50 px-1.5 py-0.5 text-rose-700 ring-1 ring-rose-200 dark:bg-rose-950/50 dark:text-rose-300 dark:ring-rose-800/60"
                                  title={node.ddns_last_sync_error}
                                >
                                  同步失败：{node.ddns_last_sync_error}
                                </span>
                              ) : (
                                node.ddns_record_type === 'dual' &&
                                (!node.public_ip || !node.public_ipv6) && (
                                  <span className="rounded bg-amber-50 px-1.5 py-0.5 text-amber-700 dark:bg-amber-950/50 dark:text-amber-300">
                                    {!node.public_ip && !node.public_ipv6
                                      ? '双栈暂无公网 IP'
                                      : !node.public_ipv6
                                        ? '双栈缺 IPv6，已仅同步 A 记录'
                                        : '双栈缺 IPv4，已仅同步 AAAA 记录'}
                                  </span>
                                )
                              )}
                            </div>
                            <DNSStatus item={node} />
                          </div>
                        ) : (clusterCtx || node.lb_group_id || (node.dns_progress && node.dns_progress.state !== 'idle') || !!node.previous_dns?.length) ? (
                          <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-200/80 bg-white px-2.5 py-2 text-xs text-slate-500 dark:border-slate-700/70 dark:bg-slate-900/70 dark:text-slate-400">
                            {(clusterCtx || node.lb_group_id) && (
                              <span>
                                {clusterCtx
                                  ? `集群「${clusterCtx.group.name}」统一域名出口`
                                  : `已绑定负载均衡分组「${node.lb_group_name || `#${node.lb_group_id}`}」`}
                              </span>
                            )}
                            <DNSStatus item={node} />
                          </div>
                        ) : null}
                      </div>

                      {/* Right Column: 3x2 Equal-Height Telemetry Bento Grid */}
                      <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-3 lg:col-span-6">
                        <div className="flex flex-col justify-between rounded-xl border border-slate-200/80 bg-slate-50/70 p-2.5 text-xs dark:border-slate-800 dark:bg-slate-800/40">
                          <div className="flex items-center justify-between text-slate-500 dark:text-slate-400">
                            <span>CPU / 磁盘</span>
                            <span className="font-mono text-[11px]">磁盘 {diskClamped.toFixed(0)}%</span>
                          </div>
                          <div className="mt-1.5">
                            <div className="font-mono text-sm font-semibold text-slate-900 dark:text-slate-100">
                              {node.cpu_percent.toFixed(1)}%
                            </div>
                            <div className="mt-1.5 h-1.5 overflow-hidden rounded-full bg-slate-200/90 dark:bg-slate-700/80">
                              <div
                                className={`h-full rounded-full transition-all ${
                                  cpuClamped >= 85
                                    ? 'bg-rose-500'
                                    : cpuClamped >= 65
                                      ? 'bg-amber-500'
                                      : 'bg-indigo-500'
                                }`}
                                style={{ width: `${Math.max(cpuClamped > 0 ? 3 : 0, cpuClamped)}%` }}
                              />
                            </div>
                          </div>
                        </div>

                        <div className="flex flex-col justify-between rounded-xl border border-slate-200/80 bg-slate-50/70 p-2.5 text-xs dark:border-slate-800 dark:bg-slate-800/40">
                          <div className="flex items-center justify-between text-slate-500 dark:text-slate-400">
                            <span>内存占用</span>
                            {node.mem_total_bytes > 0 && (
                              <span className="font-mono text-[11px]">{memPercent.toFixed(0)}%</span>
                            )}
                          </div>
                          <div className="mt-1.5">
                            <div className="truncate font-mono text-sm font-semibold text-slate-900 dark:text-slate-100">
                              {formatBytes(node.mem_used_bytes)}
                              {node.mem_total_bytes > 0 && (
                                <span className="ml-1 text-[11px] font-normal text-slate-500 dark:text-slate-400">
                                  / {formatBytes(node.mem_total_bytes)}
                                </span>
                              )}
                            </div>
                            <div className="mt-1.5 h-1.5 overflow-hidden rounded-full bg-slate-200/90 dark:bg-slate-700/80">
                              <div
                                className={`h-full rounded-full transition-all ${
                                  memPercent >= 88
                                    ? 'bg-rose-500'
                                    : memPercent >= 70
                                      ? 'bg-amber-500'
                                      : 'bg-emerald-500'
                                }`}
                                style={{ width: `${Math.max(memPercent > 0 ? 3 : 0, memPercent)}%` }}
                              />
                            </div>
                          </div>
                        </div>

                        <div className="flex flex-col justify-between rounded-xl border border-slate-200/80 bg-slate-50/70 p-2.5 text-xs dark:border-slate-800 dark:bg-slate-800/40">
                          <div className="text-slate-500 dark:text-slate-400">运行时长</div>
                          <div className="mt-1.5">
                            <div className="truncate font-mono text-sm font-semibold text-slate-900 dark:text-slate-100">
                              {formatUptime(node.uptime_seconds)}
                            </div>
                            <div className="mt-1 truncate text-[11px] text-slate-500 dark:text-slate-400">
                              计费重置：每月 {node.billing_reset_day} 日
                            </div>
                          </div>
                        </div>

                        <div className="flex flex-col justify-between rounded-xl border border-slate-200/80 bg-slate-50/70 p-2.5 text-xs dark:border-slate-800 dark:bg-slate-800/40">
                          <div className="text-slate-500 dark:text-slate-400">实时速率</div>
                          <div className="mt-1 space-y-0.5 font-mono text-xs">
                            <div className="flex items-center justify-between text-emerald-600 dark:text-emerald-400">
                              <span>下行 ↓</span>
                              <span className="font-semibold">{formatSpeed(node.rx_bps)}</span>
                            </div>
                            <div className="flex items-center justify-between text-indigo-600 dark:text-indigo-400">
                              <span>上行 ↑</span>
                              <span className="font-semibold">{formatSpeed(node.tx_bps)}</span>
                            </div>
                          </div>
                        </div>

                        <div className="flex flex-col justify-between rounded-xl border border-slate-200/80 bg-slate-50/70 p-2.5 text-xs dark:border-slate-800 dark:bg-slate-800/40">
                          <div className="text-slate-500 dark:text-slate-400">周期流量</div>
                          <div className="mt-1 space-y-0.5 font-mono text-xs text-slate-700 dark:text-slate-200">
                            <div className="flex items-center justify-between">
                              <span className="text-slate-500 dark:text-slate-400">↓</span>
                              <span className="font-medium">{formatBytes(node.cycle_rx_bytes)}</span>
                            </div>
                            <div className="flex items-center justify-between">
                              <span className="text-slate-500 dark:text-slate-400">↑</span>
                              <span className="font-medium">{formatBytes(node.cycle_tx_bytes)}</span>
                            </div>
                          </div>
                        </div>

                        <div className="flex flex-col justify-between rounded-xl border border-slate-200/80 bg-slate-50/70 p-2.5 text-xs dark:border-slate-800 dark:bg-slate-800/40">
                          <div className="text-slate-500 dark:text-slate-400">累计流量</div>
                          <div className="mt-1 space-y-0.5 font-mono text-xs text-slate-700 dark:text-slate-200">
                            <div className="flex items-center justify-between">
                              <span className="text-slate-500 dark:text-slate-400">↓</span>
                              <span className="font-medium">{formatBytes(node.total_rx_bytes)}</span>
                            </div>
                            <div className="flex items-center justify-between">
                              <span className="text-slate-500 dark:text-slate-400">↑</span>
                              <span className="font-medium">{formatBytes(node.total_tx_bytes)}</span>
                            </div>
                          </div>
                        </div>
                      </div>
                    </div>
                  </div>
                )}
              </div>
            </article>
          );
        };

        return (
          <div className="space-y-2.5">
            {displayEntries.map((entry) => {
              if (entry.type === 'node') {
                return renderNodeCard(entry.node);
              }

              const { group, members } = entry;
              const totalCount = group.member_node_ids?.length ?? members.length;
              const onlineCount = group.members.filter((m) => m.status === 'online').length;
              const expanded = list.view.groups.has(group.id);
              const visible = expanded || !canReorder ? members :
                members.filter(n => isIssue(nodeHealth(n)) || n.id === syncNodeIdParam || list.view.rows.has(n.id));
              const activeNames = group.active_records
                .map((r) => r.node_name || `#${r.node_id}`)
                .join(', ');

              return (
                <div
                  key={`cluster-${group.id}`}
                  className="overflow-hidden rounded-2xl border-2 border-indigo-200/90 bg-indigo-50/30 shadow-sm dark:border-indigo-900/70 dark:bg-indigo-950/15"
                >
                  <button type="button" className="flex w-full items-center gap-3 p-3 text-left sm:px-4"
                    aria-expanded={expanded} aria-controls={'group-' + group.id} onClick={() => list.toggleGroup(group.id)}>
                    <span className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-indigo-100 text-indigo-800 dark:bg-indigo-950 dark:text-indigo-200">
                      <GitFork size={17}/>
                    </span>
                    <span className="min-w-0 flex-1 break-words">
                      <strong className="text-sm">{group.name}</strong>
                      <span className="ml-2 text-xs text-indigo-700 dark:text-indigo-300">{group.enabled ? STRATEGY_SHORT_LABELS[group.strategy] : '分组停用'}</span>
                      <span className="mt-1 block text-xs text-slate-600 dark:text-slate-300">
                        在线 {onlineCount}/{totalCount} · 异常 {members.filter(n => isIssue(nodeHealth(n))).length}
                        {!canReorder && ' · 符合筛选 ' + members.length}
                        {activeNames && ' · 解析至 ' + activeNames}
                      </span>
                    </span>
                    <span className="text-xs text-indigo-700 dark:text-indigo-300">{expanded ? '收起' : '展开'}</span>
                    <ChevronDown size={16} aria-hidden className={expanded ? 'rotate-180' : ''}/>
                  </button>
                  <div hidden={!expanded} id={'group-' + group.id}>
                  <div className="flex flex-col gap-3 border-b border-indigo-200/70 bg-white/80 px-4 py-3.5 sm:px-5 lg:flex-row lg:items-center lg:justify-between dark:border-indigo-900/60 dark:bg-slate-900/80">
                    <div className="min-w-0 space-y-1.5">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="inline-flex h-6 w-6 items-center justify-center rounded-lg bg-indigo-600 text-white dark:bg-indigo-500">
                          <GitFork className="h-3.5 w-3.5" />
                        </span>
                        <span className="text-xs font-semibold uppercase tracking-wide text-indigo-600 dark:text-indigo-400">
                          负载均衡集群
                        </span>
                        <h3 className="text-base font-bold text-slate-900 dark:text-white">
                          {group.name}
                        </h3>
                        {group.region_tag && (
                          <span className="rounded bg-slate-100 px-2 py-0.5 text-[11px] font-semibold uppercase text-slate-600 dark:bg-slate-800 dark:text-slate-300">
                            {group.region_tag}
                          </span>
                        )}
                        <span
                          className={`rounded-full px-2 py-0.5 text-[11px] font-medium ${
                            group.enabled
                              ? 'bg-emerald-100 text-emerald-700 dark:bg-emerald-950/60 dark:text-emerald-300'
                              : 'bg-slate-200 text-slate-600 dark:bg-slate-800 dark:text-slate-400'
                          }`}
                        >
                          {group.enabled ? '集群已启用' : '集群已禁用'}
                        </span>
                        <span className="rounded-full bg-indigo-50 px-2 py-0.5 text-[11px] font-medium text-indigo-700 dark:bg-indigo-950/60 dark:text-indigo-300">
                          {STRATEGY_SHORT_LABELS[group.strategy]}
                        </span>
                        <span className="rounded bg-slate-100 px-2 py-0.5 font-mono text-[11px] text-slate-600 dark:bg-slate-800 dark:text-slate-300">
                          {members.length < totalCount
                            ? `筛选命中 ${members.length} / ${totalCount} 台`
                            : `共 ${totalCount} 台 · 在线 ${onlineCount}`}
                        </span>
                      </div>

                      <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-slate-600 dark:text-slate-300">
                        <span className="flex items-center gap-1.5">
                          <span className="text-slate-400">统一出口:</span>
                          <code className="rounded bg-slate-100 px-1.5 py-0.5 font-mono font-semibold text-slate-900 dark:bg-slate-800 dark:text-slate-100">
                            {group.dns_domain}
                          </code>
                          <CopyButton text={group.dns_domain} label="复制" size="sm" />
                        </span>
                        {activeNames && (
                          <span className="text-[11px] text-emerald-700 dark:text-emerald-400">
                            当前解析: <strong>{activeNames}</strong>
                          </span>
                        )}
                        {group.snell_config.enabled && (
                          <span className="font-mono text-[11px] text-slate-500">
                            Snell :{group.snell_config.public_port}
                          </span>
                        )}
                        {group.ss_config.enabled && (
                          <span className="font-mono text-[11px] text-slate-500">
                            SS2022 :{group.ss_config.tcp_port}
                          </span>
                        )}
                        {group.dns_unlock_enabled && (
                          <span className="rounded bg-sky-100 px-1.5 py-0.5 text-[10px] font-medium text-sky-700 dark:bg-sky-950/60 dark:text-sky-300">
                            {group.dns_unlock_mode === 'socks5' ? 'SOCKS5 解锁已启用' : 'DNS 解锁已启用'}
                          </span>
                        )}
                      </div>
                    </div>

                    <div className="flex shrink-0 flex-wrap items-center gap-2">
                      <button
                        type="button"
                        onClick={() => openClusterEdit(group)}
                        className="btn-primary"
                      >
                        <Edit3 />
                        编辑集群共享配置
                      </button>
                      <Link
                        to="/admin/lb-groups"
                        className="btn-secondary"
                      >
                        <GitFork />
                        负载均衡详情
                      </Link>
                    </div>
                  </div>

                  </div>
                  {visible.length > 0 && <div className="space-y-2 p-2">
                    {visible.map(member => renderNodeCard(member, { group, priorityIndex: priority.get(member.id) ?? -1 }))}
                  </div>}
                </div>
              );
            })}
          </div>
        );
      })()}

      {/* Create / Edit Modal */}
      <Modal
        busy={saving}
        open={editOpen}
        onClose={() => setEditOpen(false)}
        title={editingId === null ? '添加节点' : `编辑节点 #${editingId}`}
        subtitle={
          editingLBGroup
            ? `该节点属于集群「${editingLBGroup.name}」，修改集群共享配置将自动同步至全组 ${editingLBGroup.member_node_ids.length} 台成员。`
            : '保存后将递增配置版本号，并自动向在线节点下发同步。'
        }
        maxWidthClass="max-w-3xl"
        footer={
          <>
            <button type="button" data-modal-dismiss className="btn-secondary">
              取消
            </button>
            <button type="submit" form="node-upsert-form" disabled={saving} className="btn-primary">
              {saving
                ? '保存中...'
                : editingId === null
                  ? '创建节点'
                  : editingLBGroup
                    ? '保存并同步集群'
                    : '保存更改'}
            </button>
          </>
        }
      >
        {editingLBGroup && (
          <div className="mb-4 flex items-start gap-2.5 rounded-xl border border-indigo-200 bg-indigo-50/80 px-3.5 py-2.5 text-xs text-indigo-950 dark:border-indigo-900/70 dark:bg-indigo-950/40 dark:text-indigo-100">
            <GitFork className="mt-0.5 h-4 w-4 shrink-0 text-indigo-600 dark:text-indigo-400" />
            <div className="space-y-0.5">
              <div className="font-semibold">
                集群联动模式：属于负载均衡集群「{editingLBGroup.name}」（共{' '}
                {editingLBGroup.member_node_ids.length} 台，统一出口{' '}
                <code className="font-mono">{editingLBGroup.dns_domain}</code>）
              </div>
              <div className="text-[11px] text-indigo-800/90 dark:text-indigo-200/90">
                标注 <strong>「集群共享」</strong> 的配置修改后将自动同步至同集群所有成员（Snell 内部回环端口除外）；标注{' '}
                <strong>「仅本节点」</strong> 的信息仅作用于当前节点。
              </div>
            </div>
          </div>
        )}

        <div className="mb-5 flex flex-wrap gap-1.5 border-b border-slate-200 pb-3 dark:border-slate-800">
          {(
            [
              ['basic', '基础与入口', '仅本节点'],
              ['snell', 'Snell + ShadowTLS', '集群共享'],
              ['ss', 'sing-box (SS2022)', '集群共享'],
              ['dns', 'DNS / SOCKS5 解锁', '集群共享'],
              ['traffic', '流量与计费', '仅本节点'],
            ] as const
          ).map(([key, label, scope]) => (
            <button
              key={key}
              type="button"
              onClick={() => setActiveTab(key)}
              className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium transition-colors ${
                activeTab === key
                  ? 'bg-indigo-600 text-white dark:bg-indigo-500'
                  : 'bg-slate-100 text-slate-600 hover:bg-slate-200 dark:bg-slate-800 dark:text-slate-300 dark:hover:bg-slate-700'
              }`}
            >
              <span>{label}</span>
              {editingLBGroup && (
                <span
                  className={`rounded px-1.5 py-0.5 text-[10px] font-semibold ${
                    activeTab === key
                      ? 'bg-white/20 text-white'
                      : scope === '集群共享'
                        ? 'bg-indigo-100 text-indigo-700 dark:bg-indigo-950/70 dark:text-indigo-300'
                        : 'bg-slate-200 text-slate-600 dark:bg-slate-700 dark:text-slate-300'
                  }`}
                >
                  {scope}
                </span>
              )}
            </button>
          ))}
        </div>

        <form id="node-upsert-form" onSubmit={handleSave} className="space-y-4">
          {activeTab === 'basic' && (
            <div className="space-y-4">
              {editingId === null && (
                <div className="rounded-lg border border-indigo-200 bg-indigo-50/70 px-3 py-2 text-xs text-indigo-900 dark:border-indigo-900/60 dark:bg-indigo-950/40 dark:text-indigo-200">
                  已预设端口和随机密钥。节点名称和地区标签对访客公开。请在创建前确认用户授权。
                </div>
              )}
              {editingId === null && form.ss_config.enabled && (
                <NodeGrants mode={grantMode} ids={grantIds} onMode={setGrantMode} onIds={setGrantIds} />
              )}
              <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                <div>
                  <label htmlFor="nodes-name" className="mb-1 block text-xs font-medium">节点名称 *</label>
                  <input id="nodes-name"
                    type="text"
                    className="input-field"
                    value={form.name}
                    onChange={(e) => setForm({ ...form, name: e.target.value })}
                    placeholder="例如：HK-Edge-01"
                    required
                  />
                </div>
                <div>
                  <label htmlFor="nodes-region_tag" className="mb-1 block text-xs font-medium">地区标签 (Region Tag)</label>
                  <input id="nodes-region_tag"
                    type="text"
                    className="input-field"
                    value={form.region_tag}
                    onChange={(e) => setForm({ ...form, region_tag: e.target.value })}
                    placeholder="例如：🇭🇰香港、🇯🇵东京、🇸🇬新加坡"
                  />
                  {regionTags.length > 0 && (
                    <div className="mt-1.5 flex flex-wrap items-center gap-1">
                      <span className="text-[11px] text-slate-400">已有标签：</span>
                      {regionTags.map((tag) => (
                        <button
                          key={tag}
                          type="button"
                          onClick={() => setForm({ ...form, region_tag: tag })}
                          className={`rounded px-1.5 py-0.5 text-[11px] transition-colors ${
                            form.region_tag === tag
                              ? 'bg-indigo-600 text-white'
                              : 'bg-slate-100 text-slate-600 hover:bg-slate-200 dark:bg-slate-800 dark:text-slate-300'
                          }`}
                        >
                          {tag}
                        </button>
                      ))}
                    </div>
                  )}
                </div>
                <div>
                  <label htmlFor="nodes-custom_entry_host" className="mb-1 block text-xs font-medium">自定义入口域名/IP（CDN / 中转）</label>
                  <input id="nodes-custom_entry_host"
                    type="text"
                    className="input-field"
                    value={form.custom_entry_host}
                    onChange={(e) => setForm({ ...form, custom_entry_host: e.target.value })}
                    placeholder="可选：中转域名或入口 IP"
                  />
                  {editingLBGroup?.enabled && (
                    <p className="mt-1 text-[11px] text-indigo-600 dark:text-indigo-400">
                      当前集群已启用，对外订阅统一使用集群域名 <code className="font-mono">{editingLBGroup.dns_domain}</code>
                    </p>
                  )}
                </div>
                <div>
                  <label htmlFor="nodes-custom_entry_port" className="mb-1 block text-xs font-medium">自定义入口端口（0 = 使用内核端口）</label>
                  <NumericInput id="nodes-custom_entry_port"
                    min={0}
                    max={65535}
                    className="input-field"
                    value={form.custom_entry_port}
                    onChange={(v) => setForm({ ...form, custom_entry_port: v })}
                  />
                </div>
                <div>
                  <label htmlFor="nodes-public_ip" className="mb-1 block text-xs font-medium">公网 IPv4 覆盖</label>
                  <input id="nodes-public_ip"
                    type="text"
                    className="input-field font-mono text-xs"
                    value={form.public_ip || ''}
                    onChange={(e) => setForm({ ...form, public_ip: e.target.value })}
                    placeholder="留空由节点端自动探测上报"
                  />
                </div>
                <div>
                  <label htmlFor="nodes-public_ipv6" className="mb-1 block text-xs font-medium">公网 IPv6 覆盖</label>
                  <input id="nodes-public_ipv6"
                    type="text"
                    className="input-field font-mono text-xs"
                    value={form.public_ipv6 || ''}
                    onChange={(e) => setForm({ ...form, public_ipv6: e.target.value })}
                    placeholder="留空由节点端自动探测上报"
                  />
                </div>
                <div className="sm:col-span-2 rounded-xl border border-slate-200 bg-slate-50/70 p-3.5 dark:border-slate-800 dark:bg-slate-900/50">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <label className="flex items-center gap-2 text-sm font-medium text-slate-800 dark:text-slate-100">
                      <input
                        type="checkbox"
                        checked={form.ddns_enabled}
                        onChange={(e) => setForm({ ...form, ddns_enabled: e.target.checked })}
                        className="h-4 w-4 rounded border-slate-300 text-indigo-600 focus:ring-indigo-500"
                      />
                      <Globe className="h-4 w-4 text-indigo-500" />
                      启用出口 DDNS 域名（华为云 DNS）
                    </label>
                    {editingNode?.ddns_enabled && editingNode.ddns_domain && (
                      <button
                        type="button"
                        disabled={ddnsSyncingId === editingNode.id}
                        onClick={() => void handleSyncDDNS(editingNode)}
                        className="btn-secondary px-2.5 py-1 text-xs"
                      >
                        <RefreshCw
                          className={`h-3.5 w-3.5 ${ddnsSyncingId === editingNode.id ? 'animate-spin' : ''}`}
                        />
                        {ddnsSyncingId === editingNode.id ? '同步中...' : '立即同步 DDNS'}
                      </button>
                    )}
                  </div>
                  <p className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">
                    节点公网 IP 变更时自动更新解析；未配置自定义入口时，订阅地址优先顺序为：
                    <code className="font-mono">自定义入口 &gt; DDNS 域名 &gt; 公网 IP</code>。
                  </p>

                  {form.ddns_enabled && (
                    <div className="mt-3 space-y-3 border-t border-slate-200/80 pt-3 dark:border-slate-800">
                      {zonesError && (
                        <div className="rounded-lg border border-amber-300 bg-amber-50 px-3 py-2 text-xs text-amber-900 dark:border-amber-800/60 dark:bg-amber-950/40 dark:text-amber-200">
                          {zonesError} — 请先在{' '}
                          <Link to="/admin/settings" className="font-semibold underline">
                            系统设置
                          </Link>{' '}
                          中配置华为云国际版 DNS AK/SK。
                        </div>
                      )}
                      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                        <div>
                          <div className="mb-1 flex items-center justify-between">
                            <label htmlFor="nodes-ddns-zone" className="text-xs font-medium">华为云公网 Zone *</label>
                            <button
                              type="button"
                              onClick={() => void loadZones()}
                              className="text-[11px] text-indigo-600 hover:underline dark:text-indigo-400"
                            >
                              {zonesLoading ? '拉取中...' : '刷新 Zone'}
                            </button>
                          </div>
                          <select id="nodes-ddns-zone"
                            className="input-field"
                            value={form.ddns_zone_id}
                            onChange={(e) => handleDDNSZoneChange(e.target.value)}
                          >
                            <option value="">-- 请选择公网域名 Zone --</option>
                            {zones.map((z) => (
                              <option key={z.id} value={z.id}>
                                {z.name} ({z.id.slice(0, 8)}...)
                              </option>
                            ))}
                            {form.ddns_zone_id && !zones.some((z) => z.id === form.ddns_zone_id) && (
                              <option value={form.ddns_zone_id}>
                                {form.ddns_zone_name || form.ddns_zone_id} (当前保存)
                              </option>
                            )}
                          </select>
                        </div>
                        <div>
                          <label htmlFor="nodes-ddnssubdomainprefix" className="mb-1 block text-xs font-medium">子域名前缀（自动拼接）</label>
                          <input id="nodes-ddnssubdomainprefix"
                            type="text"
                            className="input-field font-mono text-xs"
                            value={ddnsSubdomainPrefix}
                            onChange={(e) => handleDDNSSubdomainChange(e.target.value)}
                            placeholder="例如：hk1 或 @（根域名）"
                            disabled={!form.ddns_zone_name}
                          />
                        </div>
                        <div>
                          <label htmlFor="nodes-ddns_domain" className="mb-1 block text-xs font-medium">绑定完整域名 (FQDN) *</label>
                          <input id="nodes-ddns_domain"
                            type="text"
                            className="input-field font-mono text-xs"
                            value={form.ddns_domain}
                            onChange={(e) => setForm({ ...form, ddns_domain: e.target.value })}
                            placeholder="hk1.example.com"
                          />
                        </div>
                        <div className="grid grid-cols-2 gap-3">
                          <div>
                            <label htmlFor="nodes-ddns_record_type" className="mb-1 block text-xs font-medium">解析记录类型</label>
                            <select id="nodes-ddns_record_type"
                              className="input-field"
                              value={form.ddns_record_type}
                              onChange={(e) =>
                                setForm({ ...form, ddns_record_type: e.target.value as DDNSRecordType })
                              }
                            >
                              <option value="a">仅 IPv4 (A)</option>
                              <option value="aaaa">仅 IPv6 (AAAA)</option>
                              <option value="dual">双栈 (A + AAAA)</option>
                            </select>
                          </div>
                          <div>
                            <label htmlFor="nodes-ddns_ttl" className="mb-1 block text-xs font-medium">DNS TTL（秒）</label>
                            <NumericInput id="nodes-ddns_ttl"
                              min={1}
                              max={86400}
                              className="input-field"
                              value={form.ddns_ttl}
                              onChange={(v) => setForm({ ...form, ddns_ttl: v })}
                            />
                          </div>
                        </div>
                      </div>

                      {editingNode && editingNode.ddns_enabled && (
                        <div className="flex flex-wrap items-center gap-x-4 gap-y-1 rounded-lg bg-white px-3 py-2 text-[11px] text-slate-600 ring-1 ring-slate-200 dark:bg-slate-950/60 dark:text-slate-300 dark:ring-slate-800">
                          <span>
                            最近已同步 IPv4：
                            <strong className="font-mono">{editingNode.ddns_last_synced_ipv4 || '—'}</strong>
                          </span>
                          <span>
                            最近已同步 IPv6：
                            <strong className="font-mono">{editingNode.ddns_last_synced_ipv6 || '—'}</strong>
                          </span>
                          <span>
                            最近同步：{formatDateTime(editingNode.ddns_last_sync_at)}
                          </span>
                          {editingNode.ddns_last_sync_error && (
                            <span className="w-full text-rose-600 dark:text-rose-400">
                              错误信息：{editingNode.ddns_last_sync_error}
                            </span>
                          )}
                        </div>
                      )}
                    </div>
                  )}
                </div>
                {editingId === null && (
                  <>
                    <ByteSizeInput
                      label="月度展示流量上限"
                      value={form.traffic_limit_bytes}
                      onChange={(v) => setForm({ ...form, traffic_limit_bytes: v })}
                    />
                    <div>
                      <label htmlFor="nodes-billing_reset_day" className="mb-1 block text-xs font-medium">每月流量重置日（1–31）</label>
                      <NumericInput id="nodes-billing_reset_day"
                        min={1}
                        max={31}
                        className="input-field"
                        value={form.billing_reset_day}
                        onChange={(v) => setForm({ ...form, billing_reset_day: v })}
                        required
                      />
                    </div>
                  </>
                )}
                <div>
                  <label htmlFor="nodes-sort_order" className="mb-1 block text-xs font-medium">排序权重</label>
                  <NumericInput id="nodes-sort_order"
                    className="input-field"
                    value={form.sort_order}
                    onChange={(v) => setForm({ ...form, sort_order: v })}
                  />
                </div>
                <div className="flex items-end pb-1">
                  <label className="flex items-center gap-2 text-sm font-medium">
                    <input
                      type="checkbox"
                      checked={form.enabled}
                      onChange={(e) => setForm({ ...form, enabled: e.target.checked })}
                      className="h-4 w-4 rounded border-slate-300 text-indigo-600 focus:ring-indigo-500"
                    />
                    启用节点（展示在公开状态页并下发订阅）
                  </label>
                </div>
              </div>
            </div>
          )}

          {activeTab === 'snell' &&
            renderSnellFields(
              form.snell_config,
              (next) => setForm({ ...form, snell_config: next }),
              { showInnerPort: true, showClusterScopeHint: Boolean(editingLBGroup) }
            )}

          {activeTab === 'ss' &&
            renderSSFields(form.ss_config, (next) => setForm({ ...form, ss_config: next }))}

          {activeTab === 'dns' &&
            renderDnsFields({
              idPrefix: 'nodes',
              enabled: form.dns_unlock_enabled,
              mode: form.dns_unlock_mode,
              server: form.dns_unlock_server,
              socks5: form.socks5_unlock_config,
              ruleGroupId: form.dns_rule_group_id,
              extraRulesText,
              onEnabledChange: (v) => setForm({ ...form, dns_unlock_enabled: v }),
              onModeChange: (v) => setForm({ ...form, dns_unlock_mode: v }),
              onServerChange: (v) => setForm({ ...form, dns_unlock_server: v }),
              onSocks5Change: (v) => setForm({ ...form, socks5_unlock_config: v }),
              onRuleGroupChange: (v) => setForm({ ...form, dns_rule_group_id: v }),
              onExtraRulesChange: setExtraRulesText,
              isCluster: Boolean(editingLBGroup),
            })}

          {activeTab === 'traffic' && (
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <ByteSizeInput
                label="月度展示流量上限"
                value={form.traffic_limit_bytes}
                onChange={(v) => setForm({ ...form, traffic_limit_bytes: v })}
              />
              <ByteSizeInput
                label="自动熔断暂停阈值"
                value={form.traffic_threshold_bytes}
                onChange={(v) => setForm({ ...form, traffic_threshold_bytes: v })}
                zeroText="0 = 关闭自动暂停"
              />
              <div>
                <label htmlFor="nodes-traffic_count_mode" className="mb-1 block text-xs font-medium">流量统计方式</label>
                <select id="nodes-traffic_count_mode"
                  className="input-field"
                  value={form.traffic_count_mode}
                  onChange={(e) =>
                    setForm({ ...form, traffic_count_mode: e.target.value as TrafficCountMode })
                  }
                >
                  <option value="both">双向累加 (RX + TX)</option>
                  <option value="tx_only">仅统计上传 (TX)</option>
                  <option value="rx_only">仅统计下载 (RX)</option>
                  <option value="max_dir">取较大单向 max(RX, TX)</option>
                </select>
              </div>
              <div>
                <label htmlFor="nodes-threshold_action" className="mb-1 block text-xs font-medium">达到阈值触发动作</label>
                <select id="nodes-threshold_action"
                  className="input-field"
                  value={form.threshold_action}
                  onChange={(e) =>
                    setForm({ ...form, threshold_action: e.target.value as ThresholdAction })
                  }
                >
                  <option value="stop_all">全部停止 (暂停 Snell 与 SS2022)</option>
                  <option value="stop_ss_only">仅停止 SS2022 (保留管理员 Snell)</option>
                </select>
              </div>
              <div>
                <label htmlFor="nodes-billing_reset_day-2" className="mb-1 block text-xs font-medium">每月流量重置日（1–31）</label>
                <NumericInput id="nodes-billing_reset_day-2"
                  min={1}
                  max={31}
                  className="input-field"
                  value={form.billing_reset_day}
                  onChange={(v) => setForm({ ...form, billing_reset_day: v })}
                  required
                />
              </div>
            </div>
          )}
        </form>
      </Modal>

      {/* Cluster Shared Config Modal */}
      <Modal
        busy={clusterSaving}
        open={Boolean(clusterEditGroup)}
        onClose={() => setClusterEditGroup(null)}
        title={`编辑集群共享配置 — ${clusterEditGroup?.name ?? ''}`}
        subtitle={`保存后将统一更新集群配置并同步至全部 ${clusterEditGroup?.member_node_ids?.length ?? 0} 台成员节点（各节点内部回环端口、IP、名称和流量套餐保持独立）。`}
        maxWidthClass="max-w-3xl"
        footer={
          <>
            <button type="button" data-modal-dismiss className="btn-secondary">
              取消
            </button>
            <button type="submit" form="cluster-shared-form" disabled={clusterSaving} className="btn-primary">
              {clusterSaving ? '同步保存中...' : '保存并同步全组'}
            </button>
          </>
        }
      >
        <div className="mb-5 flex flex-wrap gap-1.5 border-b border-slate-200 pb-3 dark:border-slate-800">
          {(
            [
              ['snell', 'Snell + ShadowTLS'],
              ['ss', 'sing-box (SS2022)'],
              ['dns', 'DNS / SOCKS5 解锁'],
            ] as const
          ).map(([key, label]) => (
            <button
              key={key}
              type="button"
              onClick={() => setClusterEditTab(key)}
              className={`rounded-lg px-3 py-1.5 text-xs font-medium transition-colors ${
                clusterEditTab === key
                  ? 'bg-indigo-600 text-white dark:bg-indigo-500'
                  : 'bg-slate-100 text-slate-600 hover:bg-slate-200 dark:bg-slate-800 dark:text-slate-300 dark:hover:bg-slate-700'
              }`}
            >
              {label}
            </button>
          ))}
        </div>

        <form id="cluster-shared-form" onSubmit={handleSaveClusterEdit} className="space-y-4">
          {clusterEditTab === 'snell' &&
            renderSnellFields(clusterSnell, setClusterSnell, { showInnerPort: false })}
          {clusterEditTab === 'ss' && renderSSFields(clusterSS, setClusterSS)}
          {clusterEditTab === 'dns' &&
            renderDnsFields({
              idPrefix: 'cluster-nodes',
              enabled: clusterDnsUnlockEnabled,
              mode: clusterDnsUnlockMode,
              server: clusterDnsUnlockServer,
              socks5: clusterSocks5Unlock,
              ruleGroupId: clusterDnsRuleGroupId,
              extraRulesText: clusterDnsExtraRulesText,
              onEnabledChange: setClusterDnsUnlockEnabled,
              onModeChange: setClusterDnsUnlockMode,
              onServerChange: setClusterDnsUnlockServer,
              onSocks5Change: setClusterSocks5Unlock,
              onRuleGroupChange: setClusterDnsRuleGroupId,
              onExtraRulesChange: setClusterDnsExtraRulesText,
              isCluster: true,
            })}
        </form>
      </Modal>

      {/* Install Command Modal */}
      <Modal
        open={installOpen}
        onClose={() => setInstallOpen(false)}
        title="节点端 (node-agent) 安装命令"
        subtitle={installData ? `面板地址：${installData.panel_url}` : '正在生成安装脚本...'}
        maxWidthClass="max-w-3xl"
        footer={
          <button type="button" onClick={() => setInstallOpen(false)} className="btn-primary">
            完成
          </button>
        }
      >
        {installLoading && !installData ? (
          <p className="py-8 text-center text-sm text-slate-500">正在获取安装命令...</p>
        ) : installData ? (
          <div className="space-y-4">
            {/* Install Path Config */}
            <form
              onSubmit={(e) => {
                e.preventDefault();
                if (installNodeId) {
                  void fetchInstallCmd(installNodeId, installDirInput);
                }
              }}
              className="rounded-lg border border-slate-200 bg-slate-50 p-3 dark:border-slate-800 dark:bg-slate-800/60"
            >
              <label htmlFor="nodes-installdirinput" className="mb-1.5 block text-xs font-semibold text-slate-700 dark:text-slate-300">
                宿主机安装与数据目录（默认 /home/node-agent）
              </label>
              <div className="flex flex-wrap items-center gap-2">
                <input aria-describedby="nodes-installdirinput-hint" id="nodes-installdirinput"
                  type="text"
                  value={installDirInput}
                  onChange={(e) => setInstallDirInput(e.target.value)}
                  placeholder="/home/node-agent"
                  className="input-field flex-1 font-mono text-xs"
                />
                <button
                  type="submit"
                  disabled={installLoading}
                  className="btn-primary px-3 py-1.5 text-xs"
                >
                  {installLoading ? '生成中...' : '应用路径'}
                </button>
                {installDirInput !== '/home/node-agent' && (
                  <button
                    type="button"
                    disabled={installLoading}
                    onClick={() => {
                      setInstallDirInput('/home/node-agent');
                      if (installNodeId) void fetchInstallCmd(installNodeId, '/home/node-agent');
                    }}
                    className="btn-secondary px-2.5 py-1.5 text-xs"
                  >
                    恢复默认
                  </button>
                )}
              </div>
              <p id="nodes-installdirinput-hint" className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">
                该目录用于保存 <code>docker-compose.yml</code> 与节点运行状态文件（容器内挂载为{' '}
                <code>/var/lib/node-agent</code>）。
              </p>
            </form>

            {/* Deployment Tabs */}
            <div className="flex flex-wrap gap-1.5 border-b border-slate-200 pb-2.5 dark:border-slate-800">
              {(
                [
                  ['one_click', '一键部署命令（推荐）'],
                  ['compose', 'Docker Compose'],
                  ['docker_run', 'Docker Run'],
                ] as const
              ).map(([tabKey, tabLabel]) => (
                <button
                  key={tabKey}
                  type="button"
                  onClick={() => setInstallTab(tabKey)}
                  className={`rounded-lg px-3 py-1.5 text-xs font-medium transition-colors ${
                    installTab === tabKey
                      ? 'bg-indigo-600 text-white dark:bg-indigo-500'
                      : 'bg-slate-100 text-slate-600 hover:bg-slate-200 dark:bg-slate-800 dark:text-slate-300'
                  }`}
                >
                  {tabLabel}
                </button>
              ))}
            </div>

            {installTab === 'one_click' && (
              <div>
                <div className="mb-1.5 flex flex-wrap items-center justify-between gap-2">
                  <span className="text-xs text-slate-500 dark:text-slate-400">
                    在目标 VPS 的 SSH 终端中直接粘贴并回车，即可自动创建目录、写入配置并后台启动：
                  </span>
                  <CopyButton
                    text={installData.one_click_cmd || ''}
                    label="复制一键命令"
                  />
                </div>
                <pre className="overflow-x-auto whitespace-pre-wrap break-all rounded-lg bg-slate-900 p-3.5 font-mono text-xs text-slate-100">
                  {installData.one_click_cmd}
                </pre>
              </div>
            )}

            {installTab === 'compose' && (
              <div>
                <div className="mb-1.5 flex items-center justify-between">
                  <span className="text-xs font-semibold text-slate-700 dark:text-slate-300">
                    docker-compose.yml
                  </span>
                  <CopyButton text={installData.docker_compose} label="复制 Compose" />
                </div>
                <pre className="overflow-x-auto rounded-lg bg-slate-900 p-3.5 font-mono text-xs text-slate-100">
                  {installData.docker_compose}
                </pre>
              </div>
            )}

            {installTab === 'docker_run' && (
              <div>
                <div className="mb-1.5 flex items-center justify-between">
                  <span className="text-xs font-semibold text-slate-700 dark:text-slate-300">
                    Docker Run
                  </span>
                  <CopyButton text={installData.docker_run} label="复制命令" />
                </div>
                <pre className="overflow-x-auto whitespace-pre-wrap break-all rounded-lg bg-slate-900 p-3.5 font-mono text-xs text-slate-100">
                  {installData.docker_run}
                </pre>
              </div>
            )}

            <div className="rounded-lg border border-slate-200 bg-slate-50 p-3 dark:border-slate-800 dark:bg-slate-800/60">
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-semibold text-slate-600 dark:text-slate-300">NODE_TOKEN</span>
                <CopyButton text={installData.node_token} label="复制 Token" />
              </div>
              <code className="mt-1.5 block break-all font-mono text-xs text-indigo-600 dark:text-indigo-400">
                {installData.node_token}
              </code>
            </div>
          </div>
        ) : null}
      </Modal>

      {/* Calibrate Traffic Modal */}
      <Modal
        busy={calSaving}
        open={Boolean(calNode)}
        onClose={() => setCalNode(null)}
        title={`校准周期流量 — ${calNode?.name ?? ''}`}
        subtitle="手动设置当前计费周期的入站 (RX) 与出站 (TX) 字节计数器。"
        maxWidthClass="max-w-md"
        footer={
          <>
            <button type="button" data-modal-dismiss className="btn-secondary">
              取消
            </button>
            <button type="submit" form="calibrate-form" disabled={calSaving} className="btn-primary">
              {calSaving ? '应用中...' : '确认校准'}
            </button>
          </>
        }
      >
        <form id="calibrate-form" onSubmit={handleCalibrateSubmit} className="space-y-4">
          <div>
            <label htmlFor="nodes-calrx" className="mb-1 block text-xs font-medium">周期下载 / 入站字节数 (RX)</label>
            <input aria-describedby="nodes-calrx-hint" id="nodes-calrx"
              type="number"
              min={0}
              step={1}
              className="input-field font-mono"
              value={calRx}
              onChange={(e) => setCalRx(e.target.value)}
              required
            />
            <p id="nodes-calrx-hint" className="mt-1 text-[11px] text-slate-500">{formatBytes(Number(calRx) || 0)}</p>
          </div>
          <div>
            <label htmlFor="nodes-caltx" className="mb-1 block text-xs font-medium">周期上传 / 出站字节数 (TX)</label>
            <input aria-describedby="nodes-caltx-hint" id="nodes-caltx"
              type="number"
              min={0}
              step={1}
              className="input-field font-mono"
              value={calTx}
              onChange={(e) => setCalTx(e.target.value)}
              required
            />
            <p id="nodes-caltx-hint" className="mt-1 text-[11px] text-slate-500">{formatBytes(Number(calTx) || 0)}</p>
          </div>
        </form>
      </Modal>

      {/* Service Control Modal */}
      <Modal
        open={Boolean(ctlNode)}
        onClose={() => setCtlNode(null)}
        title={`服务控制 — ${ctlNode?.name ?? ''}`}
        subtitle="向在线的节点端远程下发核心进程重启指令。"
        maxWidthClass="max-w-md"
      >
        {ctlNode && (
          <div className="space-y-3">
            {ctlNode.status === 'offline' && (
              <div className="rounded-lg border border-amber-200 bg-amber-50 px-3 py-2 text-xs text-amber-800 dark:border-amber-900/60 dark:bg-amber-950/40 dark:text-amber-200">
                节点当前离线，远程服务控制需要节点保持在线连接。
              </div>
            )}
            <button
              type="button"
              disabled={ctlBusy || ctlNode.status === 'offline'}
              onClick={() => void handleServiceCtl('restart_snell')}
              className="btn-secondary w-full justify-between"
            >
              <span>重启 Snell + ShadowTLS</span>
              <span className="font-mono text-xs text-slate-400">restart_snell</span>
            </button>
            <button
              type="button"
              disabled={ctlBusy || ctlNode.status === 'offline'}
              onClick={() => void handleServiceCtl('restart_singbox')}
              className="btn-secondary w-full justify-between"
            >
              <span>仅重启 sing-box</span>
              <span className="font-mono text-xs text-slate-400">restart_singbox</span>
            </button>
            <button
              type="button"
              disabled={ctlBusy || ctlNode.status === 'offline'}
              onClick={() => void handleServiceCtl('restart_all')}
              className="btn-primary w-full justify-between"
            >
              <span>重启全部代理服务</span>
              <span className="font-mono text-xs opacity-80">restart_all</span>
            </button>
          </div>
        )}
      </Modal>
      <ConfirmDialog
        open={Boolean(confirmState)}
        onClose={() => setConfirmState(null)}
        onConfirm={handleConfirmAction}
        busy={confirmBusy}
        danger
        title={
          confirmState?.type === 'delete'
            ? `确认删除节点「${confirmState.node.name}」`
            : `确认清零「${confirmState?.node.name ?? ''}」的周期流量`
        }
        description={
          confirmState?.type === 'delete'
            ? '删除后该节点及其历史每日流量记录将一并移除，且无法恢复。'
            : '仅将本计费周期的流量计数器清零（若节点因超限被暂停，清零后会自动恢复），累计总流量会保留。'
        }
        confirmText={confirmState?.type === 'delete' ? '确认删除' : '确认清零'}
      />
    </div>
  );
}

import React, { useCallback, useEffect, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { Bell, Cloud, Globe2, RefreshCw, Save, Sliders, Sparkles } from 'lucide-react';
import { api, ApiError } from '../../api/client';
import type { HuaweiCloudZone, SystemSettings, UpdateSettingsRequest } from '../../types/api';
import { useToast } from '../../contexts/ToastContext';
import { ConfirmDialog } from '../../components/ConfirmDialog';
import { NumericInput } from '../../components/NumericInput';
import { randomHex } from '../../utils/format';
import { DnsRulesSection } from './DnsRulesPage';
import { WebhooksSection } from './WebhooksPage';

type SettingsTab = 'general' | 'cloud-dns' | 'dns-rules' | 'webhooks';

const HUAWEICLOUD_ENDPOINT_PRESETS = [
  { label: '香港 (ap-southeast-1 · 国际版推荐)', value: 'https://dns.ap-southeast-1.myhuaweicloud.com' },
  { label: '新加坡 (ap-southeast-3)', value: 'https://dns.ap-southeast-3.myhuaweicloud.com' },
  { label: '全局默认 (dns.myhuaweicloud.com)', value: 'https://dns.myhuaweicloud.com' },
  { label: '自定义 Endpoint', value: '__custom__' },
];

export function SettingsPage() {
  const toast = useToast();
  const [searchParams, setSearchParams] = useSearchParams();
  const rawTab = searchParams.get('tab');
  const activeTab: SettingsTab =
    rawTab === 'dns-rules'
      ? 'dns-rules'
      : rawTab === 'webhooks'
        ? 'webhooks'
        : rawTab === 'cloud-dns'
          ? 'cloud-dns'
          : 'general';

  const switchTab = (next: SettingsTab) => {
    if (next === 'general') {
      setSearchParams({});
    } else {
      setSearchParams({ tab: next });
    }
  };

  const [form, setForm] = useState<SystemSettings | null>(null);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);

  // Huawei Cloud DNS state
  const [hwEndpoint, setHwEndpoint] = useState('https://dns.ap-southeast-1.myhuaweicloud.com');
  const [hwAK, setHwAK] = useState('');
  const [hwSK, setHwSK] = useState('');
  const [hwSaving, setHwSaving] = useState(false);
  const [hwTesting, setHwTesting] = useState(false);
  const [hwZones, setHwZones] = useState<HuaweiCloudZone[] | null>(null);
  const [confirmState, setConfirmState] = useState<'clear_sk' | 'regen_admin_token' | null>(null);
  const [confirmBusy, setConfirmBusy] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const data = await api.getSettings();
      setForm(data);
      setHwEndpoint(data.huaweicloud_dns_endpoint || 'https://dns.ap-southeast-1.myhuaweicloud.com');
      setHwAK('');
      setHwSK('');
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : '加载系统设置失败');
    } finally {
      setLoading(false);
    }
  }, [toast]);

  useEffect(() => {
    void load();
  }, [load]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!form) return;
    if (!Number.isInteger(form.alert_cooldown_minutes) || form.alert_cooldown_minutes < 0) {
      toast.error('告警冷却时间必须为大于等于 0 的整数');
      return;
    }
    if (
      !Number.isInteger(form.warning_threshold_percent) ||
      form.warning_threshold_percent < 0 ||
      form.warning_threshold_percent > 100
    ) {
      toast.error('流量告警阈值必须在 0 到 100 之间');
      return;
    }
    if (!Number.isInteger(form.offline_timeout_seconds) || form.offline_timeout_seconds < 1) {
      toast.error('离线超时秒数必须为大于等于 1 的整数');
      return;
    }
    if (
      !Number.isInteger(form.default_local_dns_port) ||
      form.default_local_dns_port < 1 ||
      form.default_local_dns_port > 65535
    ) {
      toast.error('默认本地 DNS 监听端口必须在 1 到 65535 之间');
      return;
    }
    const dockerImage = form.agent_docker_image.trim();
    if (!dockerImage || /[\s'"`;|&$<>\\]/.test(dockerImage)) {
      toast.error('节点端 Docker 镜像不能为空且不能包含空格或特殊字符');
      return;
    }
    const githubProxy = (form.github_proxy || '').trim();
    if (githubProxy) {
      if (/[\s'"`;|&$<>\\]/.test(githubProxy) || !/^https?:\/\/[^/\s]+/i.test(githubProxy)) {
        toast.error('GitHub 下载加速前缀必须是以 http:// 或 https:// 开头的合法 URL');
        return;
      }
    }
    if (
      !Number.isInteger(form.traffic_log_max_entries) ||
      form.traffic_log_max_entries < 100 ||
      form.traffic_log_max_entries > 1000000
    ) {
      toast.error('流量日志保存上限必须在 100 到 1,000,000 条之间');
      return;
    }
    setSaving(true);
    try {
      const updated = await api.updateSettings({
        site_title: form.site_title,
        announcement: form.announcement,
        percentage_only: form.percentage_only,
        admin_sub_token: form.admin_sub_token?.trim() || undefined,
        alert_cooldown_minutes: form.alert_cooldown_minutes,
        warning_threshold_percent: form.warning_threshold_percent,
        cpu_alert_percent: form.cpu_alert_percent,
        memory_alert_percent: form.memory_alert_percent,
        cpu_alert_seconds: form.cpu_alert_seconds,
        memory_alert_seconds: form.memory_alert_seconds,
        offline_timeout_seconds: form.offline_timeout_seconds,
        default_upstream_dns: form.default_upstream_dns,
        default_local_dns_port: form.default_local_dns_port,
        agent_docker_image: dockerImage,
        github_proxy: githubProxy,
        traffic_log_max_entries: form.traffic_log_max_entries,
        alert_user_expired: form.alert_user_expired,
        alert_user_quota_exhausted: form.alert_user_quota_exhausted,
      });
      setForm(updated);
      toast.success('系统设置已保存');
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : '保存系统设置失败');
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="admin-sticky-header space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h1 className="text-xl font-bold text-slate-900 dark:text-white">系统设置</h1>
            <p className="hidden text-sm text-slate-500 dark:text-slate-400 sm:block">
              统一管理面板基础信息、监控告警阈值、DNS 解锁规则组与告警推送通道
            </p>
          </div>
          {activeTab === 'general' && (
            <button type="button" onClick={() => void load()} className="btn-secondary" disabled={loading}>
              <RefreshCw className={`h-4 w-4 ${loading ? 'animate-spin' : ''}`} />
              重新加载
            </button>
          )}
        </div>

        {/* Integrated Settings Tabs */}
        <div className="flex flex-wrap gap-2">
        <button
          type="button"
          onClick={() => switchTab('general')}
          className={`inline-flex items-center gap-2 rounded-lg px-3.5 py-2 text-sm font-medium transition-colors ${
            activeTab === 'general'
              ? 'bg-indigo-600 text-white dark:bg-indigo-500'
              : 'bg-white text-slate-600 ring-1 ring-slate-200 hover:bg-slate-50 dark:bg-slate-900 dark:text-slate-300 dark:ring-slate-800 dark:hover:bg-slate-800'
          }`}
        >
          <Sliders className="h-4 w-4" />
          基础与告警设置
        </button>
        <button
          type="button"
          onClick={() => switchTab('cloud-dns')}
          className={`inline-flex items-center gap-2 rounded-lg px-3.5 py-2 text-sm font-medium transition-colors ${
            activeTab === 'cloud-dns'
              ? 'bg-indigo-600 text-white dark:bg-indigo-500'
              : 'bg-white text-slate-600 ring-1 ring-slate-200 hover:bg-slate-50 dark:bg-slate-900 dark:text-slate-300 dark:ring-slate-800 dark:hover:bg-slate-800'
          }`}
        >
          <Cloud className="h-4 w-4" />
          云解析 DNS
        </button>
        <button
          type="button"
          onClick={() => switchTab('dns-rules')}
          className={`inline-flex items-center gap-2 rounded-lg px-3.5 py-2 text-sm font-medium transition-colors ${
            activeTab === 'dns-rules'
              ? 'bg-indigo-600 text-white dark:bg-indigo-500'
              : 'bg-white text-slate-600 ring-1 ring-slate-200 hover:bg-slate-50 dark:bg-slate-900 dark:text-slate-300 dark:ring-slate-800 dark:hover:bg-slate-800'
          }`}
        >
          <Globe2 className="h-4 w-4" />
          DNS 解锁规则
        </button>
        <button
          type="button"
          onClick={() => switchTab('webhooks')}
          className={`inline-flex items-center gap-2 rounded-lg px-3.5 py-2 text-sm font-medium transition-colors ${
            activeTab === 'webhooks'
              ? 'bg-indigo-600 text-white dark:bg-indigo-500'
              : 'bg-white text-slate-600 ring-1 ring-slate-200 hover:bg-slate-50 dark:bg-slate-900 dark:text-slate-300 dark:ring-slate-800 dark:hover:bg-slate-800'
          }`}
        >
          <Bell className="h-4 w-4" />
          告警通知
        </button>
        </div>
      </div>

      {activeTab === 'dns-rules' ? (
        <DnsRulesSection embedded />
      ) : activeTab === 'webhooks' ? (
        <WebhooksSection embedded />
      ) : activeTab === 'cloud-dns' ? (
        <div className="space-y-6">
          <form
            onSubmit={async (e) => {
              e.preventDefault();
              setHwSaving(true);
              try {
                const payload: UpdateSettingsRequest = {
                  huaweicloud_dns_endpoint: hwEndpoint.trim(),
                  huaweicloud_dns_ak: hwAK.trim() || undefined,
                };
                if (hwSK.trim()) {
                  payload.huaweicloud_dns_sk = hwSK.trim();
                }
                const updated = await api.updateSettings(payload);
                setForm(updated);
                setHwEndpoint(updated.huaweicloud_dns_endpoint);
                setHwAK('');
                setHwSK('');
                toast.success('华为云国际版 DNS 配置已保存');
              } catch (err) {
                toast.error(err instanceof ApiError ? err.message : '保存华为云 DNS 配置失败');
              } finally {
                setHwSaving(false);
              }
            }}
            className="card space-y-5 p-4 sm:p-5"
          >
            <div>
              <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
                华为云国际版 DNS（Cloud DNS）凭据
              </h2>
              <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
                用于「负载均衡分组」自动调度与更新域名 A 记录。SK 将在服务端持久化，页面仅展示脱敏标识。
              </p>
            </div>

            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <div>
                <label htmlFor="settings-endpoint-preset" className="mb-1 block text-xs font-medium">API Endpoint 预设</label>
                <select id="settings-endpoint-preset"
                  className="input-field"
                  value={
                    HUAWEICLOUD_ENDPOINT_PRESETS.some((p) => p.value === hwEndpoint)
                      ? hwEndpoint
                      : '__custom__'
                  }
                  onChange={(e) => {
                    if (e.target.value !== '__custom__') {
                      setHwEndpoint(e.target.value);
                    }
                  }}
                >
                  {HUAWEICLOUD_ENDPOINT_PRESETS.map((p) => (
                    <option key={p.value} value={p.value}>
                      {p.label}
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label htmlFor="settings-hwendpoint" className="mb-1 block text-xs font-medium">Endpoint URL</label>
                <input id="settings-hwendpoint"
                  type="url"
                  className="input-field font-mono text-xs"
                  value={hwEndpoint}
                  onChange={(e) => setHwEndpoint(e.target.value)}
                  placeholder="https://dns.ap-southeast-1.myhuaweicloud.com"
                  required
                />
              </div>
              <div>
                <label htmlFor="settings-hwak" className="mb-1 block text-xs font-medium">Access Key (AK)</label>
                <input id="settings-hwak"
                  type="text"
                  className="input-field font-mono text-xs"
                  value={hwAK}
                  onChange={(e) => setHwAK(e.target.value)}
                  placeholder={form?.huaweicloud_dns_ak_masked ? `已保存 ${form.huaweicloud_dns_ak_masked}，留空保留` : '输入华为云 IAM Access Key ID'}
                />
              </div>
              <div>
                <div className="mb-1 flex items-center justify-between">
                  <label htmlFor="settings-hwsk" className="text-xs font-medium">Secret Key (SK)</label>
                  {form?.huaweicloud_dns_sk_configured && (
                    <span className="font-mono text-[11px] text-emerald-600 dark:text-emerald-400">
                      已配置 ({form.huaweicloud_dns_sk_masked})
                    </span>
                  )}
                </div>
                <input id="settings-hwsk"
                  type="password"
                  className="input-field font-mono text-xs"
                  value={hwSK}
                  onChange={(e) => setHwSK(e.target.value)}
                  placeholder={
                    form?.huaweicloud_dns_sk_configured
                      ? '留空则保持现有 SK 不变'
                      : '输入华为云 IAM Secret Access Key'
                  }
                />
              </div>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-2 border-t border-slate-100 pt-4 dark:border-slate-800">
              <div className="flex flex-wrap gap-2">
                <button
                  type="button"
                  disabled={hwTesting}
                  onClick={async () => {
                    setHwTesting(true);
                    try {
                      const res = await api.testHuaweiCloudDNS({
                        endpoint: hwEndpoint.trim(),
                        ak: hwAK.trim(),
                        sk: hwSK.trim(),
                      });
                      setHwZones(res.zones);
                      toast.success(`连接成功，共拉取到 ${res.zones_count} 个公网域名 Zone`);
                    } catch (err) {
                      toast.error(err instanceof ApiError ? err.message : '测试华为云 DNS 连接失败');
                    } finally {
                      setHwTesting(false);
                    }
                  }}
                  className="btn-secondary"
                >
                  <RefreshCw className={`h-4 w-4 ${hwTesting ? 'animate-spin' : ''}`} />
                  {hwTesting ? '正在测试...' : '测试连接并拉取域名'}
                </button>
                {form?.huaweicloud_dns_sk_configured && (
                  <button
                    type="button"
                    onClick={() => setConfirmState('clear_sk')}
                    className="btn-danger text-xs"
                  >
                    清除 SK
                  </button>
                )}
              </div>
              <button type="submit" disabled={hwSaving} className="btn-primary">
                <Save className="h-4 w-4" />
                {hwSaving ? '保存中...' : '保存凭据'}
              </button>
            </div>
          </form>

          {hwZones !== null && (
            <div className="card space-y-3 p-4 sm:p-5">
              <div className="flex items-center justify-between">
                <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
                  已获取的公网 Zone 列表（{hwZones.length}）
                </h3>
              </div>
              {hwZones.length === 0 ? (
                <p className="text-xs text-slate-500">当前账号下暂无公网域名 Zone。</p>
              ) : (
                <div className="overflow-x-auto">
                  <table className="min-w-full divide-y divide-slate-200 text-left text-xs dark:divide-slate-800">
                    <thead className="text-slate-500">
                      <tr>
                        <th className="py-2 pr-4 font-medium">域名</th>
                        <th className="py-2 pr-4 font-medium">Zone ID</th>
                        <th className="py-2 pr-4 font-medium">状态</th>
                        <th className="py-2 pr-4 font-medium">默认 TTL</th>
                        <th className="py-2 font-medium">记录数</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70">
                      {hwZones.map((z) => (
                        <tr key={z.id}>
                          <td className="py-2 pr-4 font-semibold text-slate-900 dark:text-white">{z.name}</td>
                          <td className="py-2 pr-4 font-mono text-[11px] text-slate-500">{z.id}</td>
                          <td className="py-2 pr-4">{z.status}</td>
                          <td className="py-2 pr-4 font-mono">{z.ttl}s</td>
                          <td className="py-2 font-mono">{z.record_num}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          )}
        </div>
      ) : loading && !form ? (
        <p className="py-10 text-center text-sm text-slate-500">正在加载系统设置...</p>
      ) : !form ? (
        <div className="card p-6 text-center text-sm text-rose-600">
          无法加载系统设置。{' '}
          <button type="button" onClick={() => void load()} className="underline">
            重试
          </button>
        </div>
      ) : (
        <form onSubmit={handleSubmit} className="space-y-6">
          {/* Public Dashboard & Branding */}
          <div className="card space-y-4 p-4 sm:p-5">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
              公开状态页配置
            </h2>
            <p className="text-xs text-slate-600 dark:text-slate-300">站点标题、公告、节点名称和地区标签对访客公开，请勿填写地址、密码或私人备注。更换令牌并保存后，原管理员订阅地址会失效。</p>
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <div>
                <label htmlFor="settings-site_title" className="mb-1 block text-xs font-medium">站点标题</label>
                <input id="settings-site_title"
                  type="text"
                  className="input-field"
                  value={form.site_title}
                  onChange={(e) => setForm({ ...form, site_title: e.target.value })}
                />
              </div>
              <div>
                <label htmlFor="settings-admin_sub_token" className="mb-1 block text-xs font-medium">更换管理员订阅令牌</label>
                <div className="flex flex-col gap-2 sm:flex-row">
                  <input id="settings-admin_sub_token"
                    type="text"
                    className="input-field font-mono text-xs"
                    value={form.admin_sub_token ?? ''}
                    placeholder={`${form.admin_sub_token_masked || '已配置'} · 留空保留原令牌`}
                    onChange={(e) => setForm({ ...form, admin_sub_token: e.target.value })}
                  />
                  <button
                    type="button"
                    onClick={() => setConfirmState('regen_admin_token')}
                    className="btn-secondary shrink-0 px-3 text-xs"
                    title="随机生成新 Token"
                  >
                    <Sparkles className="h-3.5 w-3.5" />
                    随机生成
                  </button>
                </div>
              </div>
            </div>

            <div>
              <label htmlFor="settings-announcement" className="mb-1 block text-xs font-medium">公开公告栏</label>
              <textarea id="settings-announcement"
                rows={3}
                className="input-field"
                value={form.announcement}
                onChange={(e) => setForm({ ...form, announcement: e.target.value })}
                placeholder="可选：显示在公开状态页顶部的公告内容"
              />
            </div>

            <label className="flex items-center gap-2 text-sm font-medium">
              <input
                type="checkbox"
                checked={form.percentage_only}
                onChange={(e) => setForm({ ...form, percentage_only: e.target.checked })}
                className="h-4 w-4 rounded border-slate-300 text-indigo-600"
              />
              仅百分比隐私模式（在公开状态页隐藏具体 GiB/TiB 流量数值）
            </label>
          </div>

          {/* Alerts & Monitoring */}
          <div className="card space-y-4 p-5">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
              监控与告警阈值
            </h2>
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
              <div>
                <label htmlFor="settings-alert_cooldown_minutes" className="mb-1 block text-xs font-medium">告警冷却间隔（分钟，≥ 0）</label>
                <NumericInput id="settings-alert_cooldown_minutes"
                  min={0}
                  className="input-field"
                  value={form.alert_cooldown_minutes}
                  onChange={(v) => setForm({ ...form, alert_cooldown_minutes: v })}
                  required
                />
              </div>
              <div>
                <label htmlFor="settings-warning_threshold_percent" className="mb-1 block text-xs font-medium">
                  流量预警阈值（%，0–100）
                </label>
                <NumericInput id="settings-warning_threshold_percent"
                  min={0}
                  max={100}
                  className="input-field"
                  value={form.warning_threshold_percent}
                  onChange={(v) => setForm({ ...form, warning_threshold_percent: v })}
                  required
                />
              </div>
              <div>
                <label htmlFor="settings-offline_timeout_seconds" className="mb-1 block text-xs font-medium">
                  节点离线判定超时（秒，≥ 1）
                </label>
                <NumericInput aria-describedby="settings-offline_timeout_seconds-hint" id="settings-offline_timeout_seconds"
                  min={1}
                  className="input-field"
                  value={form.offline_timeout_seconds}
                  onChange={(v) => setForm({ ...form, offline_timeout_seconds: v })}
                  required
                />
                <p id="settings-offline_timeout_seconds-hint" className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">
                  心跳超时后标记离线；持续离线超过 10 分钟后推送告警
                </p>
              </div>
            </div>

            <fieldset className="space-y-2">
              <legend className="text-sm font-semibold">持续高负载</legend>
              <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
                {([
                  ['cpu_alert_percent', 'CPU 阈值（%）', 0, 100],
                  ['cpu_alert_seconds', 'CPU 持续（秒）', 10, 86400],
                  ['memory_alert_percent', '内存阈值（%）', 0, 100],
                  ['memory_alert_seconds', '内存持续（秒）', 10, 86400],
                ] as const).map(([key, label, min, max]) => (
                  <label key={key} className="text-xs font-medium">
                    {label}
                    <NumericInput min={min} max={max} required className="input-field mt-1"
                      value={form[key]} onChange={v => setForm({...form, [key]: v})} aria-describedby="resource-help"/>
                  </label>
                ))}
              </div>
              <p id="resource-help" className="text-xs text-slate-600 dark:text-slate-300">
                阈值 0 表示关闭。在线样本连续达标 10–86400 秒后触发。使用率降至阈值以下 5 个百分点（最低 0%）并保持 30 秒或更短的设定时长后通知恢复。请在通知通道订阅高负载事件。
              </p>
            </fieldset>

            <div className="flex flex-col gap-2.5 pt-1">
              <label className="flex items-center gap-2 text-sm">
                <input
                  type="checkbox"
                  checked={form.alert_user_expired}
                  onChange={(e) => setForm({ ...form, alert_user_expired: e.target.checked })}
                  className="h-4 w-4 rounded border-slate-300 text-indigo-600"
                />
                用户账号到期时发送告警通知
              </label>
              <label className="flex items-center gap-2 text-sm">
                <input
                  type="checkbox"
                  checked={form.alert_user_quota_exhausted}
                  onChange={(e) =>
                    setForm({ ...form, alert_user_quota_exhausted: e.target.checked })
                  }
                  className="h-4 w-4 rounded border-slate-300 text-indigo-600"
                />
                用户流量配额耗尽时发送告警通知
              </label>
            </div>
          </div>

          {/* Default DNS Settings */}
          <div className="card space-y-4 p-4 sm:p-5">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
              默认节点 DNS 分流器配置
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              修改以下默认值后，将自动触发所有在线节点同步最新配置。
            </p>
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <div>
                <label htmlFor="settings-default_upstream_dns" className="mb-1 block text-xs font-medium">默认上游 DNS</label>
                <input id="settings-default_upstream_dns"
                  type="text"
                  className="input-field font-mono text-xs"
                  value={form.default_upstream_dns}
                  onChange={(e) => setForm({ ...form, default_upstream_dns: e.target.value })}
                  placeholder="1.1.1.1:53"
                  required
                />
              </div>
              <div>
                <label htmlFor="settings-default_local_dns_port" className="mb-1 block text-xs font-medium">
                  默认本地 DNS 回环监听端口（1–65535）
                </label>
                <NumericInput aria-describedby="settings-default_local_dns_port-hint" id="settings-default_local_dns_port"
                  min={1}
                  max={65535}
                  className="input-field"
                  value={form.default_local_dns_port}
                  onChange={(v) => setForm({ ...form, default_local_dns_port: v })}
                  required
                />
                <p id="settings-default_local_dns_port-hint" className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">
                  默认 15353。SS2022 可使用任意端口；若需 Snell 也走本地解锁分流器，需设为{' '}
                  <code>53</code>（并确保宿主机 53 端口未被占用）。
                </p>
              </div>
            </div>
          </div>

          {/* Docker Image & Traffic Log Retention */}
          <div className="card space-y-4 p-4 sm:p-5">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
              Docker 镜像、内核下载加速与日志存储
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              配置节点管理页“安装命令”生成的默认节点端 Docker 镜像（管理端镜像为{' '}
              <code className="font-mono">saitomikuya/shadoworbit:latest</code>）、内核更新加速代理，以及流量明细日志保存上限。
            </p>
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <div>
                <label htmlFor="settings-agent_docker_image" className="mb-1 block text-xs font-medium">节点端 Docker 镜像</label>
                <input aria-describedby="settings-agent_docker_image-hint" id="settings-agent_docker_image"
                  type="text"
                  className="input-field font-mono text-xs"
                  value={form.agent_docker_image}
                  onChange={(e) => setForm({ ...form, agent_docker_image: e.target.value })}
                  placeholder="saitomikuya/shadoworbit-agent:latest"
                  required
                />
                <p id="settings-agent_docker_image-hint" className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">
                  默认：<code>saitomikuya/shadoworbit-agent:latest</code>
                </p>
              </div>
              <div>
                <label htmlFor="settings-traffic_log_max_entries" className="mb-1 block text-xs font-medium">
                  流量日志保存上限（条，100–1,000,000）
                </label>
                <NumericInput aria-describedby="settings-traffic_log_max_entries-hint" id="settings-traffic_log_max_entries"
                  min={100}
                  max={1000000}
                  className="input-field font-mono"
                  value={form.traffic_log_max_entries}
                  onChange={(v) => setForm({ ...form, traffic_log_max_entries: v })}
                  required
                />
                <p id="settings-traffic_log_max_entries-hint" className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">
                  按分钟粒度记录节点用户流量消耗，超出上限时自动删除最早记录（默认 10000 条）。
                </p>
              </div>
              <div className="sm:col-span-2">
                <label htmlFor="settings-github_proxy" className="mb-1 block text-xs font-medium">
                  GitHub 内核下载加速前缀（可选）
                </label>
                <input aria-describedby="settings-github_proxy-hint" id="settings-github_proxy"
                  type="text"
                  className="input-field font-mono text-xs"
                  value={form.github_proxy || ''}
                  onChange={(e) => setForm({ ...form, github_proxy: e.target.value })}
                  placeholder="例如：https://ghfast.top/ （留空则直接连接 GitHub）"
                />
                <p id="settings-github_proxy-hint" className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">
                  节点进行内核 OTA 更新时优先使用该前缀加速下载 GitHub Release，若加速下载或校验失败将自动回退直连并重试。
                </p>
              </div>
            </div>
          </div>

          <div className="flex justify-end">
            <button type="submit" disabled={saving} className="btn-primary w-full sm:w-auto px-6">
              <Save className="h-4 w-4" />
              {saving ? '保存中...' : '保存设置'}
            </button>
          </div>
        </form>
      )}

      <ConfirmDialog
        open={Boolean(confirmState)}
        onClose={() => setConfirmState(null)}
        onConfirm={async () => {
          if (confirmState === 'clear_sk') {
            setConfirmBusy(true);
            try {
              const updated = await api.updateSettings({ clear_huaweicloud_dns_sk: true });
              setForm(updated);
              setHwSK('');
              toast.success('已清除 Secret Key');
              setConfirmState(null);
            } catch (err) {
              toast.error(err instanceof ApiError ? err.message : '清除失败');
            } finally {
              setConfirmBusy(false);
            }
          } else if (confirmState === 'regen_admin_token' && form) {
            setForm({ ...form, admin_sub_token: `adm_${randomHex(16)}` });
            toast.info('已生成新的管理员订阅 Token，点击页面底部“保存设置”后生效');
            setConfirmState(null);
          }
        }}
        busy={confirmBusy}
        danger={confirmState === 'clear_sk'}
        title={
          confirmState === 'clear_sk'
            ? '确认清除华为云 Secret Key'
            : '确认重新生成管理员订阅 Token'
        }
        description={
          confirmState === 'clear_sk'
            ? '清除后，负载均衡分组将无法继续自动修改华为云 DNS 解析记录，直到重新配置 SK。'
            : '生成新 Token 并保存后，原管理员 Surge 订阅链接将立即失效，需在客户端重新导入新订阅地址。'
        }
        confirmText={confirmState === 'clear_sk' ? '确认清除' : '确认生成'}
      />
    </div>
  );
}

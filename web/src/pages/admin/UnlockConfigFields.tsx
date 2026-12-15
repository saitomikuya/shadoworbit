import { NumericInput } from '../../components/NumericInput';
import type { DNSRuleGroup, Socks5UnlockConfig, UnlockMode } from '../../types/api';
import { parseSocks5Url } from '../../utils/socks5';

interface UnlockConfigFieldsProps {
  idPrefix: string;
  enabled: boolean;
  mode: UnlockMode;
  server: string;
  socks5: Socks5UnlockConfig;
  ruleGroupId: number | null;
  extraRulesText: string;
  dnsGroups: DNSRuleGroup[];
  isCluster?: boolean;
  onEnabledChange: (v: boolean) => void;
  onModeChange: (v: UnlockMode) => void;
  onServerChange: (v: string) => void;
  onSocks5Change: (v: Socks5UnlockConfig) => void;
  onRuleGroupChange: (v: number | null) => void;
  onExtraRulesChange: (v: string) => void;
}

export function UnlockConfigFields({
  idPrefix,
  enabled,
  mode,
  server,
  socks5,
  ruleGroupId,
  extraRulesText,
  dnsGroups,
  isCluster = false,
  onEnabledChange,
  onModeChange,
  onServerChange,
  onSocks5Change,
  onRuleGroupChange,
  onExtraRulesChange,
}: UnlockConfigFieldsProps) {
  const handleSocks5ServerChange = (raw: string) => {
    const parsed = parseSocks5Url(raw);
    if (parsed) {
      onSocks5Change(parsed);
      return;
    }
    onSocks5Change({ ...socks5, server: raw });
  };

  return (
    <div className="space-y-4">
      <label className="flex items-center gap-2 text-sm font-medium">
        <input
          type="checkbox"
          checked={enabled}
          onChange={(e) => onEnabledChange(e.target.checked)}
          className="h-4 w-4 rounded border-slate-300 text-indigo-600"
        />
        {isCluster
          ? '启用流媒体解锁分流（自动同步至组内所有成员）'
          : '启用流媒体解锁分流'}
      </label>

      <div>
        <span className="mb-1.5 block text-xs font-medium text-slate-700 dark:text-slate-300">
          解锁分流模式（二选一，共用下方规则组与额外规则）
        </span>
        <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
          <button
            type="button"
            onClick={() => onModeChange('dns')}
            className={`rounded-lg border px-3 py-2 text-left text-xs transition-colors ${
              mode === 'dns'
                ? 'border-indigo-600 bg-indigo-50/80 text-indigo-900 dark:border-indigo-400 dark:bg-indigo-950/50 dark:text-indigo-100'
                : 'border-slate-200 bg-white text-slate-600 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-900/50 dark:text-slate-300 dark:hover:bg-slate-800'
            }`}
          >
            <div className="font-semibold">DNS 解锁</div>
            <div className="mt-0.5 text-[11px] opacity-80">
              命中域名转发至指定解锁 DNS（如 haproxy_docker）
            </div>
          </button>
          <button
            type="button"
            onClick={() => onModeChange('socks5')}
            className={`rounded-lg border px-3 py-2 text-left text-xs transition-colors ${
              mode === 'socks5'
                ? 'border-indigo-600 bg-indigo-50/80 text-indigo-900 dark:border-indigo-400 dark:bg-indigo-950/50 dark:text-indigo-100'
                : 'border-slate-200 bg-white text-slate-600 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-900/50 dark:text-slate-300 dark:hover:bg-slate-800'
            }`}
          >
            <div className="font-semibold">SOCKS5 代理分流</div>
            <div className="mt-0.5 text-[11px] opacity-80">
              命中域名自动通过外部 SOCKS5 代理出站（支持 TCP / UDP）
            </div>
          </button>
        </div>
      </div>

      {enabled && mode === 'dns' && (
        <div className="rounded-lg border border-amber-200 bg-amber-50/70 px-3 py-2 text-xs text-amber-900 dark:border-amber-900/60 dark:bg-amber-950/30 dark:text-amber-200">
          提示：SS2022（sing-box）支持任意本地监听端口；Snell 内核仅支持标准{' '}
          <code className="font-mono">53</code> 端口（写入{' '}
          <code className="font-mono">dns = 127.0.0.1</code>）。如需 Snell 也走解锁分流，请确认宿主机{' '}
          53 端口未被占用，并在系统设置中将“默认本地 DNS 回环监听端口”设为{' '}
          <code className="font-mono">53</code>。
        </div>
      )}

      {enabled && mode === 'socks5' && (
        <div className="rounded-lg border border-sky-200 bg-sky-50/70 px-3 py-2 text-xs text-sky-900 dark:border-sky-900/60 dark:bg-sky-950/30 dark:text-sky-200">
          提示：SS2022（sing-box）原生通过 <code className="font-mono">socks</code> 出站将命中域名（含 TCP/UDP）自动分流至 SOCKS5 代理；
          Snell 通道在宿主机 <code className="font-mono">127.0.0.1:53</code> 与{' '}
          <code className="font-mono">127.0.0.1:80/443</code> 空闲时，Agent 会自动按需绑定本地 53 端口并启用内置 SNI/HTTP 转发器分流 HTTP/HTTPS 流量（无需修改全局本地 DNS 端口）。
        </div>
      )}

      {mode === 'dns' ? (
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
          <div>
            <label htmlFor={`${idPrefix}-dns_unlock_server`} className="mb-1 block text-xs font-medium">
              解锁上游 DNS 服务器
            </label>
            <input
              id={`${idPrefix}-dns_unlock_server`}
              type="text"
              className="input-field font-mono text-xs"
              value={server}
              onChange={(e) => onServerChange(e.target.value)}
              placeholder="例如：1.2.3.4:53 或 1.2.3.4:5353"
            />
          </div>
          <div>
            <label htmlFor={`${idPrefix}-dns_rule_group_id`} className="mb-1 block text-xs font-medium">
              绑定解锁规则组
            </label>
            <select
              id={`${idPrefix}-dns_rule_group_id`}
              className="input-field"
              value={ruleGroupId === null ? '' : String(ruleGroupId)}
              onChange={(e) =>
                onRuleGroupChange(e.target.value === '' ? null : Number(e.target.value))
              }
            >
              <option value="">（不绑定规则组）</option>
              {dnsGroups.map((g) => (
                <option key={g.id} value={g.id}>
                  {g.name}（{g.rules.length} 条规则）
                </option>
              ))}
            </select>
          </div>
        </div>
      ) : (
        <div className="space-y-4">
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <div>
              <label htmlFor={`${idPrefix}-socks5_server`} className="mb-1 block text-xs font-medium">
                SOCKS5 服务器地址 *
              </label>
              <input
                id={`${idPrefix}-socks5_server`}
                type="text"
                className="input-field font-mono text-xs"
                value={socks5.server}
                onChange={(e) => handleSocks5ServerChange(e.target.value)}
                placeholder="IP / 域名，或粘贴 socks5://user:pass@host:port"
              />
            </div>
            <div>
              <label htmlFor={`${idPrefix}-socks5_port`} className="mb-1 block text-xs font-medium">
                SOCKS5 端口 *
              </label>
              <NumericInput
                id={`${idPrefix}-socks5_port`}
                min={1}
                max={65535}
                className="input-field font-mono text-xs"
                value={socks5.port}
                onChange={(v) => onSocks5Change({ ...socks5, port: v })}
              />
            </div>
            <div>
              <label htmlFor={`${idPrefix}-socks5_username`} className="mb-1 block text-xs font-medium">
                用户名（可选）
              </label>
              <input
                id={`${idPrefix}-socks5_username`}
                type="text"
                autoComplete="off"
                className="input-field font-mono text-xs"
                value={socks5.username || ''}
                onChange={(e) => onSocks5Change({ ...socks5, username: e.target.value })}
                placeholder="无认证可留空"
              />
            </div>
            <div>
              <label htmlFor={`${idPrefix}-socks5_password`} className="mb-1 block text-xs font-medium">
                密码（可选）
              </label>
              <input
                id={`${idPrefix}-socks5_password`}
                type="password"
                autoComplete="new-password"
                className="input-field font-mono text-xs"
                value={socks5.password || ''}
                onChange={(e) => onSocks5Change({ ...socks5, password: e.target.value })}
                placeholder="无认证可留空"
              />
            </div>
          </div>

          <div>
            <label htmlFor={`${idPrefix}-dns_rule_group_id`} className="mb-1 block text-xs font-medium">
              绑定解锁规则组
            </label>
            <select
              id={`${idPrefix}-dns_rule_group_id`}
              className="input-field"
              value={ruleGroupId === null ? '' : String(ruleGroupId)}
              onChange={(e) =>
                onRuleGroupChange(e.target.value === '' ? null : Number(e.target.value))
              }
            >
              <option value="">（不绑定规则组）</option>
              {dnsGroups.map((g) => (
                <option key={g.id} value={g.id}>
                  {g.name}（{g.rules.length} 条规则）
                </option>
              ))}
            </select>
          </div>
        </div>
      )}

      <div>
        <label htmlFor={`${idPrefix}-extra_rules`} className="mb-1 block text-xs font-medium">
          {isCluster ? '集群共享额外解锁规则（每行一条）' : '节点专属额外解锁规则（每行一条）'}
        </label>
        <textarea
          aria-describedby={`${idPrefix}-extra_rules-hint`}
          id={`${idPrefix}-extra_rules`}
          rows={5}
          className="input-field font-mono text-xs"
          value={extraRulesText}
          onChange={(e) => onExtraRulesChange(e.target.value)}
          placeholder={'netflix.com\n^nflxvideo.net\n*.disneyplus.com'}
        />
        <p id={`${idPrefix}-extra_rules-hint`} className="mt-1 text-[11px] text-slate-500">
          支持 <code>abc.com</code>（含主域与子域）、<code>^abc.com</code>（仅精确主域）、{' '}
          <code>*.abc.com</code>（仅子域）。
        </p>
      </div>
    </div>
  );
}

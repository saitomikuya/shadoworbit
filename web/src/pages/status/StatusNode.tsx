import { memo, useId, useState } from 'react';
import { Clock, AlertCircle, CheckCircle2, ChevronDown, CirclePause, MapPin, PlugZap, Wrench } from 'lucide-react';
import type { PublicNodeView } from '../../types/api';
import { formatBytes, formatDateTimeMinute, formatSpeed, formatUptime } from '../../utils/format';
import { channelHealth, healthLabels, type Health } from '../../utils/health';

const icons = {pending: Clock, online: CheckCircle2, degraded: AlertCircle, offline: PlugZap, maintenance: Wrench, paused: CirclePause, disabled: CirclePause};

export function HealthTag({state}: {state: Health}) {
  const Icon = icons[state];
  return (
    <span className={'so-state so-' + state}>
      <Icon size={14} aria-hidden />{healthLabels[state]}
    </span>
  );
}

type Props = { node: PublicNodeView; health: Health; privateMode: boolean };

function Usage({node, privateMode}: Omit<Props, 'health'>) {
  const percent = Math.min(100, Math.max(0, node.traffic_percent));
  const isThreshold = node.limit_type === 'threshold';
  const limited = isThreshold || node.limit_type === 'limit';
  const label = limited ? (isThreshold ? '保护阈值已用' : '周期已用') :
    node.limit_type === 'unlimited' ? '不限额' : '暂无额度数据';
  return (
    <span className="so-usage">
      <span className="so-usage-label">
        <span>{label}{limited && <b> {Number(percent.toFixed(2))}%</b>}</span>
        {!privateMode && <span>{formatBytes(node.traffic_used_bytes)}
          {node.limit_type === 'limit' && ' / ' + formatBytes(node.traffic_limit_bytes)}
        </span>}
      </span>
      {limited && (
        <span aria-hidden className="so-track">
          <span className={percent >= 90 ? 'so-critical' : percent >= 75 ? 'so-high' : ''} style={{width: percent + '%'}}/>
        </span>
      )}
    </span>
  );
}

function nodeDetails({node: n, privateMode, health}: Props) {
  const online = n.status === 'online' && n.metrics_ready !== false;
  const metrics = [
    ['通道 A', channelHealth(n.core_a_enabled, n.core_a_healthy, online)],
    ['通道 B', channelHealth(n.core_b_enabled, n.core_b_healthy, online)],
    ['下行', online ? formatSpeed(n.rx_bps) : '—'],
    ['上行', online ? formatSpeed(n.tx_bps) : '—'],
    ['CPU', online && n.uptime_seconds > 0 ? n.cpu_percent.toFixed(1) + '%' : '—'],
    ['内存', online && n.mem_total_bytes > 0 ? formatBytes(n.mem_used_bytes) + ' / ' + formatBytes(n.mem_total_bytes) : '—'],
    ['运行时长', online && n.uptime_seconds > 0 ? formatUptime(n.uptime_seconds) : '—'],
    ['周期重置', n.billing_reset_day ? '每月 ' + n.billing_reset_day + ' 日' : '不自动重置'],
  ];
  if (!privateMode) metrics.push(['累计下行', formatBytes(n.total_rx_bytes)], ['累计上行', formatBytes(n.total_tx_bytes)]);
  return (
    <div className="so-details">
      {health === 'maintenance' && <p>维护至 {formatDateTimeMinute(n.maintenance_until)} · {n.status === 'online' ? '已连接' : '离线'}</p>}
      {health === 'paused' && <p>{n.paused_reason && n.paused_reason !== 'traffic threshold reached' ?
        n.paused_reason : '已达到流量保护阈值'}</p>}
      {health === 'pending' && <p>节点已连接，正在等待首次指标上报。</p>}
      {health === 'offline' && <p>节点已离线，暂无实时指标。</p>}
      <dl>{metrics.map(([label, value]) => <div key={label}><dt>{label}</dt><dd>{value}</dd></div>)}</dl>
    </div>
  );
}

export const StatusNode = memo(function StatusNode(props: Props & {table: boolean}) {
  const {node: n, privateMode, health, table} = props;
  const [expanded, setExpanded] = useState(false);
  const id = useId();
  const toggle = {
    'aria-expanded': expanded, 'aria-controls': id,
    onClick: () => setExpanded(v => !v),
  };
  const region = n.region_tag?.trim() || '未分地区';
  const chevron = <ChevronDown size={18} className="so-chevron" aria-hidden />;
  const note = health === 'maintenance' && n.maintenance_reason;
  const details = <div hidden={!expanded} id={id}>{expanded && nodeDetails(props)}</div>;
  const online = n.status === 'online' && n.metrics_ready !== false;
  if (table) return (
    <tbody>
      <tr>
        <th scope="row">
          <button type="button" {...toggle}>{chevron}<span>{n.name}</span></button>
          {note && <span className="so-note">{note}</span>}
        </th>
        <td>{region}</td>
        <td><HealthTag state={health}/></td>
        <td>{online ? formatSpeed(n.rx_bps) : '—'}</td>
        <td>{online ? formatSpeed(n.tx_bps) : '—'}</td>
        <td><Usage node={n} privateMode={privateMode}/></td>
      </tr>
      <tr hidden={!expanded}><td colSpan={6}>{details}</td></tr>
    </tbody>
  );
  return (
    <article className="so-panel so-node">
      <button type="button" {...toggle}>
        <span className="so-node-title">
          <strong>{n.name}</strong>
          <HealthTag state={health}/>{chevron}
        </span>
        <span className="so-location"><MapPin size={13} aria-hidden/>{region}
          {note && <span className="so-note"> · {note}</span>}
        </span>
        <Usage node={n} privateMode={privateMode}/>
      </button>
      {details}
    </article>
  );
});


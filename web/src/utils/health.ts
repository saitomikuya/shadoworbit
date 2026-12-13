import type { NodeDTO, Overview, PublicNodeView } from '../types/api';

export const healthLabels = {
  pending: '待上报', online: '在线', degraded: '部分异常', offline: '离线', paused: '流量保护',
  maintenance: '维护中', disabled: '已停用',
};
export type Health = keyof typeof healthLabels;

type HealthSource = PublicNodeView | NodeDTO | Overview['nodes'][number];

export function isIssue(state: Health) {
  return state === 'degraded' || state === 'offline' || state === 'paused';
}

export function nodeHealth(n: HealthSource, now = Date.now()): Health {
  if ('enabled' in n && !n.enabled) return 'disabled';
  if (n.status === 'traffic_paused') return 'paused';
  const until = 'maintenance_until' in n ? n.maintenance_until : ('maintenance' in n ? n.maintenance?.until : null);
  if (until && Date.parse(until) > now) return 'maintenance';
  if (n.status !== 'online') return 'offline';
  if (n.metrics_ready === false) return 'pending';
  const a = 'core_a_enabled' in n ? n.core_a_enabled : 'snell_enabled' in n ? n.snell_enabled : n.snell_config.enabled;
  const b = 'core_b_enabled' in n ? n.core_b_enabled : 'ss_enabled' in n ? n.ss_enabled : n.ss_config.enabled;
  return (a && !n.core_a_healthy) || (b && !n.core_b_healthy) ? 'degraded' : 'online';
}

export function channelHealth(enabled: boolean, healthy: boolean, connected: boolean) {
  if (!enabled) return '未启用';
  if (!connected) return '暂无数据';
  return healthy ? '正常' : '异常';
}


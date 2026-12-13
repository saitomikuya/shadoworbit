import type { DNSStatusFields } from '../../types/api';
import { formatDateTime } from '../../utils/format';

const triggers: Record<string,string> = {
  traffic:'流量变化', node_state:'节点状态变化', configuration:'配置变更', startup:'启动核对', sweep:'定时核对',
  node_create:'新增节点', node_update:'更新节点', group_create:'新增分组', group_update:'更新分组',
  node_event:'成员变化', node_deleted:'删除成员', manual_sync:'手动同步', manual_pin:'切换指定成员', changed:'目标变化',
};

export function DNSStatus({item: {dns_progress: progress, previous_dns: previous}}: {item: DNSStatusFields}) {
  const trigger = progress?.last_check_trigger;
  return (
    <div className="space-y-1 break-words text-xs text-slate-600 empty:hidden dark:text-slate-300">
      {trigger && <div>最近核对原因 · {triggers[trigger] || trigger}</div>}
      {progress && progress.state !== 'idle' && <div role="status" className="text-amber-800 dark:text-amber-300">
        {{queued:'等待核对', running:'正在核对', retrying:'核对失败'}[progress.state]}
        {progress.next_retry && ' · 下次重试 ' + formatDateTime(progress.next_retry)}
      </div>}
      {!!previous?.length && <details>
        <summary className="cursor-pointer py-2 text-indigo-700 dark:text-indigo-300">旧解析记录（{previous.length}）</summary>
        <p>以下是变更前的绑定，仅供核对。请确认当前使用情况后在云端处理。</p>
        <ul className="space-y-2 pt-2">
          {previous.map((v,i) => <li key={i}>
            <div className="break-all font-mono">{v.domain} · {v.kind === 'dual' ? 'A + AAAA' : v.kind.toUpperCase()} {v.addresses}</div>
            <div>{v.zone} · {formatDateTime(v.changed_at)}</div>
          </li>)}
        </ul>
      </details>}
    </div>
  );
}

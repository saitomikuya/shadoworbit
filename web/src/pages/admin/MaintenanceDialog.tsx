import { useState, type FormEvent } from 'react';
import { Modal } from '../../components/Modal';
import { useToast } from '../../contexts/ToastContext';
import { api, ApiError } from '../../api/client';
import { localDateTimeToRFC3339, toLocalDateTimeOffset, toLocalDateTimeInput } from '../../utils/format';
import type { NodeDTO } from '../../types/api';

type Props = { node: NodeDTO; close: () => void; refresh: () => Promise<void> };

export function MaintenanceDialog({node, close, refresh}: Props) {
  const active = node.maintenance && Date.parse(node.maintenance.until) > Date.now() ? node.maintenance : undefined;
  const [until, setUntil] = useState(active ? toLocalDateTimeInput(active.until) : toLocalDateTimeOffset(3600_000));
  const [reason, setReason] = useState(active?.reason || '');
  const [mute, setMute] = useState(!!active?.mute_alerts);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const toast = useToast();
  const save = async (clear: boolean) => {
    if (busy) return;
    const date = localDateTimeToRFC3339(until);
    if (!clear && (!date || Date.parse(date) <= Date.now())) {
      setError('请选择晚于当前时间的维护截止时间');
      return;
    }
    setBusy(true);
    try {
      await api.setMaintenance(node.id, clear ? {clear: true} : {until: date!, reason: reason.trim(), mute_alerts: mute});
      toast.success(clear ? '已结束维护' : '已设置维护时段');
      close();
      await refresh();
    } catch (e) {
      setError(e instanceof ApiError ? e.message : '维护设置未保存，请重试');
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal open title={'维护设置 · ' + node.name} busy={busy} onClose={close} maxWidthClass="max-w-md"
      subtitle="仅标记维护时段，服务、订阅授权和流量保护仍按现有配置运行。"
      footer={<>
        {active && <button type="button" className="btn-secondary mr-auto" disabled={busy} onClick={() => void save(true)}>结束维护</button>}
        <button type="button" data-modal-dismiss className="btn-secondary" disabled={busy}>取消</button>
        <button type="submit" form="node-maintenance" className="btn-primary" disabled={busy}>{busy ? '保存中…' : '保存维护'}</button>
      </>}>
      <form id="node-maintenance" className="space-y-4 text-sm" onSubmit={(e: FormEvent) => {e.preventDefault(); void save(false);}}>
        <label className="block">截止时间（本地时间）
          <input type="datetime-local" required className="input-field mt-1" value={until} onChange={e => {setUntil(e.target.value); setError('');}}/>
        </label>
        <label className="block">公开原因（可选）
          <input type="text" className="input-field mt-1" maxLength={80} aria-describedby="reason-hint"
            value={reason} onChange={e => setReason(e.target.value)}/>
        </label>
        <p id="reason-hint" className="text-xs text-amber-800 dark:text-amber-300">原因会显示在公开页，请勿填写 IP、密码等私密信息。</p>
        <label className="flex items-center gap-2">
          <input type="checkbox" checked={mute} onChange={e => setMute(e.target.checked)}/>
          维护期间暂停上下线、进程崩溃和高负载告警
        </label>
        {error && <p role="alert" className="text-rose-700 dark:text-rose-300">{error}</p>}
      </form>
    </Modal>
  );
}

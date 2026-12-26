import { useEffect, useState } from 'react';
import { api } from '../../api/client';
import type { UserDTO } from '../../types/api';

export type GrantMode = 'all' | 'selected' | 'none';

function useGrantUsers() {
  const [users, setUsers] = useState<UserDTO[] | null>();
  useEffect(() => {
    const controller = new AbortController();
    api.listUsers(controller.signal).then(data => {
      if (!controller.signal.aborted) setUsers(data);
    }).catch(() => { if (!controller.signal.aborted) setUsers(null); });
    return () => controller.abort();
  }, []);
  return users;
}

export function NodeGrants({ mode, ids, onMode, onIds }: {
  mode: GrantMode;
  ids: number[];
  onMode: (mode: GrantMode) => void;
  onIds: (ids: number[]) => void;
}) {
  const users = useGrantUsers();
  return (
    <fieldset className="space-y-2 rounded-lg border border-slate-200 px-3 pb-3 dark:border-slate-700">
      <legend className="px-1 text-sm font-semibold">SS2022 用户授权</legend>
      <div className="flex flex-wrap gap-x-4">
        {([['all', '全部现有用户'], ['selected', '指定用户'], ['none', '暂不授权']] as const).map(([key, label]) => (
          <label key={key} className="inline-flex min-h-10 cursor-pointer items-center gap-1.5 text-sm">
            <input type="radio" name="grant-mode" checked={mode === key} onChange={() => onMode(key)} />{label}
          </label>
        ))}
      </div>
      {mode === 'selected' && (
        <div className="grid max-h-40 grid-cols-1 gap-x-2 overflow-y-auto sm:grid-cols-2">
          {users === undefined ? (
            <p className="col-span-full py-2 text-xs text-slate-500 dark:text-slate-400">正在加载用户列表…</p>
          ) : users === null ? (
            <p className="col-span-full py-2 text-xs text-rose-600 dark:text-rose-300">用户列表加载失败</p>
          ) : users.length === 0 ? (
            <p className="col-span-full py-2 text-xs text-slate-500 dark:text-slate-400">暂无可选用户</p>
          ) : (
            users.map(user => (
              <label key={user.id} className="flex min-h-10 cursor-pointer items-center gap-2 text-sm">
                <input type="checkbox" checked={ids.includes(user.id)}
                  onChange={e => onIds(e.target.checked ? [...ids, user.id] : ids.filter(id => id !== user.id))} />
                <span className="truncate">{user.username}{user.enabled ? '' : ' · 已停用'}</span>
              </label>
            ))
          )}
        </div>
      )}
      <p aria-live="polite" className="text-xs text-slate-600 dark:text-slate-300">
        {users ? `将授权 ${mode === 'none' ? 0 : mode === 'all' ? users.length : ids.length} / ${users.length} 人`
          : users === null ? '无法读取人数，请核对授权选项' : '正在统计用户'}
        。停用、过期或配额已用尽的用户仍受限制。
      </p>
    </fieldset>
  );
}

export function GroupGrants({ members }: { members: number[] }) {
  const users = useGrantUsers();
  const affected = users?.filter(u => u.node_ids.some(id => members.includes(id)));
  const expanded = affected?.filter(u => members.some(id => !u.node_ids.includes(id)));
  return (
    <p className="text-xs" role="status">
      {affected && expanded
        ? `各成员将共享 ${affected.length} 人的授权，其中 ${expanded.length} 人的访问范围会扩大。已停用账号保持停用。`
        : users === null ? '授权预览不可用，保存会合并所有成员授权。' : '正在核对成员授权…'}
    </p>
  );
}

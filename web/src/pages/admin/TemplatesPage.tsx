import React, { useCallback, useEffect, useRef, useState } from 'react';
import { Edit3, FileCode2, Plus, RefreshCw, Star, Trash2 } from 'lucide-react';
import { api, ApiError } from '../../api/client';
import type { SubTemplate, TemplateClientType } from '../../types/api';
import { useToast } from '../../contexts/ToastContext';
import { Modal } from '../../components/Modal';
import { ConfirmDialog } from '../../components/ConfirmDialog';
import { formatDateTime } from '../../utils/format';

const PLACEHOLDERS_BY_TYPE: Record<TemplateClientType, { token: string; desc: string }[]> = {
  surge_admin: [
    { token: '{{MANAGED_CONFIG_HEADER}}', desc: 'Surge 托管头（自动更新地址）' },
    { token: '{{PROXIES}}', desc: 'Snell 节点配置行列表' },
    { token: '{{PROXY_NAMES}}', desc: '逗号分隔的节点名称（用于策略组）' },
  ],
  surge_user: [
    { token: '{{MANAGED_CONFIG_HEADER}}', desc: 'Surge 托管头（自动更新地址）' },
    { token: '{{PROXIES}}', desc: 'SS2022 节点配置行列表' },
    { token: '{{PROXY_NAMES}}', desc: '逗号分隔的节点名称（用于策略组）' },
  ],
  mihomo_user: [
    { token: '{{PROXIES}}', desc: 'YAML 格式的 proxies 节点条目' },
    { token: '{{PROXY_NAMES_YAML}}', desc: 'YAML 数组缩进的节点名列表（用于 proxy-groups）' },
    { token: '{{PROXY_NAMES}}', desc: '逗号分隔的节点名列表' },
  ],
};

const TYPE_LABELS: Record<TemplateClientType, string> = {
  surge_admin: '管理员 Surge (Snell)',
  mihomo_user: '用户 Clash / Mihomo',
  surge_user: '用户 Surge (SS2022)',
};

export function TemplatesPage() {
  const toast = useToast();
  const [templates, setTemplates] = useState<SubTemplate[]>([]);
  const [filterType, setFilterType] = useState<TemplateClientType | ''>('');
  const [loading, setLoading] = useState(true);

  // Create/Edit modal
  const [modalOpen, setModalOpen] = useState(false);
  const [editingId, setEditingId] = useState<number | null>(null);
  const [name, setName] = useState('');
  const [clientType, setClientType] = useState<TemplateClientType>('mihomo_user');
  const [content, setContent] = useState('');
  const [isDefault, setIsDefault] = useState(false);
  const [saving, setSaving] = useState(false);
  const [deleteTarget, setDeleteTarget] = useState<SubTemplate | null>(null);
  const [deleteBusy, setDeleteBusy] = useState(false);
  const textareaRef = useRef<HTMLTextAreaElement | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const tList = await api.listTemplates();
      setTemplates(tList);
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : '加载订阅模板失败');
    } finally {
      setLoading(false);
    }
  }, [toast]);

  useEffect(() => {
    void load();
  }, [load]);

  const openCreate = () => {
    setEditingId(null);
    setName('');
    setClientType('mihomo_user');
    setContent('proxies:\n{{PROXIES}}\n');
    setIsDefault(false);
    setModalOpen(true);
  };

  const openEdit = (t: SubTemplate) => {
    setEditingId(t.id);
    setName(t.name);
    setClientType(t.client_type);
    setContent(t.content);
    setIsDefault(t.is_default);
    setModalOpen(true);
  };

  const insertPlaceholder = (token: string) => {
    const el = textareaRef.current;
    if (!el) {
      setContent((prev) => prev + token);
      return;
    }
    const start = el.selectionStart ?? content.length;
    const end = el.selectionEnd ?? content.length;
    const next = content.slice(0, start) + token + content.slice(end);
    setContent(next);
    window.requestAnimationFrame(() => {
      el.focus();
      el.setSelectionRange(start + token.length, start + token.length);
    });
  };

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!name.trim()) {
      toast.error('请填写模板名称');
      return;
    }
    setSaving(true);
    try {
      if (editingId === null) {
        await api.createTemplate({
          name: name.trim(),
          client_type: clientType,
          content,
          is_default: isDefault,
        });
        toast.success('已创建订阅模板');
      } else {
        await api.updateTemplate(editingId, {
          name: name.trim(),
          client_type: clientType,
          content,
          is_default: isDefault,
        });
        toast.success('已更新订阅模板');
      }
      setModalOpen(false);
      await load();
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : '保存订阅模板失败');
    } finally {
      setSaving(false);
    }
  };

  const handleDeleteConfirm = async () => {
    if (!deleteTarget) return;
    setDeleteBusy(true);
    try {
      await api.deleteTemplate(deleteTarget.id);
      toast.success('已删除订阅模板');
      setDeleteTarget(null);
      await load();
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : '删除订阅模板失败');
    } finally {
      setDeleteBusy(false);
    }
  };

  const filteredTemplates = filterType
    ? templates.filter((t) => t.client_type === filterType)
    : templates;

  return (
    <div className="space-y-6">
      <div className="admin-sticky-header space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h1 className="text-base sm:text-xl font-bold text-slate-900 dark:text-white">
            订阅模板
          </h1>
          <div className="flex items-center gap-2">
            <button type="button" onClick={() => void load()} className="btn-secondary max-sm:w-11 max-sm:px-0" disabled={loading}>
              <RefreshCw className={`h-4 w-4 ${loading ? 'animate-spin' : ''}`} />
              <span className="max-sm:sr-only">刷新</span>
            </button>
            <button type="button" onClick={openCreate} className="btn-primary max-sm:px-2.5">
              <Plus className="h-4 w-4" />
              新建模板
            </button>
          </div>
        </div>

        <select className="input-field sm:hidden" aria-label="筛选订阅类型"
          value={filterType} onChange={event => setFilterType(event.target.value as TemplateClientType | '')}>
          <option value="">全部类型</option>
          {Object.entries(TYPE_LABELS).map(([value, label]) => (
            <option value={value} key={value}>{label}</option>
          ))}
        </select>
        <div className="hidden flex-wrap items-center gap-2 sm:flex">
          {(
            [
              ['', '全部类型'],
              ['surge_admin', '管理员 Surge'],
              ['mihomo_user', '用户 Clash / Mihomo'],
              ['surge_user', '用户 Surge'],
            ] as const
          ).map(([val, label]) => (
            <button
              key={label}
              type="button"
              onClick={() => setFilterType(val)}
              aria-pressed={filterType === val}
              className={`inline-flex h-8 items-center justify-center rounded-lg border px-3 text-xs font-medium leading-none transition-colors ${
                filterType === val
                  ? 'border-transparent bg-indigo-600 text-white shadow-sm dark:bg-indigo-500'
                  : 'border-slate-300 bg-white text-slate-700 shadow-sm hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700/70'
              }`}
            >
              {label}
            </button>
          ))}
        </div>
      </div>

      {filteredTemplates.length === 0 && !loading ? (
        <div className="card flex flex-col items-center justify-center py-14 text-center">
          <FileCode2 className="h-10 w-10 text-slate-300 dark:text-slate-600" />
          <p className="mt-3 text-sm font-medium text-slate-600 dark:text-slate-300">暂无符合条件的模板</p>
        </div>
      ) : (
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
          {filteredTemplates.map((t) => (
            <div key={t.id} className="card flex flex-col justify-between p-5">
              <div>
                <div className="flex items-start justify-between gap-3">
                  <div>
                    <div className="flex flex-wrap items-center gap-2">
                      <h3 className="text-base font-semibold text-slate-900 dark:text-white">{t.name}</h3>
                      {t.is_default && (
                        <span className="inline-flex items-center gap-1 rounded-full bg-amber-100 px-2 py-0.5 text-[11px] font-semibold text-amber-800 dark:bg-amber-950/70 dark:text-amber-300">
                          <Star className="h-3 w-3" /> 默认模板
                        </span>
                      )}
                    </div>
                    <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                      {TYPE_LABELS[t.client_type]} · #{t.id}
                    </p>
                  </div>
                </div>
                <pre tabIndex={0} aria-label="模板预览" className="mt-3 max-h-40 overflow-auto rounded-lg bg-slate-50 p-3 font-mono text-xs text-slate-700 dark:bg-slate-800/70 dark:text-slate-300">
                  {t.content}
                </pre>
              </div>
              <div className="mt-4 flex items-center justify-between border-t border-slate-100 pt-3 dark:border-slate-800">
                <span className="text-[11px] text-slate-400">更新于 {formatDateTime(t.updated_at)}</span>
                <div className="flex items-center gap-1.5">
                  {!t.is_default && (
                    <button
                      type="button"
                      onClick={async () => {
                        try {
                          await api.updateTemplate(t.id, {
                            name: t.name,
                            client_type: t.client_type,
                            content: t.content,
                            is_default: true,
                          });
                          toast.success(`已将「${t.name}」设为默认模板`);
                          await load();
                        } catch (err) {
                          toast.error(err instanceof ApiError ? err.message : '设置默认模板失败');
                        }
                      }}
                      className="btn-secondary"
                    >
                      <Star className="h-3.5 w-3.5" /> 设为默认
                    </button>
                  )}
                  <button type="button" onClick={() => openEdit(t)} className="btn-secondary">
                    <Edit3 className="h-3.5 w-3.5" /> 编辑
                  </button>
                  <button
                    type="button"
                    onClick={() => setDeleteTarget(t)}
                    className="btn-secondary text-rose-600 hover:bg-rose-50 dark:text-rose-400 dark:hover:bg-rose-950/50"
                  >
                    <Trash2 className="h-3.5 w-3.5" /> 删除
                  </button>
                </div>
              </div>
            </div>
          ))}
        </div>
      )}

      <Modal
        busy={saving}
        open={modalOpen}
        onClose={() => setModalOpen(false)}
        title={editingId === null ? '新建订阅模板' : '编辑订阅模板'}
        maxWidthClass="max-w-3xl"
        footer={
          <>
            <button type="button" data-modal-dismiss className="btn-secondary">
              取消
            </button>
            <button type="submit" form="template-form" disabled={saving} className="btn-primary">
              {saving ? '保存中...' : '保存模板'}
            </button>
          </>
        }
      >
        <form id="template-form" onSubmit={handleSave} className="space-y-4">
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <div>
              <label htmlFor="templates-name" className="mb-1 block text-xs font-medium">模板名称 *</label>
              <input id="templates-name"
                type="text"
                className="input-field"
                value={name}
                onChange={(e) => setName(e.target.value)}
                required
              />
            </div>
            <div>
              <label htmlFor="templates-clienttype" className="mb-1 block text-xs font-medium">客户端类型 *</label>
              <select id="templates-clienttype"
                className="input-field"
                value={clientType}
                onChange={(e) => {
                  const next = e.target.value as TemplateClientType;
                  if (editingId === null) {
                    const prevDefault = clientType === 'mihomo_user' ? 'proxies:\n{{PROXIES}}\n' : '{{MANAGED_CONFIG_HEADER}}\n[Proxy]\n{{PROXIES}}\n';
                    if (!content.trim() || content === prevDefault) {
                      setContent(next === 'mihomo_user' ? 'proxies:\n{{PROXIES}}\n' : '{{MANAGED_CONFIG_HEADER}}\n[Proxy]\n{{PROXIES}}\n');
                    }
                  }
                  setClientType(next);
                }}
              >
                <option value="surge_admin">surge_admin（管理员 Surge）</option>
                <option value="mihomo_user">mihomo_user（用户 Clash / Mihomo）</option>
                <option value="surge_user">surge_user（用户 Surge）</option>
              </select>
            </div>
          </div>

          <label className="flex items-center gap-2 text-sm font-medium">
            <input
              type="checkbox"
              checked={isDefault}
              onChange={(e) => setIsDefault(e.target.checked)}
              className="h-4 w-4 rounded border-slate-300 text-indigo-600"
            />
            设为 <code>{clientType}</code> 类型的默认模板
          </label>

          <div>
            <div className="mb-1.5 space-y-1.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <label htmlFor="template-body" className="text-xs font-medium">模板正文</label>
                <span className="text-[11px] text-slate-400">点击插入变量</span>
              </div>
              <div className="flex flex-wrap gap-1.5">
                {PLACEHOLDERS_BY_TYPE[clientType].map((ph) => (
                  <button
                    key={ph.token}
                    type="button"
                    onClick={() => insertPlaceholder(ph.token)}
                    title={ph.desc}
                    className="flex flex-col items-start rounded-md bg-indigo-50 px-2 py-1 text-left text-[11px] text-indigo-700 hover:bg-indigo-100 dark:bg-indigo-950/70 dark:text-indigo-300 dark:hover:bg-indigo-900"
                  >
                    <code className="whitespace-nowrap font-mono font-semibold">{ph.token}</code>
                    <span className="font-sans text-[10px] opacity-80">{ph.desc}</span>
                  </button>
                ))}
              </div>
            </div>
            <textarea id="template-body"
              ref={textareaRef}
              rows={14}
              className="input-field font-mono text-xs"
              value={content}
              onChange={(e) => setContent(e.target.value)}
            />
          </div>
        </form>
      </Modal>

      <ConfirmDialog
        open={Boolean(deleteTarget)}
        onClose={() => setDeleteTarget(null)}
        onConfirm={handleDeleteConfirm}
        busy={deleteBusy}
        danger
        title={`确认删除订阅模板「${deleteTarget?.name ?? ''}」`}
        description="删除后指定此模板的订阅将回退为默认模板。"
        confirmText="确认删除"
      />
    </div>
  );
}

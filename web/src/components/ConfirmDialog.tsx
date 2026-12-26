import { AlertTriangle } from 'lucide-react';
import { Modal } from './Modal';

interface ConfirmDialogProps {
  open: boolean;
  onClose: () => void;
  onConfirm: () => void | Promise<void>;
  title: string;
  description: string;
  confirmText?: string;
  cancelText?: string;
  danger?: boolean;
  busy?: boolean;
}

export function ConfirmDialog({
  open,
  onClose,
  onConfirm,
  title,
  description,
  confirmText = '确认',
  cancelText = '取消',
  danger = true,
  busy = false,
}: ConfirmDialogProps) {
  return (
    <Modal
      open={open}
      busy={busy}
      onClose={busy ? () => {} : onClose}
      title={title}
      maxWidthClass="max-w-md"
      footer={
        <>
          <button type="button" onClick={onClose} disabled={busy} className="btn-secondary">
            {cancelText}
          </button>
          <button
            type="button"
            onClick={() => void onConfirm()}
            disabled={busy}
            className={danger ? 'btn-danger' : 'btn-primary'}
          >
            {busy ? '处理中...' : confirmText}
          </button>
        </>
      }
    >
      <div className="flex items-start gap-3">
        <div
          className={`mt-0.5 flex h-9 w-9 shrink-0 items-center justify-center rounded-full ${
            danger
              ? 'bg-rose-100 text-rose-600 dark:bg-rose-950/70 dark:text-rose-400'
              : 'bg-amber-100 text-amber-600 dark:bg-amber-950/70 dark:text-amber-400'
          }`}
        >
          <AlertTriangle className="h-5 w-5" />
        </div>
        <p className="min-w-0 text-sm leading-relaxed text-slate-600 dark:text-slate-300">{description}</p>
      </div>
    </Modal>
  );
}

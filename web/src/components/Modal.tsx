import { useId, useRef, useState, type ReactNode } from 'react';
import { X } from 'lucide-react';
import { DialogSurface } from './DialogSurface';

interface ModalProps {
  open: boolean;
  onClose: () => void;
  title: string;
  subtitle?: string;
  maxWidthClass?: string;
  children: ReactNode;
  footer?: ReactNode;
  busy?: boolean;
}

export function Modal({open, ...props}: ModalProps) {
  return open ? <OpenModal {...props}/> : null;
}

function OpenModal({
  onClose, title, subtitle, maxWidthClass = 'max-w-2xl', children, footer, busy,
}: Omit<ModalProps, 'open'>) {
  const id = useId();
  const dirty = useRef(false);
  const [confirm, setConfirm] = useState(false);
  const close = () => {
    if (busy) return;
    if (dirty.current) setConfirm(true);
    else onClose();
  };

  return (
    <>
      <DialogSurface onDismiss={close} labelledBy={id} describedBy={subtitle ? id + '-summary' : undefined}>
        <div className={'dialog-panel flex w-full flex-col rounded-2xl border border-slate-200 bg-white shadow-2xl dark:border-slate-800 dark:bg-slate-900 ' + maxWidthClass}>
          <div className="flex items-start justify-between gap-2 border-b border-slate-200 p-3 sm:px-6 sm:py-4 dark:border-slate-800">
            <div className="min-w-0 self-center">
              <h2 id={id} className="text-base sm:text-lg font-semibold text-slate-900 dark:text-white">{title}</h2>
              {subtitle && <p id={id + '-summary'} className="mt-0.5 text-xs text-slate-600 dark:text-slate-300">{subtitle}</p>}
            </div>
            <button type="button" onClick={close} disabled={busy}
              className="flex h-11 w-11 shrink-0 items-center justify-center rounded-lg text-slate-600 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-slate-800"
              aria-label="关闭弹窗">
              <X className="h-5 w-5"/>
            </button>
          </div>
          <div data-dialog-content className="flex-1 overflow-y-auto px-4 py-4 sm:px-6 sm:py-5"
            onChangeCapture={e => {
              if (e.target instanceof Element && e.target.closest('form, [data-guard-edits]')) dirty.current = true;
            }}>
            {children}
          </div>
          {footer && (
            <footer className="flex flex-wrap items-center justify-end gap-2.5 border-t border-slate-200 px-4 py-3 sm:gap-3 sm:px-6 sm:py-4 dark:border-slate-800"
              onClickCapture={e => {
                if (e.target instanceof Element && e.target.closest('[data-modal-dismiss]')) {
                  e.preventDefault();
                  e.stopPropagation();
                  close();
                }
              }}>
              {footer}
            </footer>
          )}
        </div>
      </DialogSurface>
      {confirm && <Modal open onClose={() => setConfirm(false)} title="放弃未保存的更改？" maxWidthClass="max-w-sm"
        footer={<>
          <button type="button" className="btn-secondary" onClick={() => setConfirm(false)}>继续编辑</button>
          <button type="button" className="btn-danger" onClick={onClose}>放弃更改</button>
        </>}>
        关闭后将丢失本次编辑的内容。
      </Modal>}
    </>
  );
}

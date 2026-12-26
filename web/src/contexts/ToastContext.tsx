import React, { createContext, useCallback, useContext, useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import { AlertCircle, CheckCircle2, Info, X } from 'lucide-react';

import { createPortal } from 'react-dom';
import { toastContainer } from '../components/DialogSurface';

type ToastKind = 'success' | 'error' | 'info';

interface ToastItem {
  id: number;
  kind: ToastKind;
  message: string;
}

interface ToastContextValue {
  pushToast: (kind: ToastKind, message: string) => void;
  success: (message: string) => void;
  error: (message: string) => void;
  info: (message: string) => void;
}

const ToastContext = createContext<ToastContextValue | null>(null);
let nextToastId = 1;

export function ToastProvider({ children }: { children: React.ReactNode }) {
  const [toasts, setToasts] = useState<ToastItem[]>([]);
  const [container, setContainer] = useState(toastContainer);
  const timersRef = useRef(new Map<number, number>());

  useLayoutEffect(() => {
    const sync = () => setContainer(toastContainer());
    sync();
    document.addEventListener('dialogstackchange', sync);
    return () => document.removeEventListener('dialogstackchange', sync);
  }, []);

  useEffect(() => {
    const timers = timersRef.current;
    return () => {
      timers.forEach((timer) => window.clearTimeout(timer));
      timers.clear();
    };
  }, []);

  const dismiss = useCallback((id: number) => {
    const timer = timersRef.current.get(id);
    if (timer !== undefined) {
      window.clearTimeout(timer);
      timersRef.current.delete(id);
    }
    setToasts((prev) => prev.filter((t) => t.id !== id));
  }, []);

  const scheduleDismiss = useCallback((id: number) => {
    const existing = timersRef.current.get(id);
    if (existing !== undefined) window.clearTimeout(existing);
    const timer = window.setTimeout(() => dismiss(id), 4500);
    timersRef.current.set(id, timer);
  }, [dismiss]);

  const pauseDismiss = useCallback((id: number) => {
    const timer = timersRef.current.get(id);
    if (timer !== undefined) {
      window.clearTimeout(timer);
      timersRef.current.delete(id);
    }
  }, []);

  const pushToast = useCallback(
    (kind: ToastKind, message: string) => {
      const id = nextToastId++;
      setToasts((prev) => {
        if (prev.some((t) => t.kind === kind && t.message === message)) return prev;
        scheduleDismiss(id);
        return [...prev.slice(-4), { id, kind, message }];
      });
    },
    [scheduleDismiss]
  );

  const success = useCallback((m: string) => pushToast('success', m), [pushToast]);
  const error = useCallback((m: string) => pushToast('error', m), [pushToast]);
  const info = useCallback((m: string) => pushToast('info', m), [pushToast]);

  const value = useMemo<ToastContextValue>(
    () => ({
      pushToast,
      success,
      error,
      info,
    }),
    [pushToast, success, error, info]
  );

  return (
    <ToastContext.Provider value={value}>
      {children}
      {createPortal(<div className="pointer-events-none fixed bottom-4 right-0 z-50 flex w-full max-w-sm flex-col gap-2 px-4 pb-[env(safe-area-inset-bottom)] sm:right-4 sm:px-0">
        {toasts.map((t) => (
          <div
            key={t.id}
            role={t.kind === 'error' ? 'alert' : 'status'}
            onMouseEnter={() => pauseDismiss(t.id)}
            onMouseLeave={() => scheduleDismiss(t.id)}
            className={`pointer-events-auto flex items-start gap-2.5 rounded-xl border px-3.5 py-3 text-sm shadow-lg backdrop-blur ${
              t.kind === 'success'
                ? 'border-emerald-200 bg-emerald-50/95 text-emerald-900 dark:border-emerald-800/80 dark:bg-emerald-950/95 dark:text-emerald-100'
                : t.kind === 'error'
                  ? 'border-rose-200 bg-rose-50/95 text-rose-900 dark:border-rose-800/80 dark:bg-rose-950/95 dark:text-rose-100'
                  : 'border-slate-200 bg-white/95 text-slate-800 dark:border-slate-700 dark:bg-slate-900/95 dark:text-slate-100'
            }`}
          >
            {t.kind === 'success' && <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-600 dark:text-emerald-400" />}
            {t.kind === 'error' && <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-600 dark:text-rose-400" />}
            {t.kind === 'info' && <Info className="mt-0.5 h-4 w-4 shrink-0 text-indigo-600 dark:text-indigo-400" />}
            <span className="flex-1 break-words">{t.message}</span>
            <button
              type="button"
              data-toast-close
              onClick={() => dismiss(t.id)}
              className="inline-flex h-6 w-6 shrink-0 items-center justify-center rounded opacity-70 hover:opacity-100"
              aria-label="关闭通知"
            >
              <X className="h-4 w-4" />
            </button>
          </div>
        ))}
      </div>, container)}
    </ToastContext.Provider>
  );
}

export function useToast(): ToastContextValue {
  const ctx = useContext(ToastContext);
  if (!ctx) throw new Error('useToast must be used within ToastProvider');
  return ctx;
}

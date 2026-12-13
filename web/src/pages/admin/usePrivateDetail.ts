import { useCallback, useEffect, useRef } from 'react';
import { useToast } from '../../contexts/ToastContext';

// Detail data lives only in the active dialog. Opening a different item
// cancels the prior request so a late response cannot populate another form.
export function usePrivateDetail() {
  const request = useRef<AbortController>();
  const toast = useToast();
  const cancel = useCallback(() => request.current?.abort(), []);
  useEffect(() => cancel, [cancel]);
  const fetchDetail = useCallback(async <T>(load: (signal: AbortSignal) => Promise<T>) => {
    cancel();
    const controller = new AbortController();
    request.current = controller;
    try {
      const data = await load(controller.signal);
      return controller.signal.aborted ? undefined : data;
    } catch {
      if (!controller.signal.aborted) toast.error('未能读取详情，请重试');
    }
  }, [cancel, toast]);
  return { fetchDetail, cancel };
}

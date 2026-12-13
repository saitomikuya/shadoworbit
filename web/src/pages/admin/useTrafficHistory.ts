import { useCallback, useLayoutEffect, useRef, useState } from 'react';
import { api, ApiError } from '../../api/client';
import { useToast } from '../../contexts/ToastContext';
import type { TrafficUsageLogQuery, TrafficUsageLogsResponse } from '../../types/api';

export function useTrafficHistory(query: TrafficUsageLogQuery) {
  const toast = useToast();
  const [page, setPage] = useState<TrafficUsageLogsResponse>();
  const [failed, setFailed] = useState(false);
  const [loadingMore, setLoadingMore] = useState(false);
  const current = useRef<AbortController>();
  const request = useCallback(async (cursor?: string) => {
    current.current?.abort();
    const controller = new AbortController();
    current.current = controller;
    setLoadingMore(Boolean(cursor));
    setFailed(false);
    if (!cursor) setPage(undefined);
    try {
      const next = await api.getTrafficLogs({
        ...query, limit: 100, before: cursor, include_summary: !cursor,
      }, controller.signal);
      if (controller.signal.aborted || current.current !== controller) return;
      setPage((previous) => {
        if (!cursor) return next;
        if (!previous || previous.next_before !== cursor) return previous;
        return {
          ...next,
          summary: previous.summary,
          items: [...previous.items, ...next.items],
          has_more: Boolean(next.has_more && next.next_before && next.next_before !== cursor),
        };
      });
    } catch (error) {
      if (controller.signal.aborted || current.current !== controller) return;
      if (cursor && error instanceof ApiError && error.status === 409) {
        toast.info('本次查账快照已过期，已刷新至第一页');
        void request();
        return;
      }
      if (!cursor) setFailed(true);
      toast.error(error instanceof ApiError && error.status === 400
        ? '请检查筛选时间，开始时间应早于结束时间'
        : cursor ? '追加失败，可重新加载本页' : '暂时无法读取流量明细，请重试或缩小时间范围');
    } finally {
      if (current.current === controller) setLoadingMore(false);
    }
  }, [query, toast]);

  useLayoutEffect(() => {
    void request();
    return () => current.current?.abort();
  }, [request]);

  return {
    page, failed, loadingMore, loading: !page && !failed,
    loadLogs: () => request(),
    handleLoadMore: () => {
      if (page?.has_more && page.next_before && !loadingMore) void request(page.next_before);
    },
  };
}

// Absolute presets keep the same instant regardless of the browser timezone.
// Edited datetime-local values are sent verbatim for Panel to resolve.
export function billingClock(zone: string) {
  const fixed = /^UTC([+-])(\d\d):(\d\d)$/.exec(zone);
  const offset = fixed ? (fixed[1] === '+' ? 1 : -1) * (Number(fixed[2]) * 60 + Number(fixed[3])) : 0;
  let formatter: Intl.DateTimeFormat;
  try {
    formatter = new Intl.DateTimeFormat('sv-SE', {
      timeZone: fixed ? 'UTC' : zone, hourCycle: 'h23',
      year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit',
    });
  } catch {
    formatter = new Intl.DateTimeFormat('sv-SE', { timeZone: 'UTC', dateStyle: 'short', timeStyle: 'short' });
  }
  return (value: string) => {
    if (!value.endsWith('Z')) return value.replace('T', ' ');
    return formatter.format(new Date(Date.parse(value) + offset * 60_000));
  };
}


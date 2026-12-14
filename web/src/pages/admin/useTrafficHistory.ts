import { useCallback, useLayoutEffect, useRef, useState } from 'react';
import { api, ApiError } from '../../api/client';
import { useToast } from '../../contexts/ToastContext';
import type { TrafficUsageLogQuery, TrafficUsageLogsResponse } from '../../types/api';

const SNAPSHOT_TTL_MS = 15_000;
const MAX_CACHED_QUERIES = 8;
const snapshotCache = new Map<string, { at: number; data: TrafficUsageLogsResponse }>();

function queryKey(q: TrafficUsageLogQuery): string {
  return JSON.stringify([q.node_id ?? 0, q.user_id ?? -1, q.from ?? '', q.to ?? '', q.merge !== false, q.min_bytes ?? 0]);
}

function readCachedSnapshot(q: TrafficUsageLogQuery): TrafficUsageLogsResponse | undefined {
  const hit = snapshotCache.get(queryKey(q));
  if (!hit || Date.now() - hit.at > SNAPSHOT_TTL_MS) return undefined;
  return hit.data;
}

function writeCachedSnapshot(q: TrafficUsageLogQuery, data: TrafficUsageLogsResponse) {
  const k = queryKey(q);
  snapshotCache.delete(k);
  snapshotCache.set(k, { at: Date.now(), data });
  while (snapshotCache.size > MAX_CACHED_QUERIES) {
    const oldest = snapshotCache.keys().next().value;
    if (oldest === undefined) break;
    snapshotCache.delete(oldest);
  }
}

export function useTrafficHistory(query: TrafficUsageLogQuery) {
  const toast = useToast();
  const [page, setPage] = useState<TrafficUsageLogsResponse | undefined>(() => readCachedSnapshot(query));
  const [failed, setFailed] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const [loadingMore, setLoadingMore] = useState(false);
  const current = useRef<AbortController>();

  const request = useCallback(async (cursor?: string) => {
    current.current?.abort();
    const controller = new AbortController();
    current.current = controller;
    if (cursor) {
      setLoadingMore(true);
    } else {
      setRefreshing(true);
      const cached = readCachedSnapshot(query);
      if (cached) {
        setPage((prev) => prev ?? cached);
      }
    }
    setFailed(false);
    try {
      const next = await api.getTrafficLogs({
        ...query, limit: 100, before: cursor, include_summary: !cursor,
      }, controller.signal);
      if (controller.signal.aborted || current.current !== controller) return;
      if (!cursor) {
        writeCachedSnapshot(query, next);
      }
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
      if (!cursor) {
        setPage(undefined);
        setFailed(true);
      }
      toast.error(error instanceof ApiError && error.status === 400
        ? '请检查筛选时间，开始时间应早于结束时间'
        : cursor ? '追加失败，可重新加载本页' : '暂时无法读取流量明细，请重试或缩小时间范围');
    } finally {
      if (current.current === controller) {
        setRefreshing(false);
        setLoadingMore(false);
      }
    }
  }, [query, toast]);

  useLayoutEffect(() => {
    void request();
    return () => current.current?.abort();
  }, [request]);

  return {
    page,
    failed,
    refreshing,
    loadingMore,
    loading: !page && !failed,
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
    if (!value) return '';
    if (!value.endsWith('Z')) return value.replace('T', ' ');
    return formatter.format(new Date(Date.parse(value) + offset * 60_000));
  };
}

import { useCallback, useEffect, useRef, useState } from 'react';
import { getPublicStatus, buildPublicWsUrl } from '../../api/public';
import type { PublicNodeView, PublicStatusSnapshot } from '../../types/api';

type Connection = 'connecting' | 'live' | 'polling' | 'offline';

function preserveRows(next: PublicStatusSnapshot, prev?: PublicStatusSnapshot) {
  if (!prev || prev.epoch !== next.epoch) return next;
  const old = new Map(prev.nodes.map(n => [n.id, n]));
  return { ...next, nodes: next.nodes.map(n => {
    const before = old.get(n.id);
    if (!before || Object.keys(before).length !== Object.keys(n).length) return n;
    return (Object.keys(n) as (keyof PublicNodeView)[]).every(key => before[key] === n[key]) ? before : n;
  }) };
}

// A frame contains the entire view. Skipped revisions need no delta repair.
// A restarted Panel has a new epoch and can start again at revision 1.
export function useStatusFeed() {
  const [snapshot, setSnapshot] = useState<PublicStatusSnapshot>();
  const [connection, setConnection] = useState<Connection>('connecting');
  const [lastUpdated, setLastUpdated] = useState<Date>();
  const [refreshing, setRefreshing] = useState(false);
  const refresh = useRef<() => void>();
  const reload = useCallback(() => refresh.current?.(), []);

  useEffect(() => {
    let stopped = false;
    let ws: WebSocket | undefined;
    let retry: number | undefined;
    let attempts = 0;
    let lastFrame = 0;
    let lastCheck = 0;
    let current: PublicStatusSnapshot | undefined;
    let pending: AbortController | undefined;
    const retired = new Set<string>();
    let socketEpoch: string | undefined;

    function accept(next: PublicStatusSnapshot, push: boolean) {
      if (stopped || !Array.isArray(next?.nodes) || retired.has(next.epoch)) return;
      if (current?.epoch && next.epoch === current.epoch && next.revision < current.revision) return;
      if (current?.epoch && next.epoch !== current.epoch) {
        retired.add(current.epoch);
        if (!push && socketEpoch && socketEpoch !== next.epoch) ws?.close();
      }
      if (push) {
        socketEpoch = next.epoch;
        lastFrame = Date.now();
        attempts = 0;
        pending?.abort();
      }
      lastCheck = Date.now();
      if (!current || !next.epoch || current.epoch !== next.epoch || current.revision !== next.revision) {
        current = preserveRows(next, current);
        setSnapshot(current);
      }
      setConnection(push || (ws?.readyState === 1 && lastFrame > 0) ? 'live' : 'polling');
      setLastUpdated(new Date());
    }

    async function check() {
      if (stopped || pending) return;
      const controller = new AbortController();
      pending = controller;
      const timer = window.setTimeout(() => controller.abort('timeout'), 8000);
      lastCheck = Date.now();
      setRefreshing(true);
      try {
        const next = await getPublicStatus(controller.signal);
        if (!controller.signal.aborted && pending === controller) accept(next, false);
      } catch {
        if (!stopped && (!controller.signal.aborted || controller.signal.reason === 'timeout')) {
          setConnection('offline');
        }
      } finally {
        window.clearTimeout(timer);
        if (pending === controller) pending = undefined;
        if (!stopped) setRefreshing(false);
      }
    }

    function reconnect() {
      if (stopped || retry !== undefined || !navigator.onLine) return;
      const delay = Math.min(30_000, 800 * 2 ** Math.min(attempts++, 6)) * (0.8 + Math.random() * 0.4);
      retry = window.setTimeout(() => { retry = undefined; connect(); }, delay);
    }

    function connect() {
      if (stopped || ws || !navigator.onLine) return;
      let socket: WebSocket;
      try { socket = new WebSocket(buildPublicWsUrl()); }
      catch { reconnect(); return; }
      ws = socket;
      socketEpoch = undefined;
      lastFrame = 0;
      socket.onmessage = (event) => {
        if (socket !== ws || stopped) return;
        try { accept(JSON.parse(event.data), true); }
        catch { void check(); }
      };
      socket.onerror = () => socket.close();
      socket.onclose = () => {
        if (stopped || socket !== ws) return;
        ws = undefined;
        setConnection(current ? 'polling' : 'offline');
        void check();
        reconnect();
      };
    }

    const resume = () => {
      if (document.hidden) return;
      void check();
      if (!ws) connect();
    };
    const offline = () => {
      pending?.abort();
      ws?.close();
      setConnection('offline');
    };
    refresh.current = resume;
    void check();
    connect();
    const heartbeat = window.setInterval(() => {
      if (document.hidden) return;
      const now = Date.now();
      if (now - lastCheck >= (lastFrame && ws?.readyState === 1 ? 45_000 : 10_000)) void check();
      if (ws && lastFrame && now - lastFrame > 90_000 && current?.nodes.some(n => n.status === 'online')) ws.close();
    }, 5000);
    document.addEventListener('visibilitychange', resume);
    window.addEventListener('online', resume);
    window.addEventListener('offline', offline);
    return () => {
      stopped = true;
      refresh.current = undefined;
      pending?.abort();
      window.clearInterval(heartbeat);
      window.clearTimeout(retry);
      document.removeEventListener('visibilitychange', resume);
      window.removeEventListener('online', resume);
      window.removeEventListener('offline', offline);
      ws?.close();
    };
  }, []);
  return {snapshot, lastUpdated, connection, refreshing, reload};
}

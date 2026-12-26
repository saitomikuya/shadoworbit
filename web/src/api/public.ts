import type { PublicStatusSnapshot } from '../types/api';

export function buildPublicWsUrl(): string {
  const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
  return `${proto}//${window.location.host}/api/v1/public/ws`;
}

export async function getPublicStatus(signal?: AbortSignal): Promise<PublicStatusSnapshot> {
  const res = await fetch('/api/v1/public/status', { signal });
  if (!res.ok) {
    throw new Error(`HTTP ${res.status}`);
  }
  return (await res.json()) as PublicStatusSnapshot;
}

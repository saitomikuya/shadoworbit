import type { Socks5UnlockConfig, UnlockMode } from '../types/api';

export function parseSocks5Url(raw: string): Socks5UnlockConfig | null {
  const trimmed = raw.trim();
  if (!/^socks5h?:\/\//i.test(trimmed)) {
    return null;
  }
  try {
    const schemeMatch = trimmed.match(/^socks5h?:\/\//i);
    if (!schemeMatch) return null;
    const withoutScheme = trimmed.slice(schemeMatch[0].length);
    const authority = withoutScheme.split(/[/?#]/, 1)[0];
    if (!authority) return null;
    const atIdx = authority.lastIndexOf('@');
    const hostPort = atIdx >= 0 ? authority.slice(atIdx + 1) : authority;
    let rawPort = '';
    if (hostPort.startsWith('[')) {
      const closeBracket = hostPort.indexOf(']');
      if (closeBracket < 0) return null;
      const afterBracket = hostPort.slice(closeBracket + 1);
      if (afterBracket.startsWith(':')) rawPort = afterBracket.slice(1);
    } else {
      const colonIdx = hostPort.lastIndexOf(':');
      if (colonIdx >= 0) rawPort = hostPort.slice(colonIdx + 1);
    }
    if (!rawPort || !/^\d+$/.test(rawPort)) {
      return null;
    }
    const normalized = trimmed.replace(/^socks5h?:\/\//i, 'http://');
    const url = new URL(normalized);
    if (!url.hostname) {
      return null;
    }
    const port = Number(rawPort);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      return null;
    }
    const host =
      url.hostname.startsWith('[') && url.hostname.endsWith(']')
        ? url.hostname.slice(1, -1)
        : url.hostname;
    return {
      server: host,
      port,
      username: decodeURIComponent(url.username || ''),
      password: decodeURIComponent(url.password || ''),
    };
  } catch {
    return null;
  }
}

export function normalizeSocks5Payload(cfg: Socks5UnlockConfig): Socks5UnlockConfig {
  return {
    server: (cfg.server || '').trim(),
    port: Number.isNaN(cfg.port) ? 0 : cfg.port,
    username: cfg.username || '',
    password: cfg.password || '',
  };
}

export function validateUnlockConfig(
  enabled: boolean,
  mode: UnlockMode,
  socks5: Socks5UnlockConfig,
): string | null {
  if (!enabled || mode !== 'socks5') {
    return null;
  }
  const server = (socks5.server || '').trim();
  if (!server) {
    return '启用 SOCKS5 分流时请填写 SOCKS5 服务器地址';
  }
  if (!Number.isInteger(socks5.port) || socks5.port < 1 || socks5.port > 65535) {
    return 'SOCKS5 端口必须为 1 到 65535 之间的整数';
  }
  const username = socks5.username || '';
  const password = socks5.password || '';
  if (password && !username) {
    return '填写 SOCKS5 密码时必须同时填写用户名';
  }
  const encoder = new TextEncoder();
  if (encoder.encode(username).length > 255 || encoder.encode(password).length > 255) {
    return 'SOCKS5 用户名和密码长度不能超过 255 字节';
  }
  return null;
}

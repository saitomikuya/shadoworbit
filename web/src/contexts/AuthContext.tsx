import React, { createContext, useCallback, useContext, useEffect, useRef, useState } from 'react';
import { api, ApiError, invalidateSummaries, setUnauthorizedHandler } from '../api/client';
import { useToast } from './ToastContext';

interface AuthContextValue {
  loading: boolean;
  unavailable: boolean;
  offline: boolean;
  isAuthenticated: boolean;
  login: (password: string) => Promise<void>;
  logout: () => Promise<void>;
  endSession: () => void;
  refreshSession: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | null>(null);
type State = 'checking' | 'active' | 'login' | 'unavailable';

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const toast = useToast();
  const [state, setState] = useState<State>('checking');
  const [offline, setOffline] = useState(() =>
    typeof navigator !== 'undefined' ? !navigator.onLine : false
  );
  const channel = useRef<BroadcastChannel>();
  const pending = useRef<AbortController>();
  const inFlightRefresh = useRef<Promise<void> | null>(null);

  const endSession = useCallback(() => {
    invalidateSummaries();
    pending.current?.abort();
    inFlightRefresh.current = null;
    setState('login');
    channel.current?.postMessage('ended');
  }, []);

  const logout = useCallback(async () => {
    try {
      await api.logout();
      endSession();
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        endSession();
        return;
      }
      toast.error('退出未确认，请恢复网络后重试');
      setState('unavailable');
    }
  }, [endSession, toast]);

  const refreshSession = useCallback(async () => {
    if (inFlightRefresh.current) {
      return inFlightRefresh.current;
    }
    const controller = new AbortController();
    pending.current = controller;
    setState((s) => (s === 'active' ? s : 'checking'));
    const timer = window.setTimeout(() => controller.abort('timeout'), 10000);
    const task = (async () => {
      try {
        const me = await api.getMe(controller.signal);
        if (!controller.signal.aborted) {
          setOffline(false);
          setState(me.authenticated ? 'active' : 'login');
        }
      } catch (error) {
        if (pending.current !== controller || (controller.signal.aborted && controller.signal.reason !== 'timeout')) return;
        setState(error instanceof ApiError && error.status === 401 ? 'login' : 'unavailable');
      } finally {
        window.clearTimeout(timer);
        if (pending.current === controller) {
          inFlightRefresh.current = null;
        }
      }
    })();
    inFlightRefresh.current = task;
    return task;
  }, []);

  useEffect(() => {
    let lastCheckAt = 0;
    const verify = () => {
      lastCheckAt = Date.now();
      void refreshSession();
    };
    const markOffline = () => {
      setOffline(true);
    };
    const handleOnline = () => {
      setOffline(false);
      verify();
    };
    setUnauthorizedHandler(verify);
    if ('BroadcastChannel' in window) {
      const ch = new BroadcastChannel('shadoworbit-admin');
      channel.current = ch;
      ch.onmessage = ({ data }) => {
        invalidateSummaries();
        if (data === 'ended') {
          pending.current?.abort();
          inFlightRefresh.current = null;
          setState('login');
        } else if (data === 'renewed') verify();
      };
    }
    const resume = () => {
      if (document.visibilityState === 'visible' && Date.now() - lastCheckAt > 30_000) {
        verify();
      }
    };
    document.addEventListener('visibilitychange', resume);
    window.addEventListener('online', handleOnline);
    window.addEventListener('offline', markOffline);
    verify();
    return () => {
      pending.current?.abort();
      inFlightRefresh.current = null;
      channel.current?.close();
      channel.current = undefined;
      document.removeEventListener('visibilitychange', resume);
      window.removeEventListener('online', handleOnline);
      window.removeEventListener('offline', markOffline);
      setUnauthorizedHandler(null);
      invalidateSummaries();
    };
  }, [refreshSession]);

  const login = useCallback(async (password: string) => {
    pending.current?.abort();
    inFlightRefresh.current = null;
    await api.login({ password });
    const controller = new AbortController();
    const timer = window.setTimeout(() => controller.abort('timeout'), 10000);
    try {
      const me = await api.getMe(controller.signal);
      if (!me.authenticated) {
        throw new Error('登录状态未生效，请检查浏览器 Cookie 或 HTTPS 设置');
      }
    } finally {
      window.clearTimeout(timer);
    }
    setOffline(false);
    setState('active');
    channel.current?.postMessage('renewed');
  }, []);

  return (
    <AuthContext.Provider value={{
      loading: state === 'checking', unavailable: state === 'unavailable',
      offline,
      isAuthenticated: state === 'active', login, logout, endSession, refreshSession,
    }}>
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used within AuthProvider');
  return ctx;
}

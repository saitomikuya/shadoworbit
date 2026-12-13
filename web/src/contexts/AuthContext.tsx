import React, { createContext, useCallback, useContext, useEffect, useRef, useState } from 'react';
import { api, ApiError, invalidateSummaries, setUnauthorizedHandler } from '../api/client';
import { useToast } from './ToastContext';

interface AuthContextValue {
  loading: boolean;
  unavailable: boolean;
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
  const channel = useRef<BroadcastChannel>();
  const pending = useRef<AbortController>();

  const endSession = useCallback(() => {
    invalidateSummaries();
    pending.current?.abort();
    setState('login');
    channel.current?.postMessage('ended');
  }, []);

  const logout = useCallback(async () => {
    try {
      await api.logout();
      endSession();
    } catch {
      toast.error('退出未确认，请恢复网络后重试');
      setState('unavailable');
    }
  }, [endSession, toast]);

  const refreshSession = useCallback(async () => {
    pending.current?.abort();
    const controller = new AbortController();
    pending.current = controller;
    setState((s) => s === 'active' ? s : 'checking');
    const timer = window.setTimeout(() => controller.abort('timeout'), 10000);
    try {
      const me = await api.getMe(controller.signal);
      if (!controller.signal.aborted) setState(me.authenticated ? 'active' : 'login');
    } catch (error) {
      if (pending.current !== controller || (controller.signal.aborted && controller.signal.reason !== 'timeout')) return;
      setState(error instanceof ApiError && error.status === 401 ? 'login' : 'unavailable');
    } finally {
      window.clearTimeout(timer);
    }
  }, []);

  useEffect(() => {
    // Confirm unexpected 401s against the current cookie. A stale response
    // may have been sent before another tab renewed the session.
    const verify = () => { void refreshSession(); };
    const pause = () => {
      invalidateSummaries();
      pending.current?.abort();
      setState('unavailable');
    };
    setUnauthorizedHandler(verify);
    if ('BroadcastChannel' in window) {
      const ch = new BroadcastChannel('shadoworbit-admin');
      channel.current = ch;
      ch.onmessage = ({ data }) => {
        invalidateSummaries();
        if (data === 'ended') {
          pending.current?.abort();
          setState('login');
        } else if (data === 'renewed') verify();
      };
    }
    const resume = () => { if (document.visibilityState === 'visible') verify(); };
    document.addEventListener('visibilitychange', resume);
    window.addEventListener('online', verify);
    window.addEventListener('offline', pause);
    verify();
    return () => {
      pending.current?.abort();
      channel.current?.close();
      channel.current = undefined;
      document.removeEventListener('visibilitychange', resume);
      window.removeEventListener('online', verify);
      window.removeEventListener('offline', pause);
      setUnauthorizedHandler(null);
      invalidateSummaries();
    };
  }, [refreshSession]);

  const login = useCallback(async (password: string) => {
    pending.current?.abort();
    await api.login({ password });
    await api.getMe();
    setState('active');
    channel.current?.postMessage('renewed');
  }, []);

  return (
    <AuthContext.Provider value={{
      loading: state === 'checking', unavailable: state === 'unavailable',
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

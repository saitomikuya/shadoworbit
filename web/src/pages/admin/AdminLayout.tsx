import React, { useEffect, useState } from 'react';
import { Link, NavLink, Outlet, useLocation } from 'react-router-dom';
import {
  Activity,
  BarChart3,
  ChevronDown,
  Cpu,
  ExternalLink,
  FileCode2,
  GitFork,
  KeyRound,
  LayoutDashboard,
  LogOut,
  Menu,
  Moon,
  Server,
  Settings,
  Sun,
  Users,
  X,
} from 'lucide-react';
import { useAuth } from '../../contexts/AuthContext';
import { useTheme } from '../../contexts/ThemeContext';
import { useToast } from '../../contexts/ToastContext';
import { api, ApiError } from '../../api/client';
import { Modal } from '../../components/Modal';
import { NodeListProvider } from './NodeList';
import { DialogSurface } from '../../components/DialogSurface';

const PRIMARY_NAV_ITEMS = [
  { to: '/admin', label: '概览', icon: LayoutDashboard, end: true },
  { to: '/admin/nodes', label: '节点管理', icon: Server, end: false },
  { to: '/admin/users', label: '用户管理', icon: Users, end: false },
  { to: '/admin/traffic', label: '流量统计', icon: BarChart3, end: false },
];

const SECONDARY_NAV_ITEMS = [
  { to: '/admin/lb-groups', label: '负载均衡', icon: GitFork, end: false },
  { to: '/admin/kernels', label: '内核管理', icon: Cpu, end: false },
  { to: '/admin/templates', label: '订阅模板', icon: FileCode2, end: false },
  { to: '/admin/settings', label: '系统设置', icon: Settings, end: false },
];

const ALL_NAV_ITEMS = [...PRIMARY_NAV_ITEMS, ...SECONDARY_NAV_ITEMS];

export function AdminLayout() {
  const { logout, endSession } = useAuth();
  const { theme, toggleTheme } = useTheme();
  const toast = useToast();
  const location = useLocation();
  const [sidebarOpen, setSidebarOpen] = useState(false);

  const isSecondaryRoute = SECONDARY_NAV_ITEMS.some((item) =>
    location.pathname === item.to || location.pathname.startsWith(item.to + '/')
  );

  const [secondaryOpen, setSecondaryOpen] = useState<boolean>(() => {
    if (isSecondaryRoute) return true;
    try {
      return sessionStorage.getItem('so_nav_secondary_open') === '1';
    } catch {
      return false;
    }
  });

  useEffect(() => {
    if (isSecondaryRoute) {
      setSecondaryOpen(true);
    }
  }, [isSecondaryRoute]);

  const toggleSecondaryNav = () => {
    setSecondaryOpen((prev) => {
      const next = !prev;
      try {
        sessionStorage.setItem('so_nav_secondary_open', next ? '1' : '0');
      } catch {
        // ignore storage errors
      }
      return next;
    });
  };

  const currentNavItem =
    ALL_NAV_ITEMS.find((item) =>
      item.end
        ? location.pathname === item.to
        : location.pathname === item.to || location.pathname.startsWith(item.to + '/')
    ) || PRIMARY_NAV_ITEMS[0];

  useEffect(() => {
    if (!sidebarOpen) return;
    const desktop = window.matchMedia('(min-width: 1024px)');
    const resize = () => { if (desktop.matches) setSidebarOpen(false); };
    desktop.addEventListener('change', resize);
    return () => desktop.removeEventListener('change', resize);
  }, [sidebarOpen]);

  // Change password modal
  const [pwOpen, setPwOpen] = useState(false);
  const [oldPw, setOldPw] = useState('');
  const [newPw, setNewPw] = useState('');
  const [confirmPw, setConfirmPw] = useState('');
  const [pwSaving, setPwSaving] = useState(false);

  const openPwModal = () => {
    setOldPw('');
    setNewPw('');
    setConfirmPw('');
    setPwOpen(true);
  };

  const closePwModal = () => {
    setPwOpen(false);
    setOldPw('');
    setNewPw('');
    setConfirmPw('');
  };

  const handleChangePassword = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!oldPw || !newPw) {
      toast.error('请填写当前密码和新密码');
      return;
    }
    if (newPw !== confirmPw) {
      toast.error('两次输入的新密码不一致');
      return;
    }
    setPwSaving(true);
    try {
      await api.changePassword({ old_password: oldPw, new_password: newPw });
      toast.success('管理员密码已更新，请重新登录');
      endSession();
      setPwOpen(false);
      setOldPw('');
      setNewPw('');
      setConfirmPw('');
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : '修改密码失败');
    } finally {
      setPwSaving(false);
    }
  };

  const navContent = (
    <div className="flex h-full flex-col">
      <div className="flex items-center justify-between border-b border-slate-200 px-5 py-4 dark:border-slate-800">
        <Link to="/admin" className="flex items-center gap-2.5" onClick={() => setSidebarOpen(false)}>
          <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-indigo-600 text-white dark:bg-indigo-500">
            <Activity className="h-4 w-4" />
          </div>
          <span className="text-base font-bold tracking-tight text-slate-900 dark:text-white">
            ShadowOrbit
          </span>
        </Link>
        <button
          type="button"
          onClick={() => setSidebarOpen(false)}
          className="rounded-lg p-1 text-slate-500 hover:bg-slate-100 lg:hidden dark:hover:bg-slate-800"
          aria-label="关闭侧边栏"
        >
          <X className="h-5 w-5" />
        </button>
      </div>

      <nav className="flex-1 overflow-y-auto px-3 py-4 space-y-4" aria-label="后台主导航">
        <div className="space-y-1">
          <div className="px-3 pb-1 text-[11px] font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
            日常运维
          </div>
          {PRIMARY_NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            return (
              <NavLink
                key={item.to}
                to={item.to}
                end={item.end}
                onClick={() => setSidebarOpen(false)}
                className={({ isActive }) =>
                  `flex items-center gap-3 rounded-lg px-3 py-2 text-sm font-medium transition-colors ${
                    isActive
                      ? 'bg-indigo-50 text-indigo-700 dark:bg-indigo-950/70 dark:text-indigo-300'
                      : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900 dark:text-slate-400 dark:hover:bg-slate-800/70 dark:hover:text-slate-100'
                  }`
                }
              >
                <Icon className="h-4 w-4 shrink-0" />
                <span>{item.label}</span>
              </NavLink>
            );
          })}
        </div>

        <div className="pt-2 border-t border-slate-100 dark:border-slate-800/80">
          <button
            type="button"
            onClick={toggleSecondaryNav}
            aria-expanded={secondaryOpen}
            className="flex w-full items-center justify-between rounded-lg px-3 py-1.5 text-left text-[11px] font-semibold uppercase tracking-wider text-slate-500 hover:bg-slate-100/80 hover:text-slate-800 dark:text-slate-400 dark:hover:bg-slate-800/60 dark:hover:text-slate-200 transition cursor-pointer"
          >
            <span className="flex items-center gap-1.5">
              <span>系统与进阶</span>
              {!secondaryOpen && isSecondaryRoute && (
                <span className="inline-block h-1.5 w-1.5 rounded-full bg-indigo-500" aria-hidden />
              )}
            </span>
            <ChevronDown
              className={`h-3.5 w-3.5 text-slate-400 transition-transform duration-150 ${
                secondaryOpen ? 'rotate-180' : ''
              }`}
              aria-hidden
            />
          </button>

          {secondaryOpen && (
            <div className="mt-1 space-y-1">
              {SECONDARY_NAV_ITEMS.map((item) => {
                const Icon = item.icon;
                return (
                  <NavLink
                    key={item.to}
                    to={item.to}
                    end={item.end}
                    onClick={() => setSidebarOpen(false)}
                    className={({ isActive }) =>
                      `flex items-center gap-3 rounded-lg px-3 py-2 text-sm font-medium transition-colors ${
                        isActive
                          ? 'bg-indigo-50 text-indigo-700 dark:bg-indigo-950/70 dark:text-indigo-300'
                          : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900 dark:text-slate-400 dark:hover:bg-slate-800/70 dark:hover:text-slate-100'
                      }`
                    }
                  >
                    <Icon className="h-4 w-4 shrink-0" />
                    <span>{item.label}</span>
                  </NavLink>
                );
              })}
            </div>
          )}
        </div>
      </nav>

      <div className="border-t border-slate-200 p-3 dark:border-slate-800">
        <a
          href="/"
          target="_blank"
          rel="noopener noreferrer"
          onClick={() => setSidebarOpen(false)}
          className="flex items-center justify-between rounded-lg px-3 py-2 text-xs font-medium text-slate-600 hover:bg-slate-100 dark:text-slate-400 dark:hover:bg-slate-800"
        >
          <span>公开状态页</span>
          <ExternalLink className="h-3.5 w-3.5" />
        </a>
      </div>
    </div>
  );

  return (
    <div className="flex min-h-screen overflow-x-clip bg-slate-50 dark:bg-slate-950">
      {/* Desktop Sidebar (fixed so footer links stay anchored at bottom-left on long pages) */}
      <aside className="fixed inset-y-0 left-0 z-30 hidden w-60 border-r border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900 lg:block">
        {navContent}
      </aside>

      {/* Mobile Sidebar */}
      {sidebarOpen && (
        <DialogSurface drawer label="管理菜单" onDismiss={() => setSidebarOpen(false)}>
          <aside className="relative z-10 h-full w-64 max-w-[80vw] bg-white shadow-xl dark:bg-slate-900">
            {navContent}
          </aside>
        </DialogSurface>
      )}

      {/* Main Content */}
      <div className="flex min-w-0 flex-1 flex-col lg:pl-60">
        <header className="sticky top-0 z-20 flex h-14 items-center justify-between gap-2 border-b border-slate-200 bg-white/85 px-3 backdrop-blur dark:border-slate-800 dark:bg-slate-900/85 sm:px-6">
          <div className="flex min-w-0 items-center gap-2.5 sm:gap-3">
            <button
              type="button"
              onClick={() => setSidebarOpen(true)}
              className="shrink-0 rounded-lg p-1.5 text-slate-600 hover:bg-slate-100 lg:hidden dark:text-slate-300 dark:hover:bg-slate-800"
              aria-label="打开菜单"
            >
              <Menu className="h-5 w-5" />
            </button>
            <div className="flex items-center gap-1.5 lg:hidden">
              <div className="flex h-6 w-6 shrink-0 items-center justify-center rounded-md bg-indigo-600 text-white dark:bg-indigo-500">
                <Activity className="h-3.5 w-3.5" />
              </div>
              <span className="hidden truncate text-sm font-bold text-slate-900 min-[370px]:block dark:text-white">
                ShadowOrbit
              </span>
            </div>
            <div className="hidden lg:flex items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
              <span>{isSecondaryRoute ? '系统与进阶' : '日常运维'}</span>
              <span aria-hidden>/</span>
              <span className="font-semibold text-slate-800 dark:text-slate-200">
                {currentNavItem.label}
              </span>
            </div>
          </div>

          <div className="flex shrink-0 items-center gap-1.5 sm:gap-2">
            <Link
              to="/"
              className="btn-secondary hidden md:inline-flex px-2.5 py-1.5 text-xs"
              title="查看公开状态页"
            >
              <ExternalLink className="h-3.5 w-3.5" />
              <span>状态页</span>
            </Link>
            <button
              type="button"
              onClick={openPwModal}
              className="btn-secondary px-2 py-1.5 text-xs sm:px-2.5"
              title="修改管理员密码"
              aria-label="修改密码"
            >
              <KeyRound className="h-3.5 w-3.5" />
              <span className="hidden sm:inline">修改密码</span>
            </button>
            <button
              type="button"
              onClick={toggleTheme}
              className="btn-secondary p-1.5"
              aria-label="切换明暗主题"
            >
              {theme === 'dark' ? <Sun className="h-4 w-4 text-amber-400" /> : <Moon className="h-4 w-4" />}
            </button>
            <button
              type="button"
              onClick={logout}
              className="btn-secondary px-2 py-1.5 text-xs text-rose-600 hover:bg-rose-50 dark:text-rose-400 dark:hover:bg-rose-950/50 sm:px-2.5"
              aria-label="退出登录"
              title="退出登录"
            >
              <LogOut className="h-3.5 w-3.5" />
              <span className="hidden sm:inline">退出登录</span>
            </button>
          </div>
        </header>

        <main className="flex-1 p-3 sm:p-6 lg:p-8">
          <NodeListProvider><Outlet /></NodeListProvider>
        </main>
      </div>

      <Modal
        busy={pwSaving}
        open={pwOpen}
        onClose={closePwModal}
        title="修改管理员密码"
        maxWidthClass="max-w-md"
        footer={
          <>
            <button type="button" data-modal-dismiss className="btn-secondary">
              取消
            </button>
            <button
              type="submit"
              form="change-pw-form"
              disabled={pwSaving}
              className="btn-primary"
            >
              {pwSaving ? '保存中...' : '确认修改'}
            </button>
          </>
        }
      >
        <form id="change-pw-form" onSubmit={handleChangePassword} className="space-y-4">
          <div>
            <label htmlFor="adminlayout-oldpw" className="mb-1 block text-xs font-medium text-slate-700 dark:text-slate-300">
              当前密码
            </label>
            <input id="adminlayout-oldpw"
              type="password"
              className="input-field"
              value={oldPw}
              onChange={(e) => setOldPw(e.target.value)}
              placeholder="请输入当前密码"
              required
            />
          </div>
          <div>
            <label htmlFor="adminlayout-newpw" className="mb-1 block text-xs font-medium text-slate-700 dark:text-slate-300">
              新密码
            </label>
            <input id="adminlayout-newpw"
              type="password"
              className="input-field"
              value={newPw}
              onChange={(e) => setNewPw(e.target.value)}
              placeholder="请输入新密码（建议不少于 8 位）"
              required
            />
          </div>
          <div>
            <label htmlFor="adminlayout-confirmpw" className="mb-1 block text-xs font-medium text-slate-700 dark:text-slate-300">
              确认新密码
            </label>
            <input id="adminlayout-confirmpw"
              type="password"
              className="input-field"
              value={confirmPw}
              onChange={(e) => setConfirmPw(e.target.value)}
              placeholder="请再次输入新密码"
              required
            />
          </div>
        </form>
      </Modal>
    </div>
  );
}

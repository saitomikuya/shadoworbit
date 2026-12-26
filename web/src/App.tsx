import { Component, Suspense, lazy, type ReactNode } from 'react';
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { ThemeProvider } from './contexts/ThemeContext';
import { StatusPage } from './pages/status/StatusPage';

const ToastProvider = lazy(() =>
  import('./contexts/ToastContext').then((m) => ({ default: m.ToastProvider }))
);
const AuthProvider = lazy(() =>
  import('./contexts/AuthContext').then((m) => ({ default: m.AuthProvider }))
);
const LoginPage = lazy(() =>
  import('./pages/admin/LoginPage').then((m) => ({ default: m.LoginPage }))
);
const AdminLayout = lazy(() =>
  import('./pages/admin/AdminLayout').then((m) => ({ default: m.AdminLayout }))
);
const OverviewPage = lazy(() =>
  import('./pages/admin/OverviewPage').then((m) => ({ default: m.OverviewPage }))
);
const NodesPage = lazy(() =>
  import('./pages/admin/NodesPage').then((m) => ({ default: m.NodesPage }))
);
const LBGroupsPage = lazy(() =>
  import('./pages/admin/LBGroupsPage').then((m) => ({ default: m.LBGroupsPage }))
);
const UsersPage = lazy(() =>
  import('./pages/admin/UsersPage').then((m) => ({ default: m.UsersPage }))
);
const TemplatesPage = lazy(() =>
  import('./pages/admin/TemplatesPage').then((m) => ({ default: m.TemplatesPage }))
);
const KernelsPage = lazy(() =>
  import('./pages/admin/KernelsPage').then((m) => ({ default: m.KernelsPage }))
);
const TrafficPage = lazy(() =>
  import('./pages/admin/TrafficPage').then((m) => ({ default: m.TrafficPage }))
);
const SettingsPage = lazy(() =>
  import('./pages/admin/SettingsPage').then((m) => ({ default: m.SettingsPage }))
);

class RouteErrorBoundary extends Component<{ children: ReactNode }, { failed: boolean }> {
  state = { failed: false };
  static getDerivedStateFromError() {
    return { failed: true };
  }
  render() {
    if (this.state.failed) {
      return (
        <main className="flex min-h-screen items-center justify-center bg-slate-50 p-4 dark:bg-slate-950">
          <section className="card max-w-sm space-y-3 p-6 text-center">
            <h1 className="text-base font-bold text-slate-900 dark:text-white">页面加载异常</h1>
            <p className="text-xs text-slate-600 dark:text-slate-300">可能因版本更新导致资源过期，请刷新页面。</p>
            <button type="button" className="btn-primary" onClick={() => window.location.reload()}>
              刷新页面
            </button>
          </section>
        </main>
      );
    }
    return this.props.children;
  }
}

function RouteLoading({ label = '正在加载页面...' }: { label?: string }) {
  return (
    <div className="flex min-h-[40vh] items-center justify-center text-sm text-slate-500 dark:text-slate-400">
      {label}
    </div>
  );
}

const AdminGate = lazy(() =>
  import('./contexts/AuthContext').then(({ useAuth }) => ({
    default: function InnerAdminGate() {
      const { loading, isAuthenticated, unavailable, offline, refreshSession } = useAuth();
      if (unavailable) {
        return (
          <main className="flex min-h-screen items-center justify-center bg-slate-50 p-4 dark:bg-slate-950">
            <section className="card max-w-md space-y-4 p-6">
              <h1 className="text-lg font-bold">暂时无法验证登录状态</h1>
              <p role="status" className="text-sm text-slate-600 dark:text-slate-300">管理操作已暂停。请检查网络或面板服务，恢复后可继续验证。</p>
              <button className="btn-primary" type="button" onClick={() => void refreshSession()}>重新验证</button>
            </section>
          </main>
        );
      }
      if (loading) {
        return (
          <div className="flex min-h-screen items-center justify-center bg-slate-50 text-sm text-slate-500 dark:bg-slate-950 dark:text-slate-400">
            正在验证登录状态...
          </div>
        );
      }
      if (!isAuthenticated) {
        return (
          <Suspense fallback={<RouteLoading label="正在加载登录页..." />}>
            <LoginPage />
          </Suspense>
        );
      }
      return (
        <>
          {offline && (
            <div role="status" className="bg-amber-500 px-3 py-1.5 text-center text-xs font-medium text-white">
              网络已断开，当前编辑内容已保留，恢复连接后自动同步。
            </div>
          )}
          <Suspense fallback={<RouteLoading label="正在加载管理后台..." />}>
            <AdminLayout />
          </Suspense>
        </>
      );
    },
  }))
);

export function App() {
  return (
    <ThemeProvider>
      <RouteErrorBoundary>
        <BrowserRouter>
          <Routes>
            <Route path="/" element={<StatusPage />} />
            <Route
              path="/admin"
              element={
                <Suspense fallback={<RouteLoading label="正在加载管理后台..." />}>
                  <ToastProvider>
                    <AuthProvider>
                      <AdminGate />
                    </AuthProvider>
                  </ToastProvider>
                </Suspense>
              }
            >
              <Route index element={<Suspense fallback={<RouteLoading />}><OverviewPage /></Suspense>} />
              <Route path="nodes" element={<Suspense fallback={<RouteLoading />}><NodesPage /></Suspense>} />
              <Route path="lb-groups" element={<Suspense fallback={<RouteLoading />}><LBGroupsPage /></Suspense>} />
              <Route path="users" element={<Suspense fallback={<RouteLoading />}><UsersPage /></Suspense>} />
              <Route path="dns-rules" element={<Navigate to="/admin/settings?tab=dns-rules" replace />} />
              <Route path="templates" element={<Suspense fallback={<RouteLoading />}><TemplatesPage /></Suspense>} />
              <Route path="kernels" element={<Suspense fallback={<RouteLoading />}><KernelsPage /></Suspense>} />
              <Route path="webhooks" element={<Navigate to="/admin/settings?tab=webhooks" replace />} />
              <Route path="traffic" element={<Suspense fallback={<RouteLoading />}><TrafficPage /></Suspense>} />
              <Route path="settings" element={<Suspense fallback={<RouteLoading />}><SettingsPage /></Suspense>} />
              <Route path="*" element={<Navigate to="/admin" replace />} />
            </Route>
            <Route path="*" element={<Navigate to="/" replace />} />
          </Routes>
        </BrowserRouter>
      </RouteErrorBoundary>
    </ThemeProvider>
  );
}

export default App;

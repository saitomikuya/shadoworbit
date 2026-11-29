import { Suspense, lazy } from 'react';
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { ThemeProvider } from './contexts/ThemeContext';
import { ToastProvider } from './contexts/ToastContext';
import { AuthProvider, useAuth } from './contexts/AuthContext';
import { StatusPage } from './pages/status/StatusPage';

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

function RouteLoading({ label = '正在加载页面...' }: { label?: string }) {
  return (
    <div className="flex min-h-[40vh] items-center justify-center text-sm text-slate-500 dark:text-slate-400">
      {label}
    </div>
  );
}

function AdminGate() {
  const { loading, isAuthenticated } = useAuth();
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
    <Suspense fallback={<RouteLoading label="正在加载管理后台..." />}>
      <AdminLayout />
    </Suspense>
  );
}

export function App() {
  return (
    <ThemeProvider>
      <ToastProvider>
        <AuthProvider>
          <BrowserRouter>
            <Routes>
              <Route path="/" element={<StatusPage />} />
              <Route path="/admin" element={<AdminGate />}>
                <Route
                  index
                  element={
                    <Suspense fallback={<RouteLoading />}>
                      <OverviewPage />
                    </Suspense>
                  }
                />
                <Route
                  path="nodes"
                  element={
                    <Suspense fallback={<RouteLoading />}>
                      <NodesPage />
                    </Suspense>
                  }
                />
                <Route
                  path="lb-groups"
                  element={
                    <Suspense fallback={<RouteLoading />}>
                      <LBGroupsPage />
                    </Suspense>
                  }
                />
                <Route
                  path="users"
                  element={
                    <Suspense fallback={<RouteLoading />}>
                      <UsersPage />
                    </Suspense>
                  }
                />
                <Route path="dns-rules" element={<Navigate to="/admin/settings?tab=dns-rules" replace />} />
                <Route
                  path="templates"
                  element={
                    <Suspense fallback={<RouteLoading />}>
                      <TemplatesPage />
                    </Suspense>
                  }
                />
                <Route
                  path="kernels"
                  element={
                    <Suspense fallback={<RouteLoading />}>
                      <KernelsPage />
                    </Suspense>
                  }
                />
                <Route path="webhooks" element={<Navigate to="/admin/settings?tab=webhooks" replace />} />
                <Route
                  path="traffic"
                  element={
                    <Suspense fallback={<RouteLoading />}>
                      <TrafficPage />
                    </Suspense>
                  }
                />
                <Route
                  path="settings"
                  element={
                    <Suspense fallback={<RouteLoading />}>
                      <SettingsPage />
                    </Suspense>
                  }
                />
                <Route path="*" element={<Navigate to="/admin" replace />} />
              </Route>
              <Route path="*" element={<Navigate to="/" replace />} />
            </Routes>
          </BrowserRouter>
        </AuthProvider>
      </ToastProvider>
    </ThemeProvider>
  );
}

export default App;

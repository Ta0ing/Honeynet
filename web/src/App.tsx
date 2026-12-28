import { lazy, Suspense, type ReactNode } from 'react';
import { Navigate, Route, Routes, useNavigate } from 'react-router-dom';
import { Button, Result } from '@arco-design/web-react';
import { useAuth } from './store';
const Login = lazy(() => import('./pages/Login'));
const ConsoleLayout = lazy(() => import('./components/ConsoleLayout'));

const Dashboard = lazy(() => import('./pages/Dashboard'));
const Nodes = lazy(() => import('./pages/Nodes'));
const Pots = lazy(() => import('./pages/Pots'));
const Templates = lazy(() => import('./pages/Templates'));
const Decoys = lazy(() => import('./pages/Decoys'));
const Events = lazy(() => import('./pages/Events'));
const Alerts = lazy(() => import('./pages/Alerts'));
const Assets = lazy(() => import('./pages/Assets'));
const Intel = lazy(() => import('./pages/Intel'));
const System = lazy(() => import('./pages/System'));
const Releases = lazy(() => import('./pages/Releases'));
const Scanners = lazy(() => import('./pages/Scanners'));
const Credentials = lazy(() => import('./pages/Credentials'));
const Reports = lazy(() => import('./pages/Reports'));
const Services = lazy(() => import('./pages/Services'));
const Steering = lazy(() => import('./pages/Steering'));
const SecurityScreen = lazy(() => import('./pages/SecurityScreen'));
const DetectionRules = lazy(() => import('./pages/DetectionRules'));
const AIAnalysis = lazy(() => import('./pages/AIAnalysis'));
const PlatformConfig = lazy(() => import('./pages/PlatformConfig'));

function AdminOnly({ children }: { children: ReactNode }) {
  const role = useAuth((state) => state.user?.role);
  return role === 'admin' ? children : <Navigate to="/forbidden" replace />;
}

function RouteFallback() {
  return (
    <div className="route-loading" role="status" aria-live="polite">
      <span className="route-loading-spinner" aria-hidden="true" />
      <span>正在加载…</span>
    </div>
  );
}

export default function App() {
  const token = useAuth((s) => s.token);
  const navigate = useNavigate();
  if (!token) {
    return (
      <Routes>
        <Route path="/login" element={<Suspense fallback={<RouteFallback />}><Login /></Suspense>} />
        <Route path="*" element={<Navigate to="/login" replace />} />
      </Routes>
    );
  }
  return (
    <Routes>
      <Route path="/" element={<Navigate to="/dashboard" replace />} />
      <Route path="/screen" element={<Suspense fallback={<RouteFallback />}><SecurityScreen /></Suspense>} />
      <Route element={<Suspense fallback={<RouteFallback />}><ConsoleLayout /></Suspense>}>
        <Route path="/dashboard" element={<Dashboard />} />
        <Route path="/nodes" element={<Nodes />} />
        <Route path="/steering" element={<Steering />} />
        <Route path="/releases" element={<Releases />} />
        <Route path="/pots" element={<Pots />} />
        <Route path="/templates" element={<Templates />} />
        <Route path="/decoys" element={<Decoys />} />
        <Route path="/events" element={<Events />} />
        <Route path="/scanners" element={<Scanners />} />
        <Route path="/credentials" element={<Credentials />} />
        <Route path="/reports" element={<Reports />} />
        <Route path="/services" element={<Services />} />
        <Route path="/alerts" element={<Alerts />} />
        <Route path="/detection-rules" element={<DetectionRules />} />
        <Route path="/ai" element={<AIAnalysis />} />
        <Route path="/intel" element={<Intel />} />
        <Route path="/assets" element={<Assets />} />
        <Route path="/system" element={<System />} />
        <Route path="/platform-config" element={<AdminOnly><PlatformConfig /></AdminOnly>} />
      </Route>
      <Route path="/forbidden" element={<Result status="403" title="没有访问权限" subTitle="当前账号没有执行此操作的权限。"><Button type="primary" onClick={() => navigate('/dashboard')}>返回首页</Button></Result>} />
      <Route path="*" element={<Result status="404" title="页面不存在" subTitle="地址可能已变更或页面已经移除。"><Button type="primary" onClick={() => navigate('/dashboard')}>返回首页</Button></Result>} />
    </Routes>
  );
}

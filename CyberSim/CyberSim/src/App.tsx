import React, { Suspense, lazy } from 'react';
import { BrowserRouter, Routes, Route, Navigate } from 'react-router-dom';
import { Layout } from '@/components/Layout';

const Library = lazy(() =>
  import('@/pages/Library').then((m) => ({ default: m.Library }))
);
const Lab = lazy(() => import('@/pages/Lab').then((m) => ({ default: m.Lab })));
const Progress = lazy(() =>
  import('@/pages/Progress').then((m) => ({ default: m.Progress }))
);
const CaseStudies = lazy(() =>
  import('@/pages/CaseStudies').then((m) => ({ default: m.CaseStudies }))
);
const Results = lazy(() =>
  import('@/pages/Results').then((m) => ({ default: m.Results }))
);
const Defender = lazy(() =>
  import('@/pages/Defender').then((m) => ({ default: m.Defender }))
);
const Instructor = lazy(() =>
  import('@/pages/Instructor').then((m) => ({ default: m.Instructor }))
);
const Sandbox = lazy(() =>
  import('@/pages/Sandbox').then((m) => ({ default: m.Sandbox }))
);

const RouteLoadingFallback: React.FC = () => (
  <div className="flex flex-col items-center justify-center min-h-[55vh] gap-3 text-slate-300">
    <div className="w-9 h-9 rounded-full border-2 border-info/30 border-t-info animate-spin" />
    <span className="font-mono text-xs uppercase tracking-wider text-info">
      Loading CyberSim Module...
    </span>
  </div>
);

export const App: React.FC = () => {
  return (
    <BrowserRouter>
      <Layout>
        <Suspense fallback={<RouteLoadingFallback />}>
          <Routes>
            <Route path="/" element={<Library />} />
            <Route path="/lab/:id" element={<Lab />} />
            <Route path="/lab" element={<Navigate to="/lab/sqli" replace />} />
            <Route path="/results" element={<Results />} />
            <Route path="/defender" element={<Defender />} />
            <Route path="/sandbox" element={<Sandbox />} />
            <Route path="/instructor" element={<Instructor />} />
            <Route path="/progress" element={<Progress />} />
            <Route path="/case-studies" element={<CaseStudies />} />
            <Route path="*" element={<Navigate to="/" replace />} />
          </Routes>
        </Suspense>
      </Layout>
    </BrowserRouter>
  );
};

export default App;

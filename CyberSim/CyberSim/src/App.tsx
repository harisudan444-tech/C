import React from 'react';
import { BrowserRouter, Routes, Route, Navigate } from 'react-router-dom';
import { Layout } from '@/components/Layout';
import { Library } from '@/pages/Library';
import { Lab } from '@/pages/Lab';
import { Progress } from '@/pages/Progress';
import { CaseStudies } from '@/pages/CaseStudies';
import { Results } from '@/pages/Results';
import { Defender } from '@/pages/Defender';
import { Instructor } from '@/pages/Instructor';
import { Sandbox } from '@/pages/Sandbox';

export const App: React.FC = () => {
  return (
    <BrowserRouter>
      <Layout>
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
      </Layout>
    </BrowserRouter>
  );
};

export default App;

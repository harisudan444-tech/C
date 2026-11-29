import React, { useState } from 'react';
import { Database, Activity, Radio, FileText } from 'lucide-react';
import { QueryBuilderView } from './QueryBuilderView';
import { AttackTimeline } from './AttackTimeline';
import { MetricsChart } from './MetricsChart';
import { LogViewer } from './LogViewer';
import { MemoryView } from './MemoryView';
import { useLabStore } from '@/store/useLabStore';

export const VisualizerPanel: React.FC = () => {
  const { currentScenario } = useLabStore();
  const [activeTab, setActiveTab] = useState<'target' | 'timeline' | 'metrics' | 'logs'>('target');

  const targetType = currentScenario?.target.type || 'web';

  return (
    <div className="h-full flex flex-col bg-cyber-panel border border-cyber-border rounded-xl p-3 overflow-hidden">
      {/* Tabs Bar */}
      <div className="flex items-center gap-1.5 pb-2 mb-2 border-b border-cyber-border overflow-x-auto shrink-0">
        <button
          onClick={() => setActiveTab('target')}
          className={`flex items-center gap-1.5 px-2.5 py-1 rounded-lg text-xs font-semibold transition-all ${
            activeTab === 'target'
              ? 'bg-info/20 text-info border border-info/40'
              : 'text-slate-400 hover:text-white hover:bg-cyber-card'
          }`}
        >
          <Database className="w-3.5 h-3.5" />
          <span>{targetType === 'memory' ? 'Memory' : targetType === 'network' ? 'Network' : 'Query AST'}</span>
        </button>

        <button
          onClick={() => setActiveTab('timeline')}
          className={`flex items-center gap-1.5 px-2.5 py-1 rounded-lg text-xs font-semibold transition-all ${
            activeTab === 'timeline'
              ? 'bg-info/20 text-info border border-info/40'
              : 'text-slate-400 hover:text-white hover:bg-cyber-card'
          }`}
        >
          <Radio className="w-3.5 h-3.5" />
          <span>Timeline</span>
        </button>

        <button
          onClick={() => setActiveTab('metrics')}
          className={`flex items-center gap-1.5 px-2.5 py-1 rounded-lg text-xs font-semibold transition-all ${
            activeTab === 'metrics'
              ? 'bg-info/20 text-info border border-info/40'
              : 'text-slate-400 hover:text-white hover:bg-cyber-card'
          }`}
        >
          <Activity className="w-3.5 h-3.5" />
          <span>Metrics</span>
        </button>

        <button
          onClick={() => setActiveTab('logs')}
          className={`flex items-center gap-1.5 px-2.5 py-1 rounded-lg text-xs font-semibold transition-all ${
            activeTab === 'logs'
              ? 'bg-info/20 text-info border border-info/40'
              : 'text-slate-400 hover:text-white hover:bg-cyber-card'
          }`}
        >
          <FileText className="w-3.5 h-3.5" />
          <span>Logs</span>
        </button>
      </div>

      {/* Visualizer Body */}
      <div className="flex-1 overflow-hidden">
        {activeTab === 'target' && (
          targetType === 'network' ? (
            <MetricsChart />
          ) : targetType === 'memory' ? (
            <MemoryView />
          ) : (
            <QueryBuilderView />
          )
        )}
        {activeTab === 'timeline' && <AttackTimeline />}
        {activeTab === 'metrics' && <MetricsChart />}
        {activeTab === 'logs' && <LogViewer />}
      </div>
    </div>
  );
};

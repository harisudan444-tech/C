import React, { useMemo, useState } from 'react';
import {
  BookOpen,
  Compass,
  Cpu,
  Plus,
  Search,
  Sparkles,
  X,
} from 'lucide-react';
import { EQUIPMENT_CATALOG, HardwareType } from '@/simulation/networkEngine';
import { getHardwareKnowledge } from '@/data/hardwareCatalog';
import { HardwareNodeSvg } from './HardwareNodeSvg';

export type GuideHighlightTarget =
  | 'palette'
  | 'canvas'
  | 'controls'
  | 'drawer-config'
  | 'drawer-sniffer';

interface TopologyGuideDrawerProps {
  isOpen: boolean;
  onClose: () => void;
  onPlaceEquipment: (type: HardwareType) => void;
  onHighlightTarget: (target: GuideHighlightTarget) => void;
}

const SETUP_STEPS: {
  step: number;
  title: string;
  summary: string;
  details: string;
  target: GuideHighlightTarget;
  targetLabel: string;
}[] = [
  {
    step: 1,
    title: 'Place & Position Hardware on the Grid',
    summary: 'Drag chassis cards from the left palette or click to auto-place on the 20px snap grid.',
    details:
      'Use mouse-wheel zoom (40%–200%) centered on your cursor, Space + Left-Drag to pan, and double-click any hostname to rename it inline. Press Delete or Backspace to remove a selected node.',
    target: 'palette',
    targetLabel: 'Highlight Palette',
  },
  {
    step: 2,
    title: 'Wire Port-to-Port Cables & Align Subnets',
    summary: 'Drag from any interface pill (e.g., eth0, trust0, vip0) onto another device port.',
    details:
      'Choose Fiber (10G), Ethernet (1G), or IPsec VPN cable media in the top bar. Click any cable link to inspect or disconnect it, and verify IPv4/CIDR & VLAN alignment in Appliance Config.',
    target: 'canvas',
    targetLabel: 'Highlight Canvas',
  },
  {
    step: 3,
    title: 'Configure Firewall ACLs & Security Policies',
    summary: 'Select a Firewall, WAF, VPN Gateway, or Load Balancer and open Appliance Config.',
    details:
      'Toggle OWASP SQLi/XSS protection, Drop External :5432, IMDSv1 SSRF blocking, or DPI Anomaly inspection, and add ordered ALLOW / DENY / ALERT CIDR rules.',
    target: 'drawer-config',
    targetLabel: 'Highlight Config Tab',
  },
  {
    step: 4,
    title: 'Run Real-Time or Step-by-Step Simulations',
    summary: 'Inject HTTPS, SQLI, XSS, SSRF, C2_BEACON, or SYN_FLOOD packets from the PDU Injector.',
    details:
      'Switch between Real-Time Play (0.5x / 1x / 2x), Step (+1 Hop), and Auto-Traffic mode. Watch animated packets travel across hops and deflect with a shield ripple when blocked.',
    target: 'controls',
    targetLabel: 'Highlight Sim Controls',
  },
  {
    step: 5,
    title: 'Inspect PDU Frames, CLI & Telemetry Overlays',
    summary: 'Audit live frames in the Wireshark Sniffer, run ping/iptables in Device CLI, or enable overlays.',
    details:
      'Toggle Link Load & Latency or Blast-Radius & Exposure Analyzer in the top-right canvas HUD, and monitor per-port RX/TX/Dropped counters in the Interface & Link Matrix tab.',
    target: 'drawer-sniffer',
    targetLabel: 'Highlight Drawer',
  },
];

export const TopologyGuideDrawer: React.FC<TopologyGuideDrawerProps> = ({
  isOpen,
  onClose,
  onPlaceEquipment,
  onHighlightTarget,
}) => {
  const [activeTab, setActiveTab] = useState<'guide' | 'encyclopedia'>('guide');
  const [search, setSearch] = useState('');

  const filteredDevices = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return EQUIPMENT_CATALOG;
    return EQUIPMENT_CATALOG.filter(
      (d) =>
        d.name.toLowerCase().includes(q) ||
        d.model.toLowerCase().includes(q) ||
        d.osiLayer.toLowerCase().includes(q) ||
        d.recommendedZone.toLowerCase().includes(q) ||
        d.description.toLowerCase().includes(q)
    );
  }, [search]);

  if (!isOpen) return null;

  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-black/50 backdrop-blur-sm">
      <div className="w-full max-w-2xl h-full bg-cyber-panel border-l border-cyber-border flex flex-col shadow-2xl">
        {/* Drawer Header */}
        <div className="px-5 py-4 bg-cyber-card border-b border-cyber-border flex items-center justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <BookOpen className="w-5 h-5 text-info" />
            <div>
              <h2 className="text-sm font-bold text-white">
                Cyber Range Setup Guide &amp; Hardware Encyclopedia
              </h2>
              <p className="text-[11px] text-slate-400">
                Interactive topology walkthrough &amp; 12-appliance OSI/defense reference
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="p-1.5 rounded-lg bg-cyber-panel border border-cyber-border text-slate-300 hover:text-white"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* Drawer Tabs */}
        <div className="px-5 py-2.5 bg-cyber-card/60 border-b border-cyber-border flex gap-2 text-xs">
          <button
            type="button"
            onClick={() => setActiveTab('guide')}
            className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg font-bold transition-all ${
              activeTab === 'guide'
                ? 'bg-info text-white light-pill-active'
                : 'bg-cyber-panel border border-cyber-border text-slate-300 light-pill'
            }`}
          >
            <Compass className="w-3.5 h-3.5" />
            <span>Step-by-Step Setup Guide (5)</span>
          </button>
          <button
            type="button"
            onClick={() => setActiveTab('encyclopedia')}
            className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg font-bold transition-all ${
              activeTab === 'encyclopedia'
                ? 'bg-info text-white light-pill-active'
                : 'bg-cyber-panel border border-cyber-border text-slate-300 light-pill'
            }`}
          >
            <Cpu className="w-3.5 h-3.5" />
            <span>Hardware Encyclopedia ({EQUIPMENT_CATALOG.length})</span>
          </button>
        </div>

        {/* Drawer Body */}
        <div className="flex-1 overflow-y-auto p-5 space-y-4">
          {activeTab === 'guide' ? (
            <div className="space-y-3">
              {SETUP_STEPS.map((s) => (
                <div
                  key={s.step}
                  className="p-4 rounded-xl bg-cyber-card border border-cyber-border space-y-2 light-subpanel"
                >
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <span className="w-6 h-6 rounded-full bg-info/20 border border-info/40 text-info font-mono text-xs font-bold flex items-center justify-center">
                        {s.step}
                      </span>
                      <h3 className="text-xs font-bold text-white">{s.title}</h3>
                    </div>
                    <button
                      type="button"
                      onClick={() => onHighlightTarget(s.target)}
                      className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-info/15 border border-info/40 text-info hover:bg-info/25 text-[11px] font-semibold"
                    >
                      <Sparkles className="w-3 h-3" />
                      <span>{s.targetLabel}</span>
                    </button>
                  </div>
                  <p className="text-xs font-semibold text-slate-200">{s.summary}</p>
                  <p className="text-[11px] text-slate-400 leading-relaxed">{s.details}</p>
                </div>
              ))}
            </div>
          ) : (
            <div className="space-y-3">
              <div className="relative">
                <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
                <input
                  type="text"
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  placeholder="Search by device, OSI layer (L2-L7), or zone (DMZ, WAN, LAN)..."
                  className="w-full pl-9 pr-3 py-2 rounded-lg bg-cyber-card border border-cyber-border text-xs text-white"
                />
              </div>

              <div className="grid grid-cols-1 gap-3">
                {filteredDevices.map((dev) => (
                  <div
                    key={dev.type}
                    className="p-3.5 rounded-xl bg-cyber-card border border-cyber-border space-y-2 light-subpanel"
                  >
                    <div className="flex items-start justify-between gap-3">
                      <div className="flex items-center gap-3">
                        <HardwareNodeSvg type={dev.type} />
                        <div>
                          <div className="text-xs font-bold text-white">{dev.name}</div>
                          <div className="text-[10px] font-mono text-slate-400">
                            {dev.model} • {dev.osiLayer}
                          </div>
                        </div>
                      </div>
                      <button
                        type="button"
                        onClick={() => onPlaceEquipment(dev.type)}
                        className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-info text-white text-[11px] font-bold hover:bg-info/90 shrink-0"
                      >
                        <Plus className="w-3 h-3" />
                        <span>Place on Canvas</span>
                      </button>
                    </div>

                    <p className="text-[11px] text-slate-300 leading-relaxed">
                      {getHardwareKnowledge(dev.type).whatItDoes}
                    </p>
                    <p className="text-[11px] text-emerald-300/90 leading-relaxed">
                      <strong>Security Purpose:</strong> {getHardwareKnowledge(dev.type).securityPurpose}
                    </p>

                    <div className="flex flex-wrap gap-1.5 text-[10px] font-mono">
                      <span className="px-2 py-0.5 rounded bg-cyber-panel border border-cyber-border text-info">
                        Zone: {dev.recommendedZone}
                      </span>
                      <span className="px-2 py-0.5 rounded bg-cyber-panel border border-cyber-border text-amber-300">
                        {getHardwareKnowledge(dev.type).keyPortsAndProtocols}
                      </span>
                      <span className="px-2 py-0.5 rounded bg-cyber-panel border border-cyber-border text-rose-300">
                        Threats: {dev.commonVectors.join(' • ')}
                      </span>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};

import React, { useEffect, useState } from 'react';
import { Shield, X } from 'lucide-react';
import {
  isValidCidr,
  isValidIpv4,
  NetworkNode,
} from '@/simulation/networkEngine';
import {
  DEFAULT_WASM_PACKET_SCRIPT,
  DEFAULT_XDP_CONFIG,
  XDP_ELIGIBLE_NODE_TYPES,
} from '@/simulation/wasmPacketHook';

interface QuickNodePropertyModalProps {
  node: NetworkNode;
  onClose: () => void;
  onApply: (patch: Partial<NetworkNode>) => void;
}

export const QuickNodePropertyModal: React.FC<QuickNodePropertyModalProps> = ({
  node,
  onClose,
  onApply,
}) => {
  const [hostname, setHostname] = useState(node.hostname);
  const [ip, setIp] = useState(node.ip);
  const [cidr, setCidr] = useState(node.cidr);
  const [vlan, setVlan] = useState(node.vlan || '');
  const [portsText, setPortsText] = useState(node.listeningPorts.join(', '));
  const [defenseActive, setDefenseActive] = useState(
    Boolean(node.wasmActive || node.policies.blockOwaspSqliXss || node.policies.enableDpi)
  );
  const [xdpActive, setXdpActive] = useState(Boolean(node.xdpActive));
  const [mtlsEnabled, setMtlsEnabled] = useState(Boolean(node.mtlsEnabled));
  const [haStandby, setHaStandby] = useState(node.haRole === 'STANDBY');
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [onClose]);

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const cleanIp = ip.trim();
    const cleanCidr = cidr.trim();
    if (!isValidIpv4(cleanIp)) {
      setError('Enter a valid IPv4 address (e.g. 10.0.10.20).');
      return;
    }
    if (!isValidCidr(cleanCidr)) {
      setError('Enter a valid CIDR subnet (e.g. 10.0.10.0/24).');
      return;
    }

    const parsedPorts = portsText
      .split(',')
      .map((s) => Number(s.trim()))
      .filter((n) => Number.isInteger(n) && n >= 1 && n <= 65535);

    onApply({
      hostname: hostname.trim() || node.hostname,
      ip: cleanIp,
      cidr: cleanCidr,
      vlan: vlan.trim() || undefined,
      listeningPorts: Array.from(new Set(parsedPorts)),
      wasmActive: defenseActive ? true : false,
      wasmScript: node.wasmScript || DEFAULT_WASM_PACKET_SCRIPT,
      xdpActive: XDP_ELIGIBLE_NODE_TYPES.has(node.type) ? xdpActive : node.xdpActive,
      xdpConfig:
        xdpActive && !node.xdpConfig ? { ...DEFAULT_XDP_CONFIG } : node.xdpConfig,
      mtlsEnabled,
      spiffeId:
        mtlsEnabled && !node.spiffeId
          ? `spiffe://cybersim.local/ns/prod/sa/${node.type}`
          : node.spiffeId,
      haGroupId: haStandby ? node.haGroupId || 'vrrp-1' : node.haGroupId,
      haRole: haStandby ? 'STANDBY' : node.haGroupId ? 'ACTIVE' : node.haRole,
      policies: {
        ...node.policies,
        blockOwaspSqliXss: defenseActive,
        enableDpi: defenseActive,
      },
    });
    onClose();
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/55 backdrop-blur-sm p-4"
      onMouseDown={onClose}
    >
      <form
        onSubmit={handleSubmit}
        onMouseDown={(e) => e.stopPropagation()}
        className="w-full max-w-md rounded-2xl bg-cyber-panel border border-info/50 p-4 space-y-3 shadow-2xl text-xs"
      >
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-2 font-bold text-white">
            <Shield className="w-4 h-4 text-info" />
            <span>Quick Device Properties — {node.hostname}</span>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close device properties"
            className="p-1 text-slate-400 hover:text-white"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="grid grid-cols-2 gap-2.5">
          <label className="col-span-2 space-y-1">
            <span className="text-[10px] font-mono uppercase text-slate-400">
              Device Label / Hostname
            </span>
            <input
              type="text"
              value={hostname}
              onChange={(e) => setHostname(e.target.value)}
              className="w-full px-2.5 py-1.5 rounded-lg bg-cyber-card border border-cyber-border text-white font-mono"
            />
          </label>
          <label className="space-y-1">
            <span className="text-[10px] font-mono uppercase text-slate-400">IPv4 Address</span>
            <input
              type="text"
              value={ip}
              onChange={(e) => setIp(e.target.value)}
              className="w-full px-2.5 py-1.5 rounded-lg bg-cyber-card border border-cyber-border text-cyan-200 font-mono"
            />
          </label>
          <label className="space-y-1">
            <span className="text-[10px] font-mono uppercase text-slate-400">CIDR Subnet</span>
            <input
              type="text"
              value={cidr}
              onChange={(e) => setCidr(e.target.value)}
              className="w-full px-2.5 py-1.5 rounded-lg bg-cyber-card border border-cyber-border text-cyan-200 font-mono"
            />
          </label>
          <label className="space-y-1">
            <span className="text-[10px] font-mono uppercase text-slate-400">VLAN ID</span>
            <input
              type="text"
              value={vlan}
              placeholder="e.g. VLAN 10"
              onChange={(e) => setVlan(e.target.value)}
              className="w-full px-2.5 py-1.5 rounded-lg bg-cyber-card border border-cyber-border text-amber-200 font-mono"
            />
          </label>
          <label className="space-y-1">
            <span className="text-[10px] font-mono uppercase text-slate-400">
              Open Ports (comma-sep)
            </span>
            <input
              type="text"
              value={portsText}
              placeholder="80, 443, 22"
              onChange={(e) => setPortsText(e.target.value)}
              className="w-full px-2.5 py-1.5 rounded-lg bg-cyber-card border border-cyber-border text-amber-200 font-mono"
            />
          </label>
        </div>

        <div className="space-y-1.5 pt-1">
          <div className="text-[10px] font-mono uppercase text-slate-400">Security Toggles</div>
          <div className="grid grid-cols-2 gap-2">
            <label className="flex items-center justify-between p-2 rounded-lg bg-cyber-card border border-cyber-border cursor-pointer light-subpanel">
              <span className="text-[11px] text-slate-200">Firewall/WAF + Wasm</span>
              <input
                type="checkbox"
                checked={defenseActive}
                onChange={(e) => setDefenseActive(e.target.checked)}
              />
            </label>
            <label className="flex items-center justify-between p-2 rounded-lg bg-cyber-card border border-cyber-border cursor-pointer light-subpanel">
              <span className="text-[11px] text-slate-200">eBPF XDP Fast-Path</span>
              <input
                type="checkbox"
                checked={xdpActive}
                disabled={!XDP_ELIGIBLE_NODE_TYPES.has(node.type)}
                onChange={(e) => setXdpActive(e.target.checked)}
              />
            </label>
            <label className="flex items-center justify-between p-2 rounded-lg bg-cyber-card border border-cyber-border cursor-pointer light-subpanel">
              <span className="text-[11px] text-slate-200">SPIFFE mTLS</span>
              <input
                type="checkbox"
                checked={mtlsEnabled}
                onChange={(e) => setMtlsEnabled(e.target.checked)}
              />
            </label>
            <label className="flex items-center justify-between p-2 rounded-lg bg-cyber-card border border-cyber-border cursor-pointer light-subpanel">
              <span className="text-[11px] text-slate-200">HA Standby Role</span>
              <input
                type="checkbox"
                checked={haStandby}
                onChange={(e) => setHaStandby(e.target.checked)}
              />
            </label>
          </div>
        </div>

        {error && <div className="text-rose-400 font-mono text-[11px]">{error}</div>}

        <div className="flex items-center justify-end gap-2 pt-1">
          <button
            type="button"
            onClick={onClose}
            className="px-3 py-1.5 rounded-lg bg-cyber-card border border-cyber-border text-slate-300 hover:text-white"
          >
            Cancel
          </button>
          <button
            type="submit"
            className="px-3.5 py-1.5 rounded-lg bg-info hover:bg-info/90 text-white font-bold"
          >
            Apply &amp; Close
          </button>
        </div>
      </form>
    </div>
  );
};

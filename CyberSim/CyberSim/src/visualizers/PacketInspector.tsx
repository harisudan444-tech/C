import React from 'react';
import { X, Layers, Shield, ShieldAlert, Cpu, Network, ArrowRight } from 'lucide-react';
import { useUIStore } from '@/store/useUIStore';

export const PacketInspector: React.FC = () => {
  const { isPacketInspectorOpen, setPacketInspectorOpen, selectedPacket } = useUIStore();

  if (!isPacketInspectorOpen) return null;

  const pkt = (selectedPacket as {
    protocol?: string;
    from?: string;
    to?: string;
    srcIp?: string;
    dstIp?: string;
    srcMac?: string;
    dstMac?: string;
    srcPort?: number;
    dstPort?: number;
    tcpFlags?: string[];
    payload?: string;
    malicious?: boolean;
    blocked?: boolean;
  }) || {
    protocol: 'TCP',
    from: 'attacker',
    to: 'web-server',
    srcIp: '192.168.1.100',
    dstIp: '192.168.1.50',
    srcMac: '00:0c:29:aa:bb:cc',
    dstMac: '00:50:56:01:02:03',
    srcPort: 54321,
    dstPort: 80,
    tcpFlags: ['SYN', 'ACK'],
    payload: 'GET / HTTP/1.1\\r\\nHost: internal.local\\r\\nUser-Agent: Mozilla/5.0...',
    malicious: true,
    blocked: false,
  };

  return (
    <aside className="fixed right-0 top-14 bottom-12 w-88 md:w-96 bg-cyber-panel/95 backdrop-blur-md border-l border-cyber-border shadow-2xl z-40 p-4 flex flex-col font-mono text-xs animate-in slide-in-from-right duration-200 select-text">
      {/* Drawer Header */}
      <div className="flex items-center justify-between pb-3 border-b border-cyber-border mb-3 shrink-0">
        <div className="flex items-center gap-2 font-bold text-white text-xs">
          <Layers className="w-4 h-4 text-info" />
          <span>Deep Packet Inspector (Layers 2–7)</span>
        </div>
        <button
          onClick={() => setPacketInspectorOpen(false)}
          className="p-1 rounded hover:bg-cyber-card text-slate-400 hover:text-white transition-colors"
          title="Close Inspector"
        >
          <X className="w-4 h-4" />
        </button>
      </div>

      {/* Security Status Tag */}
      <div className="mb-3 shrink-0">
        {pkt.blocked ? (
          <div className="p-2 rounded bg-defender/15 border border-defender/30 flex items-center gap-2 text-defender text-[11px] font-bold">
            <Shield className="w-4 h-4 text-defender shrink-0" />
            <span>PACKET DROPPED BY ACTIVE FIREWALL / ACL</span>
          </div>
        ) : pkt.malicious ? (
          <div className="p-2 rounded bg-attacker/15 border border-attacker/40 flex items-center gap-2 text-red-300 text-[11px] font-bold">
            <ShieldAlert className="w-4 h-4 text-attacker shrink-0" />
            <span>MALICIOUS PAYLOAD SIGNATURE DETECTED</span>
          </div>
        ) : (
          <div className="p-2 rounded bg-info/10 border border-info/30 flex items-center gap-2 text-info text-[11px] font-bold">
            <Network className="w-4 h-4 text-info shrink-0" />
            <span>NORMAL BENIGN NETWORK TRAFFIC</span>
          </div>
        )}
      </div>

      {/* Layer-by-Layer Decoders */}
      <div className="space-y-3 flex-1 overflow-y-auto pr-1">
        {/* Layer 2: Data Link */}
        <div className="p-3 rounded-lg bg-cyber-canvas border border-cyber-border space-y-1.5">
          <div className="flex items-center justify-between text-[10px] text-info uppercase font-bold">
            <span>Layer 2: Data Link (Ethernet II)</span>
            <span className="text-slate-500 font-normal">Type: 0x0800</span>
          </div>
          <div className="text-slate-300 flex items-center justify-between text-[11px]">
            <span className="text-slate-500">Source MAC:</span>
            <span>{pkt.srcMac || '00:0c:29:aa:bb:cc'}</span>
          </div>
          <div className="text-slate-300 flex items-center justify-between text-[11px]">
            <span className="text-slate-500">Destination MAC:</span>
            <span>{pkt.dstMac || '00:50:56:01:02:03'}</span>
          </div>
        </div>

        {/* Layer 3: Network Layer */}
        <div className="p-3 rounded-lg bg-cyber-canvas border border-cyber-border space-y-1.5">
          <div className="flex items-center justify-between text-[10px] text-info uppercase font-bold">
            <span>Layer 3: Network (IPv4)</span>
            <span className="text-slate-500 font-normal">TTL: 64</span>
          </div>
          <div className="text-slate-300 flex items-center justify-between text-[11px]">
            <span className="text-slate-500">Source IP:</span>
            <span className="text-white font-bold">{pkt.srcIp || '192.168.1.100'}</span>
          </div>
          <div className="text-slate-300 flex items-center justify-between text-[11px]">
            <span className="text-slate-500">Destination IP:</span>
            <span className="text-white font-bold">{pkt.dstIp || '192.168.1.50'}</span>
          </div>
        </div>

        {/* Layer 4: Transport Layer */}
        <div className="p-3 rounded-lg bg-cyber-canvas border border-cyber-border space-y-1.5">
          <div className="flex items-center justify-between text-[10px] text-info uppercase font-bold">
            <span>Layer 4: Transport ({pkt.protocol || 'TCP'})</span>
            {pkt.tcpFlags && (
              <span className="text-amber-400 font-bold">[{pkt.tcpFlags.join(', ')}]</span>
            )}
          </div>
          <div className="text-slate-300 flex items-center justify-between text-[11px]">
            <span className="text-slate-500">Source Port:</span>
            <span>{pkt.srcPort || 54321}</span>
          </div>
          <div className="text-slate-300 flex items-center justify-between text-[11px]">
            <span className="text-slate-500">Destination Port:</span>
            <span className="text-cyan-300 font-bold">{pkt.dstPort || 80}</span>
          </div>
        </div>

        {/* Layer 7: Application Payload */}
        <div className="p-3 rounded-lg bg-cyber-canvas border border-cyber-border space-y-1.5">
          <div className="flex items-center justify-between text-[10px] text-attacker uppercase font-bold">
            <span>Layer 7: Application Payload Data</span>
            <span className="text-slate-500 font-normal font-mono">{String(pkt.payload || '').length} Bytes</span>
          </div>
          <div className="p-2.5 rounded bg-black/60 border border-cyber-border">
            <pre className="text-red-200 text-[11px] whitespace-pre-wrap break-all font-mono leading-relaxed">
              {pkt.payload || 'No payload data contained in segment header.'}
            </pre>
          </div>
        </div>
      </div>
    </aside>
  );
};

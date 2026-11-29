import React, { useMemo } from 'react';
import ReactFlow, {
  Background,
  Controls,
  Node,
  Edge,
  EdgeProps,
  getBezierPath,
} from 'reactflow';
import 'reactflow/dist/style.css';
import { motion } from 'framer-motion';
import {
  Laptop,
  Monitor,
  Server,
  Shield,
  ShieldAlert,
  Database,
  Radio,
  Layers,
  ArrowRight,
  ShieldCheck,
  CheckCircle2,
  Network as NetworkIcon,
} from 'lucide-react';
import { useLabStore } from '@/store/useLabStore';
import { useUIStore } from '@/store/useUIStore';

// Custom Network Device Node
const NetworkDeviceNode = ({ data }: { data: any }) => {
  const { label, role, ip, state, icon: Icon, isBlocked, isMalicious } = data;

  let borderColor = 'border-cyber-border';
  let bgColor = 'bg-cyber-panel';
  let iconColor = 'text-info';

  if (state === 'compromised') {
    borderColor = 'border-attacker shadow-[0_0_15px_rgba(239,68,68,0.5)]';
    bgColor = 'bg-red-950/30';
    iconColor = 'text-attacker';
  } else if (state === 'protected') {
    borderColor = 'border-defender shadow-[0_0_15px_rgba(16,185,129,0.4)]';
    bgColor = 'bg-emerald-950/30';
    iconColor = 'text-defender';
  } else if (state === 'suspicious') {
    borderColor = 'border-amber-500 shadow-[0_0_15px_rgba(245,158,11,0.4)]';
    bgColor = 'bg-amber-950/30';
    iconColor = 'text-amber-400';
  }

  return (
    <div
      className={`px-3 py-2 rounded-xl border-2 ${borderColor} ${bgColor} min-w-[130px] font-mono select-none transition-all duration-300 relative group`}
    >
      <div className="flex items-center gap-2">
        <div className={`p-1.5 rounded-lg bg-black/40 ${iconColor}`}>
          <Icon className="w-5 h-5" />
        </div>
        <div className="truncate">
          <div className="text-[11px] font-bold text-white truncate">{label}</div>
          <div className="text-[9px] text-slate-400 uppercase tracking-wider">{role}</div>
        </div>
      </div>
      {ip && (
        <div className="mt-1 pt-1 border-t border-cyber-border/60 text-[9px] text-slate-400 truncate flex items-center justify-between">
          <span>{ip}</span>
          {state === 'protected' && <ShieldCheck className="w-3 h-3 text-defender" />}
        </div>
      )}
    </div>
  );
};

const PacketFlowEdge: React.FC<EdgeProps> = ({
  id,
  sourceX,
  sourceY,
  targetX,
  targetY,
  sourcePosition,
  targetPosition,
  style,
  data,
}) => {
  const [edgePath] = getBezierPath({
    sourceX,
    sourceY,
    sourcePosition,
    targetX,
    targetY,
    targetPosition,
  });

  const strokeColor = (style?.stroke as string) || '#0ea5e9';
  const isActive = Boolean(data?.active);
  const isReduced = Boolean(data?.reducedMotion);
  const midX = (sourceX + targetX) / 2;
  const midY = (sourceY + targetY) / 2;

  return (
    <g className="react-flow__edge">
      <path
        id={id}
        d={edgePath}
        fill="none"
        stroke={strokeColor}
        strokeWidth={style?.strokeWidth || 2}
        strokeDasharray={isActive && !isReduced ? '6 4' : undefined}
      />
      {isActive && !isReduced && (
        <>
          <circle r="5" fill={strokeColor} opacity="0.35">
            <animateMotion dur="1.8s" repeatCount="indefinite" path={edgePath} />
          </circle>
          <circle r="2.6" fill="#ffffff">
            <animateMotion dur="1.8s" repeatCount="indefinite" path={edgePath} />
          </circle>
        </>
      )}
      {isActive && isReduced && (
        <circle cx={midX} cy={midY} r="3.5" fill={strokeColor} stroke="#ffffff" strokeWidth="1" />
      )}
    </g>
  );
};

const nodeTypes = {
  device: NetworkDeviceNode,
};

const edgeTypes = {
  packetFlow: PacketFlowEdge,
};

export const NetworkGraph: React.FC = () => {
  const { currentScenario, simulationResult, defenses, events, currentStep, totalSteps } = useLabStore();
  const { setSelectedPacket, setPacketInspectorOpen, reducedMotion } = useUIStore();

  const isProtected = Object.values(defenses).some(Boolean);
  const isBreached = simulationResult?.success;

  // Extract node state from latest VizEvents
  const getNodeState = (nodeName: string): 'normal' | 'suspicious' | 'compromised' | 'protected' => {
    // Check if defenses are active for firewall/gateway
    if (isProtected && (nodeName === 'firewall' || nodeName === 'web-server' || nodeName === 'dns-server')) {
      return 'protected';
    }
    // Search event list backwards for latest state
    for (let i = events.length - 1; i >= 0; i--) {
      const ev = events[i];
      if (ev.type === 'node-state' && (ev as any).node === nodeName) {
        return (ev as any).state;
      }
    }
    if (isBreached && (nodeName === 'web-server' || nodeName === 'attacker')) {
      return 'compromised';
    }
    return 'normal';
  };

  // Define static 7-node network topology matching PROJECT_SPEC Section 8
  const initialNodes: Node[] = useMemo(
    () => [
      {
        id: 'attacker',
        type: 'device',
        position: { x: 30, y: 140 },
        data: {
          label: 'Attacker Host',
          role: 'Adversary Node',
          ip: '192.168.1.100',
          state: getNodeState('attacker'),
          icon: Laptop,
        },
      },
      {
        id: 'client',
        type: 'device',
        position: { x: 30, y: 20 },
        data: {
          label: 'Client Workstation',
          role: 'Internal Host',
          ip: '192.168.1.10',
          state: getNodeState('client'),
          icon: Monitor,
        },
      },
      {
        id: 'switch',
        type: 'device',
        position: { x: 220, y: 80 },
        data: {
          label: 'Subnet Switch',
          role: 'Layer 2 Switch',
          ip: 'VLAN 10',
          state: getNodeState('switch'),
          icon: Radio,
        },
      },
      {
        id: 'router',
        type: 'device',
        position: { x: 390, y: 80 },
        data: {
          label: 'Gateway Router',
          role: 'Default Gateway',
          ip: '192.168.1.1',
          state: getNodeState('router'),
          icon: NetworkIcon,
        },
      },
      {
        id: 'firewall',
        type: 'device',
        position: { x: 560, y: 80 },
        data: {
          label: 'Next-Gen Firewall',
          role: 'Stateful Guard',
          ip: 'Stateful ACL',
          state: getNodeState('firewall'),
          icon: Shield,
        },
      },
      {
        id: 'web-server',
        type: 'device',
        position: { x: 740, y: 20 },
        data: {
          label: 'Production Server',
          role: 'Web Application',
          ip: '192.168.1.50',
          state: getNodeState('web-server'),
          icon: Server,
        },
      },
      {
        id: 'dns-server',
        type: 'device',
        position: { x: 740, y: 140 },
        data: {
          label: 'Internal DNS',
          role: 'Recursive Resolver',
          ip: '192.168.1.53',
          state: getNodeState('dns-server'),
          icon: Database,
        },
      },
    ],
    [simulationResult, defenses, events]
  );

  // Define network links with animated packet flow indicators
  const initialEdges: Edge[] = useMemo(
    () => [
      {
        id: 'e-att-sw',
        type: 'packetFlow',
        source: 'attacker',
        target: 'switch',
        animated: !reducedMotion,
        data: { active: true, reducedMotion },
        style: { stroke: isBreached ? '#ef4444' : '#0ea5e9', strokeWidth: 2 },
      },
      {
        id: 'e-cli-sw',
        type: 'packetFlow',
        source: 'client',
        target: 'switch',
        animated: !reducedMotion,
        data: { active: true, reducedMotion },
        style: { stroke: '#0ea5e9', strokeWidth: 2 },
      },
      {
        id: 'e-sw-rt',
        type: 'packetFlow',
        source: 'switch',
        target: 'router',
        animated: !reducedMotion,
        data: { active: true, reducedMotion },
        style: { stroke: isBreached ? '#ef4444' : '#0ea5e9', strokeWidth: 2 },
      },
      {
        id: 'e-rt-fw',
        type: 'packetFlow',
        source: 'router',
        target: 'firewall',
        animated: !reducedMotion,
        data: { active: true, reducedMotion },
        style: { stroke: isProtected ? '#10b981' : isBreached ? '#ef4444' : '#0ea5e9', strokeWidth: 2 },
      },
      {
        id: 'e-fw-web',
        type: 'packetFlow',
        source: 'firewall',
        target: 'web-server',
        animated: !reducedMotion && !isProtected,
        data: { active: !isProtected, reducedMotion },
        style: { stroke: isProtected ? '#232d3f' : isBreached ? '#ef4444' : '#0ea5e9', strokeWidth: 2 },
      },
      {
        id: 'e-fw-dns',
        type: 'packetFlow',
        source: 'firewall',
        target: 'dns-server',
        animated: !reducedMotion,
        data: { active: true, reducedMotion },
        style: { stroke: '#0ea5e9', strokeWidth: 2 },
      },
    ],
    [isBreached, isProtected, reducedMotion]
  );

  // Trigger Packet Inspector on node/edge click
  const handleOpenInspector = () => {
    setSelectedPacket({
      protocol: currentScenario?.id === 'dns-spoofing' ? 'DNS' : currentScenario?.id === 'arp-spoofing' ? 'ARP' : 'TCP',
      from: isProtected ? 'firewall' : 'attacker',
      to: 'web-server',
      srcIp: '192.168.1.100',
      dstIp: '192.168.1.50',
      srcPort: 49821,
      dstPort: 80,
      tcpFlags: ['SYN'],
      payload: isProtected
        ? '[FILTERED BY FIREWALL ACL RULE: DROP INPUT]'
        : `Simulated Attack Payload for ${currentScenario?.title}`,
      malicious: !isProtected,
      blocked: isProtected,
    });
    setPacketInspectorOpen(true);
  };

  return (
    <div className="h-full w-full flex flex-col bg-cyber-canvas/90 border border-cyber-border rounded-xl relative overflow-hidden select-none">
      {/* Top Topology Status Bar */}
      <div className="absolute top-2 left-3 right-3 z-20 flex items-center justify-between text-xs font-mono pointer-events-none">
        <div className="flex items-center gap-2 bg-cyber-panel/90 backdrop-blur-md px-3 py-1 rounded-lg border border-cyber-border pointer-events-auto">
          <Layers className="w-3.5 h-3.5 text-info" />
          <span className="text-white font-bold">Network Topology</span>
          <span className="text-slate-500">| Step {currentStep}/{totalSteps}</span>
        </div>

        <button
          onClick={handleOpenInspector}
          className="pointer-events-auto flex items-center gap-1.5 px-3 py-1 rounded-lg bg-cyber-panel/90 backdrop-blur-md border border-cyber-border hover:border-info text-slate-300 hover:text-white transition-all text-[11px]"
        >
          <Layers className="w-3.5 h-3.5 text-info" />
          <span>Inspect Active Packet</span>
        </button>
      </div>

      {/* React Flow Canvas */}
      <div className="flex-1 w-full h-full">
        <ReactFlow
          nodes={initialNodes}
          edges={initialEdges}
          nodeTypes={nodeTypes}
          edgeTypes={edgeTypes}
          onNodeClick={handleOpenInspector}
          onEdgeClick={handleOpenInspector}
          fitView
          fitViewOptions={{ padding: 0.2 }}
          attributionPosition="bottom-left"
        >
          <Background color="#232d3f" gap={20} size={1} />
          <Controls showInteractive={false} className="bg-cyber-panel border-cyber-border fill-slate-300" />
        </ReactFlow>
      </div>

      {/* Floating Animated Packet Layer using Framer Motion (Static step-based when reducedMotion is active) */}
      <div className="absolute inset-0 pointer-events-none z-10 overflow-hidden">
        {simulationResult && (
          <motion.div
            initial={{ x: '10%', y: '65%', opacity: 0, scale: 0.5 }}
            animate={
              reducedMotion
                ? {
                    x: isProtected ? '60%' : isBreached ? '82%' : '40%',
                    y: isProtected ? '40%' : isBreached ? '20%' : '50%',
                    opacity: 1,
                    scale: 1,
                  }
                : {
                    x: isProtected ? ['10%', '60%'] : ['10%', '60%', '82%'],
                    y: isProtected ? ['65%', '40%'] : ['65%', '40%', '20%'],
                    opacity: [0, 1, 1, isProtected ? 0 : 1],
                    scale: isProtected ? [1, 1.2, 0.4] : [1, 1.2, 1],
                  }
            }
            transition={{
              duration: reducedMotion ? 0.2 : 2.5,
              repeat: reducedMotion ? 0 : Infinity,
              ease: 'easeInOut',
            }}
            className={`w-4 h-4 rounded-full border-2 shadow-lg flex items-center justify-center ${
              isProtected
                ? 'bg-defender border-emerald-300 shadow-[0_0_12px_#10b981]'
                : isBreached
                ? 'bg-attacker border-red-300 shadow-[0_0_12px_#ef4444]'
                : 'bg-info border-sky-300 shadow-[0_0_12px_#0ea5e9]'
            }`}
          >
            <div
              className={`w-1.5 h-1.5 rounded-full bg-white ${
                reducedMotion ? '' : 'animate-ping'
              }`}
            />
          </motion.div>
        )}
      </div>

      {/* Defensive Shield Bounce Indicator */}
      {isProtected && (
        <div className="absolute top-1/2 left-[58%] -translate-y-1/2 -translate-x-1/2 z-20 pointer-events-none">
          <motion.div
            animate={
              reducedMotion
                ? { scale: 1, rotate: 0 }
                : { scale: [1, 1.3, 1], rotate: [0, 5, -5, 0] }
            }
            transition={{ duration: 2, repeat: reducedMotion ? 0 : Infinity }}
            className="w-10 h-10 rounded-full bg-defender/20 border border-defender flex items-center justify-center text-defender shadow-[0_0_15px_#10b981]"
          >
            <ShieldCheck className="w-6 h-6" />
          </motion.div>
        </div>
      )}
    </div>
  );
};

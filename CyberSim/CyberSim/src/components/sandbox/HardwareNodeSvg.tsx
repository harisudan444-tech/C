import React from 'react';
import { HardwareType } from '@/simulation/networkEngine';

interface HardwareNodeSvgProps {
  type: HardwareType;
  activeTraffic?: boolean;
  blockedPulse?: boolean;
  compromised?: boolean;
  mtlsEnabled?: boolean;
}

export const HardwareNodeSvg: React.FC<HardwareNodeSvgProps> = ({
  type,
  activeTraffic = false,
  blockedPulse = false,
  compromised = false,
  mtlsEnabled = false,
}) => {
  const ledColor = compromised ? '#f43f5e' : activeTraffic ? '#22c55e' : '#38bdf8';
  const accentColor =
    type === 'attacker'
      ? '#f43f5e'
      : type === 'firewall'
      ? '#f97316'
      : type === 'waf'
      ? '#06b6d4'
      : type === 'router'
      ? '#3b82f6'
      : type === 'switch'
      ? '#6366f1'
      : type === 'database'
      ? '#a855f7'
      : type === 'siem'
      ? '#10b981'
      : type === 'load-balancer'
      ? '#0284c7'
      : type === 'iam-idp'
      ? '#8b5cf6'
      : type === 'honeypot'
      ? '#eab308'
      : type === 'vpn-gateway'
      ? '#14b8a6'
      : type === 'llm-gateway'
      ? '#ec4899'
      : '#0ea5e9';

  return (
    <div className="relative w-14 h-11 flex items-center justify-center shrink-0">
      {blockedPulse && (
        <span className="absolute inset-0 rounded-lg border-2 border-cyan-400 animate-ping opacity-70 pointer-events-none" />
      )}
      <svg viewBox="0 0 64 48" className="w-full h-full drop-shadow-sm">
        {/* Main Chassis */}
        <rect
          x="3"
          y="6"
          width="58"
          height="36"
          rx="5"
          fill="#0f172a"
          stroke={compromised ? '#f43f5e' : accentColor}
          strokeWidth="2"
        />
        {/* Top Bezel Highlight */}
        <rect x="6" y="9" width="52" height="6" rx="2" fill="#1e293b" />

        {type === 'router' && (
          <>
            {/* Cisco ISR style ports + routing arrows */}
            <circle cx="14" cy="24" r="4" fill="none" stroke={accentColor} strokeWidth="1.8" />
            <path d="M12 24h4M14 22v4" stroke={accentColor} strokeWidth="1.5" />
            <rect x="24" y="21" width="8" height="6" rx="1" fill="#334155" stroke="#64748b" />
            <rect x="35" y="21" width="8" height="6" rx="1" fill="#334155" stroke="#64748b" />
            <rect x="46" y="21" width="8" height="6" rx="1" fill="#334155" stroke="#64748b" />
          </>
        )}

        {type === 'firewall' && (
          <>
            {/* Brick wall + shield motif */}
            <path d="M8 20h20M8 26h20M8 32h20M18 20v6M13 26v6M23 26v6" stroke="#f97316" strokeWidth="1.5" />
            <path
              d="M44 17l9 3v7c0 5-4 8-9 10-5-2-9-5-9-10v-7l9-3z"
              fill="#f97316"
              fillOpacity="0.22"
              stroke="#fb923c"
              strokeWidth="1.6"
            />
          </>
        )}

        {type === 'waf' && (
          <>
            {/* L7 Reverse Proxy Shield + HTTP bars */}
            <rect x="9" y="20" width="18" height="4" rx="1" fill="#06b6d4" fillOpacity="0.6" />
            <rect x="9" y="27" width="14" height="4" rx="1" fill="#38bdf8" fillOpacity="0.5" />
            <path
              d="M44 17l9 3v7c0 5-4 8-9 10-5-2-9-5-9-10v-7l9-3z"
              fill="#06b6d4"
              fillOpacity="0.22"
              stroke="#22d3ee"
              strokeWidth="1.6"
            />
            <text x="44" y="29" textAnchor="middle" fill="#cffafe" fontSize="7" fontFamily="monospace" fontWeight="bold">
              L7
            </text>
          </>
        )}

        {type === 'switch' && (
          <>
            {/* 24-port RJ45 grid */}
            {[0, 1, 2, 3, 4, 5].map((i) => (
              <g key={i}>
                <rect x={8 + i * 8} y="20" width="6" height="5" rx="1" fill="#334155" stroke="#818cf8" strokeWidth="0.9" />
                <rect x={8 + i * 8} y="28" width="6" height="5" rx="1" fill="#334155" stroke="#818cf8" strokeWidth="0.9" />
              </g>
            ))}
          </>
        )}

        {type === 'web-server' && (
          <>
            {/* Rack blade drive bays */}
            <rect x="8" y="20" width="32" height="4" rx="1" fill="#1e293b" stroke="#38bdf8" strokeWidth="1" />
            <rect x="8" y="27" width="32" height="4" rx="1" fill="#1e293b" stroke="#38bdf8" strokeWidth="1" />
            <circle cx="49" cy="25" r="5" fill="#0ea5e9" fillOpacity="0.25" stroke="#38bdf8" strokeWidth="1.4" />
          </>
        )}

        {type === 'database' && (
          <>
            {/* Stacked DB cylinders */}
            <ellipse cx="32" cy="20" rx="17" ry="3.5" fill="#a855f7" fillOpacity="0.25" stroke="#c084fc" strokeWidth="1.4" />
            <path d="M15 20v12c0 2 7.6 3.5 17 3.5s17-1.5 17-3.5V20" fill="none" stroke="#c084fc" strokeWidth="1.4" />
            <path d="M15 26c0 2 7.6 3.5 17 3.5s17-1.5 17-3.5" fill="none" stroke="#c084fc" strokeWidth="1.1" />
          </>
        )}

        {type === 'attacker' && (
          <>
            {/* Kali terminal prompt + crosshair */}
            <path d="M11 22l5 4-5 4M19 30h8" stroke="#f43f5e" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
            <circle cx="46" cy="26" r="7" fill="none" stroke="#fb7185" strokeWidth="1.4" />
            <path d="M46 17v18M37 26h18" stroke="#fb7185" strokeWidth="1.1" />
          </>
        )}

        {type === 'siem' && (
          <>
            {/* Telemetry waveform */}
            <polyline
              points="9,29 17,29 21,21 26,33 31,19 36,28 43,28 47,23 53,23"
              fill="none"
              stroke="#34d399"
              strokeWidth="2"
              strokeLinecap="round"
              strokeLinejoin="round"
            />
          </>
        )}

        {type === 'load-balancer' && (
          <>
            {/* Split traffic distribution arrows */}
            <path
              d="M9 26h14M23 26l14-7M23 26l14 7M37 19h14M37 33h14"
              fill="none"
              stroke="#38bdf8"
              strokeWidth="2"
              strokeLinecap="round"
            />
            <circle cx="23" cy="26" r="3" fill="#0284c7" stroke="#bae6fd" strokeWidth="1.2" />
          </>
        )}

        {type === 'iam-idp' && (
          <>
            {/* Identity key & badge motif */}
            <circle cx="20" cy="26" r="5" fill="none" stroke="#c4b5fd" strokeWidth="1.8" />
            <path d="M25 26h15M35 26v4M40 26v3" stroke="#c4b5fd" strokeWidth="1.8" strokeLinecap="round" />
            <rect x="45" y="19" width="10" height="14" rx="2" fill="#8b5cf6" fillOpacity="0.25" stroke="#a78bfa" strokeWidth="1.2" />
          </>
        )}

        {type === 'honeypot' && (
          <>
            {/* Honeycomb / deception trap */}
            <polygon
              points="24,18 32,18 36,25 32,32 24,32 20,25"
              fill="#eab308"
              fillOpacity="0.25"
              stroke="#facc15"
              strokeWidth="1.8"
            />
            <circle cx="47" cy="25" r="5" fill="none" stroke="#fbbf24" strokeWidth="1.5" strokeDasharray="3 2" />
          </>
        )}

        {type === 'vpn-gateway' && (
          <>
            {/* Encrypted tunnel + padlock */}
            <rect x="10" y="21" width="22" height="10" rx="5" fill="#14b8a6" fillOpacity="0.22" stroke="#2dd4bf" strokeWidth="1.5" />
            <rect x="38" y="23" width="14" height="10" rx="2" fill="#0f172a" stroke="#2dd4bf" strokeWidth="1.5" />
            <path d="M41 23v-3a4 4 0 0 1 8 0v3" fill="none" stroke="#2dd4bf" strokeWidth="1.5" />
          </>
        )}

        {type === 'llm-gateway' && (
          <>
            {/* AI Neural node + Guardrail Shield */}
            <circle cx="14" cy="21" r="2.5" fill="#f472b6" />
            <circle cx="14" cy="31" r="2.5" fill="#f472b6" />
            <circle cx="26" cy="26" r="3" fill="#ec4899" stroke="#fbcfe8" strokeWidth="1" />
            <path d="M16 21l8 4M16 31l8-4" stroke="#f472b6" strokeWidth="1.4" />
            <path
              d="M44 17l9 3v7c0 5-4 8-9 10-5-2-9-5-9-10v-7l9-3z"
              fill="#ec4899"
              fillOpacity="0.22"
              stroke="#f472b6"
              strokeWidth="1.5"
            />
            <text x="44" y="29" textAnchor="middle" fill="#fce7f3" fontSize="6.5" fontFamily="monospace" fontWeight="bold">
              AI
            </text>
          </>
        )}

        {/* Link Status LEDs */}
        <circle cx="11" cy="12" r="1.8" fill={ledColor} className={activeTraffic ? 'animate-pulse' : ''} />
        <circle cx="17" cy="12" r="1.8" fill="#f59e0b" />
        <circle cx="23" cy="12" r="1.8" fill="#22c55e" />
        {mtlsEnabled && (
          <g>
            <rect x="47" y="9.5" width="9" height="5" rx="1.5" fill="#065f46" stroke="#34d399" strokeWidth="0.9" />
            <text x="51.5" y="13.2" textAnchor="middle" fill="#a7f3d0" fontSize="3.8" fontFamily="monospace" fontWeight="bold">
              mTLS
            </text>
          </g>
        )}
      </svg>
    </div>
  );
};

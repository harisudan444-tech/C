import React, { useEffect, useMemo, useState } from 'react';
import {
  Flame,
  RotateCcw,
  Send,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Wand2,
  X,
} from 'lucide-react';
import type { AttackTopologyPreset } from '@/data/attackTopologies';
import {
  applyPayloadTransform,
  canonicalizePayload,
  CraftedRequestState,
  createInitialCraftedRequest,
  inspectCraftedPayload,
  ObfuscationTransformId,
  PayloadInspectionResult,
  WafInspectionMode,
} from '@/simulation/payloadMutator';

interface PayloadCrafterDrawerProps {
  preset: AttackTopologyPreset;
  defenseEnabled: boolean;
  wafMode: WafInspectionMode;
  onChangeWafMode: (mode: WafInspectionMode) => void;
  onUpgradeWafCanonical: () => void;
  onFireCraftedPacket: (
    req: CraftedRequestState,
    inspection: PayloadInspectionResult
  ) => void;
  onClose?: () => void;
}

const TRANSFORMS: { id: ObfuscationTransformId; label: string }[] = [
  { id: 'url-encode', label: 'URL Encode (%XX)' },
  { id: 'sql-comment', label: 'SQL /**/ Bypass' },
  { id: 'case-jitter', label: 'Case Jitter' },
  { id: 'double-url-base64', label: 'Double-URL / B64' },
  { id: 'ip-decimal-ipv6', label: 'Decimal IP SSRF' },
];

export const PayloadCrafterDrawer: React.FC<PayloadCrafterDrawerProps> = ({
  preset,
  defenseEnabled,
  wafMode,
  onChangeWafMode,
  onUpgradeWafCanonical,
  onFireCraftedPacket,
  onClose,
}) => {
  const [req, setReq] = useState<CraftedRequestState>(() =>
    createInitialCraftedRequest(preset)
  );
  const [lastResult, setLastResult] = useState<PayloadInspectionResult | null>(null);

  useEffect(() => {
    setReq(createInitialCraftedRequest(preset));
    setLastResult(null);
  }, [preset]);

  const canonicalPreview = useMemo(
    () => canonicalizePayload(`${req.endpoint} ${req.body}`),
    [req.endpoint, req.body]
  );

  const handleTransform = (id: ObfuscationTransformId) => {
    setReq((prev) => ({
      ...prev,
      body: applyPayloadTransform(prev.body, id),
    }));
  };

  const handleResetRaw = () => {
    setReq(createInitialCraftedRequest(preset));
    setLastResult(null);
  };

  const handleFire = () => {
    const inspection = inspectCraftedPayload(req, wafMode, defenseEnabled);
    setLastResult(inspection);
    onFireCraftedPacket(req, inspection);
  };

  return (
    <div className="rounded-xl bg-[#0b1020] border border-purple-500/40 overflow-hidden shadow-xl text-xs">
      {/* Top Purple-Team Header */}
      <div className="px-3.5 py-2.5 bg-[#12172b] border-b border-purple-500/30 flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <span className="inline-flex items-center gap-1.5 font-mono text-[11px] font-bold text-purple-300">
            <Wand2 className="w-3.5 h-3.5" />
            <span>Payload Crafter &amp; WAF Evasion Lab</span>
          </span>

          {/* Defender Inspection Mode Badge */}
          <span
            className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-full font-mono text-[10px] font-bold border ${
              !defenseEnabled
                ? 'bg-rose-500/15 border-rose-400/40 text-rose-300'
                : wafMode === 'normalized-wasm'
                  ? 'bg-emerald-500/15 border-emerald-400/45 text-emerald-300'
                  : 'bg-amber-500/15 border-amber-400/45 text-amber-300'
            }`}
          >
            {wafMode === 'normalized-wasm' && defenseEnabled ? (
              <ShieldCheck className="w-3 h-3" />
            ) : (
              <ShieldAlert className="w-3 h-3" />
            )}
            <span>
              {!defenseEnabled
                ? 'WAF: Disabled'
                : wafMode === 'normalized-wasm'
                  ? 'WAF: Normalized Wasm DPI'
                  : 'WAF: Naive Signature'}
            </span>
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          {defenseEnabled && wafMode === 'naive-signature' ? (
            <button
              type="button"
              onClick={onUpgradeWafCanonical}
              className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white font-bold text-[10.5px]"
            >
              <ShieldCheck className="w-3.5 h-3.5" />
              <span>Upgrade WAF to Canonical Normalization</span>
            </button>
          ) : (
            <button
              type="button"
              onClick={() =>
                onChangeWafMode(
                  wafMode === 'naive-signature' ? 'normalized-wasm' : 'naive-signature'
                )
              }
              className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-slate-900 border border-slate-700 hover:border-purple-400 text-slate-200 font-semibold text-[10.5px]"
            >
              <span>
                Switch to{' '}
                {wafMode === 'naive-signature' ? 'Normalized Wasm DPI' : 'Naive Signature'}
              </span>
            </button>
          )}
          {onClose && (
            <button
              type="button"
              onClick={onClose}
              className="p-1 rounded bg-slate-900 border border-slate-700 text-slate-400 hover:text-white"
              title="Close Payload Crafter"
            >
              <X className="w-3.5 h-3.5" />
            </button>
          )}
        </div>
      </div>

      {/* Main Editor + Live Wire / Canonical Preview */}
      <div className="p-3.5 grid grid-cols-1 lg:grid-cols-12 gap-3">
        {/* Left: Structured HTTP Request Editor */}
        <div className="lg:col-span-7 space-y-2.5">
          <div className="flex items-center gap-2">
            <select
              value={req.method}
              onChange={(e) =>
                setReq((prev) => ({
                  ...prev,
                  method: e.target.value as 'GET' | 'POST',
                }))
              }
              className="px-2 py-1.5 rounded-lg bg-slate-900 border border-slate-700 font-mono text-[11px] font-bold text-amber-300"
            >
              <option value="POST">POST</option>
              <option value="GET">GET</option>
            </select>
            <input
              type="text"
              value={req.endpoint}
              onChange={(e) =>
                setReq((prev) => ({ ...prev, endpoint: e.target.value }))
              }
              className="flex-1 px-2.5 py-1.5 rounded-lg bg-slate-900 border border-slate-700 font-mono text-[11px] text-cyan-200"
              placeholder="/api/v1/auth/login"
            />
          </div>

          {/* Headers */}
          <div className="grid grid-cols-2 gap-1.5">
            {Object.entries(req.headers).map(([k, v]) => (
              <div
                key={k}
                className="flex items-center gap-1 px-2 py-1 rounded bg-slate-900/90 border border-slate-800 font-mono text-[10px]"
              >
                <span className="text-purple-300 shrink-0">{k}:</span>
                <input
                  type="text"
                  value={v}
                  onChange={(e) =>
                    setReq((prev) => ({
                      ...prev,
                      headers: { ...prev.headers, [k]: e.target.value },
                    }))
                  }
                  className="min-w-0 flex-1 bg-transparent text-slate-300 focus:outline-none"
                />
              </div>
            ))}
          </div>

          {/* Obfuscation Toolbar */}
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="inline-flex items-center gap-1 text-[10px] font-mono uppercase text-slate-400 mr-0.5">
              <Sparkles className="w-3 h-3 text-purple-400" />
              <span>Obfuscate:</span>
            </span>
            {TRANSFORMS.map((t) => (
              <button
                key={t.id}
                type="button"
                onClick={() => handleTransform(t.id)}
                className="px-2 py-0.5 rounded bg-purple-500/15 border border-purple-400/35 hover:bg-purple-500/25 text-purple-200 font-mono text-[10px] font-semibold"
              >
                {t.label}
              </button>
            ))}
            <button
              type="button"
              onClick={handleResetRaw}
              className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-slate-900 border border-slate-700 hover:border-slate-500 text-slate-300 font-mono text-[10px]"
            >
              <RotateCcw className="w-2.5 h-2.5" />
              <span>Reset Raw</span>
            </button>
          </div>

          {/* Raw Payload Body */}
          <textarea
            rows={3}
            value={req.body}
            onChange={(e) => setReq((prev) => ({ ...prev, body: e.target.value }))}
            className="w-full px-2.5 py-2 rounded-lg bg-[#060913] border border-slate-700 font-mono text-[11px] text-rose-200 focus:border-purple-400 focus:outline-none"
            placeholder="Enter custom attack payload..."
          />
        </div>

        {/* Right: Wire Diff Preview + Fire Control */}
        <div className="lg:col-span-5 flex flex-col justify-between gap-2.5">
          <div className="space-y-2">
            <div className="p-2.5 rounded-lg bg-[#070b15] border border-slate-800 space-y-1">
              <div className="font-mono text-[9.5px] uppercase text-slate-400 font-bold">
                On-the-Wire Payload
              </div>
              <div className="font-mono text-[10.5px] text-amber-200 break-all">
                {req.body}
              </div>
            </div>

            <div className="p-2.5 rounded-lg bg-[#070b15] border border-slate-800 space-y-1">
              <div className="font-mono text-[9.5px] uppercase text-cyan-400 font-bold">
                Canonicalized (Normalized Wasm View)
              </div>
              <div className="font-mono text-[10.5px] text-cyan-200 break-all">
                {canonicalPreview}
              </div>
            </div>

            {lastResult && (
              <div
                className={`p-2.5 rounded-lg border font-mono text-[10.5px] space-y-0.5 ${
                  lastResult.blocked
                    ? 'bg-emerald-500/10 border-emerald-400/45 text-emerald-200'
                    : 'bg-rose-500/15 border-rose-400/45 text-rose-200'
                }`}
              >
                <div className="font-bold flex items-center gap-1.5">
                  <Flame className="w-3.5 h-3.5" />
                  <span>{lastResult.statusText}</span>
                </div>
                <div className="text-[10px] opacity-90">{lastResult.reason}</div>
              </div>
            )}
          </div>

          <button
            type="button"
            onClick={handleFire}
            className="w-full inline-flex items-center justify-center gap-2 px-3 py-2 rounded-lg bg-purple-600 hover:bg-purple-500 text-white font-bold text-xs shadow-lg shadow-purple-900/30"
          >
            <Send className="w-3.5 h-3.5" />
            <span>Fire Crafted Packet -&gt;</span>
          </button>
        </div>
      </div>
    </div>
  );
};

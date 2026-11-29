import React, { useEffect, useRef, useState } from 'react';
import { CyberTheme, useUIStore } from '@/store/useUIStore';

type SignalKind = 'primary' | 'secondary' | 'alert';

interface ThemeCanvasPalette {
  bgTop: string;
  bgMid: string;
  bgBottom: string;
  bloom1: string;
  bloom2: string;
  isLight: boolean;
  dotColor?: string;
  signals: Record<SignalKind, { stroke: string; glow: string; core: string; head: string }>;
}

const THEME_PALETTES: Record<CyberTheme, ThemeCanvasPalette> = {
  'soc-obsidian': {
    bgTop: '#040711',
    bgMid: '#060c1a',
    bgBottom: '#081224',
    bloom1: 'rgba(0, 240, 255, 0.08)',
    bloom2: 'rgba(255, 170, 0, 0.06)',
    isLight: false,
    signals: {
      primary: { stroke: 'rgba(0, 240, 255, 0.17)', glow: 'rgba(0, 240, 255, 0.55)', core: '#00f0ff', head: '#ffffff' },
      secondary: { stroke: 'rgba(255, 170, 0, 0.15)', glow: 'rgba(255, 170, 0, 0.55)', core: '#ffaa00', head: '#fff8e7' },
      alert: { stroke: 'rgba(255, 42, 95, 0.15)', glow: 'rgba(255, 42, 95, 0.6)', core: '#ff2a5f', head: '#ffffff' },
    },
  },
  'red-team': {
    bgTop: '#050505',
    bgMid: '#090406',
    bgBottom: '#0f0408',
    bloom1: 'rgba(255, 42, 95, 0.08)',
    bloom2: 'rgba(16, 185, 129, 0.05)',
    isLight: false,
    signals: {
      primary: { stroke: 'rgba(255, 42, 95, 0.20)', glow: 'rgba(255, 42, 95, 0.60)', core: '#ff2a5f', head: '#ffffff' },
      secondary: { stroke: 'rgba(16, 185, 129, 0.16)', glow: 'rgba(16, 185, 129, 0.55)', core: '#10b981', head: '#ecfdf5' },
      alert: { stroke: 'rgba(255, 170, 0, 0.16)', glow: 'rgba(255, 170, 0, 0.55)', core: '#ffaa00', head: '#ffffff' },
    },
  },
  'enterprise-light': {
    bgTop: '#f4f7fb',
    bgMid: '#eef4fe',
    bgBottom: '#e8f0fe',
    bloom1: 'rgba(37, 99, 235, 0.07)',
    bloom2: 'rgba(13, 148, 136, 0.06)',
    isLight: true,
    dotColor: 'rgba(148, 163, 184, 0.45)',
    signals: {
      primary: { stroke: 'rgba(37, 99, 235, 0.20)', glow: 'rgba(37, 99, 235, 0.28)', core: '#2563eb', head: '#1d4ed8' },
      secondary: { stroke: 'rgba(13, 148, 136, 0.18)', glow: 'rgba(13, 148, 136, 0.28)', core: '#0d9488', head: '#0f766e' },
      alert: { stroke: 'rgba(225, 29, 72, 0.18)', glow: 'rgba(225, 29, 72, 0.28)', core: '#e11d48', head: '#be123c' },
    },
  },
};

interface Pathway {
  p0: [number, number];
  c1: [number, number];
  c2: [number, number];
  p1: [number, number];
  kind: SignalKind;
  relayTs: number[];
}

interface Packet {
  pathwayIndex: number;
  t: number;
  speed: number;
  length: number;
  kind: SignalKind;
}

interface RelayNode {
  pathwayIndex: number;
  t: number;
  kind: SignalKind;
  shape: 'hex' | 'circle';
  pulse: number;
  ripple: number;
}

const PATHWAYS: Pathway[] = [
  { p0: [-0.04, 0.18], c1: [0.28, 0.06], c2: [0.68, 0.34], p1: [1.04, 0.24], kind: 'primary', relayTs: [0.22, 0.55, 0.84] },
  { p0: [-0.04, 0.44], c1: [0.32, 0.62], c2: [0.64, 0.22], p1: [1.04, 0.48], kind: 'secondary', relayTs: [0.18, 0.48, 0.78] },
  { p0: [-0.04, 0.76], c1: [0.26, 0.58], c2: [0.72, 0.88], p1: [1.04, 0.70], kind: 'primary', relayTs: [0.25, 0.60, 0.86] },
  { p0: [0.14, -0.04], c1: [0.22, 0.34], c2: [0.54, 0.58], p1: [0.46, 1.04], kind: 'alert', relayTs: [0.28, 0.66] },
  { p0: [0.84, -0.04], c1: [0.70, 0.32], c2: [0.44, 0.66], p1: [0.68, 1.04], kind: 'primary', relayTs: [0.24, 0.58, 0.82] },
  { p0: [1.04, 0.14], c1: [0.66, 0.36], c2: [0.36, 0.20], p1: [-0.04, 0.58], kind: 'secondary', relayTs: [0.30, 0.72] },
  { p0: [0.06, 0.92], c1: [0.38, 0.74], c2: [0.74, 0.48], p1: [0.96, 0.08], kind: 'alert', relayTs: [0.34, 0.70] },
];

function evalCubic(p0: number, c1: number, c2: number, p1: number, t: number): number {
  const u = 1 - t;
  return (
    u * u * u * p0 +
    3 * u * u * t * c1 +
    3 * u * t * t * c2 +
    t * t * t * p1
  );
}

function evalCubicTangent(p0: number, c1: number, c2: number, p1: number, t: number): number {
  const u = 1 - t;
  return (
    3 * u * u * (c1 - p0) +
    6 * u * t * (c2 - c1) +
    3 * t * t * (p1 - c2)
  );
}

function drawHexagon(ctx: CanvasRenderingContext2D, x: number, y: number, r: number): void {
  ctx.beginPath();
  for (let i = 0; i < 6; i++) {
    const angle = (Math.PI / 3) * i - Math.PI / 6;
    const px = x + r * Math.cos(angle);
    const py = y + r * Math.sin(angle);
    if (i === 0) ctx.moveTo(px, py);
    else ctx.lineTo(px, py);
  }
  ctx.closePath();
}

export const CyberBackground: React.FC = () => {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const reducedMotionStore = useUIStore((s) => s.reducedMotion);
  const theme = useUIStore((s) => s.theme);
  const palette = THEME_PALETTES[theme] || THEME_PALETTES['soc-obsidian'];
  const [prefersReduced, setPrefersReduced] = useState<boolean>(() => {
    if (typeof window === 'undefined' || !window.matchMedia) return false;
    return window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  });

  useEffect(() => {
    if (typeof window === 'undefined' || !window.matchMedia) return;
    const mq = window.matchMedia('(prefers-reduced-motion: reduce)');
    const onChange = (e: MediaQueryListEvent) => setPrefersReduced(e.matches);
    mq.addEventListener('change', onChange);
    return () => mq.removeEventListener('change', onChange);
  }, []);

  const isReducedMotion = reducedMotionStore || prefersReduced;

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    let animId = 0;
    let lastTime = performance.now();
    let width = window.innerWidth;
    let height = window.innerHeight;
    let pointerX = -9999;
    let pointerY = -9999;
    let targetParallaxX = 0;
    let targetParallaxY = 0;
    let parallaxX = 0;
    let parallaxY = 0;

    const relays: RelayNode[] = [];
    PATHWAYS.forEach((path, pIdx) => {
      path.relayTs.forEach((rt, rIdx) => {
        relays.push({
          pathwayIndex: pIdx,
          t: rt,
          kind: path.kind,
          shape: (pIdx + rIdx) % 2 === 0 ? 'hex' : 'circle',
          pulse: 0.15,
          ripple: 0,
        });
      });
    });

    const packets: Packet[] = Array.from({ length: 24 }, (_, i) => {
      const pathwayIndex = i % PATHWAYS.length;
      return {
        pathwayIndex,
        t: (i * 0.137) % 1,
        speed: 0.075 + (i % 5) * 0.024,
        length: 0.036 + (i % 3) * 0.012,
        kind: PATHWAYS[pathwayIndex].kind,
      };
    });

    const resize = () => {
      width = window.innerWidth;
      height = window.innerHeight;
      const dpr = Math.max(1, window.devicePixelRatio || 1);
      canvas.width = Math.floor(width * dpr);
      canvas.height = Math.floor(height * dpr);
      canvas.style.width = `${width}px`;
      canvas.style.height = `${height}px`;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    };

    const handlePointerMove = (e: PointerEvent) => {
      if (isReducedMotion) return;
      pointerX = e.clientX;
      pointerY = e.clientY;
      targetParallaxX = (e.clientX / Math.max(1, width) - 0.5) * 18;
      targetParallaxY = (e.clientY / Math.max(1, height) - 0.5) * 14;
    };

    const handlePointerLeave = () => {
      pointerX = -9999;
      pointerY = -9999;
      targetParallaxX = 0;
      targetParallaxY = 0;
    };

    const getPoint = (path: Pathway, t: number, pxOff: number, pyOff: number) => {
      const x0 = path.p0[0] * width + pxOff * 0.35;
      const y0 = path.p0[1] * height + pyOff * 0.35;
      const cx1 = path.c1[0] * width + pxOff;
      const cy1 = path.c1[1] * height + pyOff;
      const cx2 = path.c2[0] * width + pxOff;
      const cy2 = path.c2[1] * height + pyOff;
      const x1 = path.p1[0] * width + pxOff * 0.35;
      const y1 = path.p1[1] * height + pyOff * 0.35;

      return {
        x: evalCubic(x0, cx1, cx2, x1, t),
        y: evalCubic(y0, cy1, cy2, y1, t),
        tx: evalCubicTangent(x0, cx1, cx2, x1, t),
        ty: evalCubicTangent(y0, cy1, cy2, y1, t),
        x0,
        y0,
        cx1,
        cy1,
        cx2,
        cy2,
        x1,
        y1,
      };
    };

    const drawFrame = (dt: number, staticMode: boolean) => {
      if (!staticMode) {
        parallaxX += (targetParallaxX - parallaxX) * 0.06;
        parallaxY += (targetParallaxY - parallaxY) * 0.06;
      }

      // 1. Dynamic Theme Backdrop Gradient
      const bg = ctx.createLinearGradient(0, 0, width * 0.3, height);
      bg.addColorStop(0, palette.bgTop);
      bg.addColorStop(0.55, palette.bgMid);
      bg.addColorStop(1, palette.bgBottom);
      ctx.fillStyle = bg;
      ctx.fillRect(0, 0, width, height);

      // Architectural blueprint dot-grid in Enterprise Light
      if (palette.isLight && palette.dotColor) {
        ctx.fillStyle = palette.dotColor;
        const step = 22;
        for (let gx = 11; gx < width; gx += step) {
          for (let gy = 11; gy < height; gy += step) {
            ctx.fillRect(gx, gy, 1, 1);
          }
        }
      }

      // Subtle atmospheric radial blooms
      const cyanBloom = ctx.createRadialGradient(
        width * 0.72 + parallaxX * 0.5,
        height * 0.28 + parallaxY * 0.5,
        10,
        width * 0.72,
        height * 0.28,
        Math.max(width, height) * 0.45
      );
      cyanBloom.addColorStop(0, palette.bloom1);
      cyanBloom.addColorStop(1, 'rgba(0, 0, 0, 0)');
      ctx.fillStyle = cyanBloom;
      ctx.fillRect(0, 0, width, height);

      const amberBloom = ctx.createRadialGradient(
        width * 0.22 - parallaxX * 0.4,
        height * 0.78 - parallaxY * 0.4,
        10,
        width * 0.22,
        height * 0.78,
        Math.max(width, height) * 0.4
      );
      amberBloom.addColorStop(0, palette.bloom2);
      amberBloom.addColorStop(1, 'rgba(0, 0, 0, 0)');
      ctx.fillStyle = amberBloom;
      ctx.fillRect(0, 0, width, height);

      // 2. Multi-Lane Curved Fiber-Optic Pathways & Circuit Traces
      ctx.save();
      for (const path of PATHWAYS) {
        const pt = getPoint(path, 0, parallaxX, parallaxY);
        const sig = palette.signals[path.kind];

        ctx.beginPath();
        ctx.moveTo(pt.x0, pt.y0);
        ctx.bezierCurveTo(pt.cx1, pt.cy1, pt.cx2, pt.cy2, pt.x1, pt.y1);
        ctx.strokeStyle = sig.stroke;
        ctx.lineWidth = 1.25;
        ctx.stroke();

        // Parallel secondary circuit trace offset
        ctx.beginPath();
        ctx.moveTo(pt.x0, pt.y0 + 7);
        ctx.bezierCurveTo(pt.cx1, pt.cy1 + 7, pt.cx2, pt.cy2 + 7, pt.x1, pt.y1 + 7);
        ctx.strokeStyle = sig.stroke;
        ctx.globalAlpha = 0.45;
        ctx.lineWidth = 0.75;
        ctx.stroke();
        ctx.globalAlpha = 1;
      }
      ctx.restore();

      // 3. Update Packets & Trigger Relay Node Pulses
      if (!staticMode) {
        for (const relay of relays) {
          relay.pulse = Math.max(0.12, relay.pulse - dt * 1.4);
          relay.ripple = Math.max(0, relay.ripple - dt * 1.2);
        }

        for (const pkt of packets) {
          pkt.t = (pkt.t + pkt.speed * dt) % 1;
          for (const relay of relays) {
            if (relay.pathwayIndex === pkt.pathwayIndex && Math.abs(relay.t - pkt.t) < 0.025) {
              relay.pulse = 1;
            }
          }
        }
      }

      // 4. Render Glowing Relay Nodes with Cursor-Repulsion/Attraction Ripples
      ctx.save();
      ctx.globalCompositeOperation = palette.isLight ? 'source-over' : 'lighter';

      for (const relay of relays) {
        const path = PATHWAYS[relay.pathwayIndex];
        const pos = getPoint(path, relay.t, parallaxX, parallaxY);
        const sig = palette.signals[relay.kind];

        let rx = pos.x;
        let ry = pos.y;
        const dx = rx - pointerX;
        const dy = ry - pointerY;
        const dist = Math.hypot(dx, dy);

        if (!staticMode && dist < 150 && dist > 0.1) {
          const force = (1 - dist / 150) * 9;
          rx += (dx / dist) * force;
          ry += (dy / dist) * force;
          relay.ripple = Math.max(relay.ripple, 1 - dist / 150);
        }

        const radius = 4.5 + relay.pulse * 3.5;

        // Expanding pulse/ripple halo
        if (relay.pulse > 0.25 || relay.ripple > 0.05) {
          const haloRadius = radius + (1 - relay.pulse) * 14 + relay.ripple * 16;
          ctx.beginPath();
          ctx.arc(rx, ry, haloRadius, 0, Math.PI * 2);
          ctx.strokeStyle = sig.glow;
          ctx.globalAlpha = Math.min(0.65, relay.pulse * 0.45 + relay.ripple * 0.4);
          ctx.lineWidth = 1.2;
          ctx.stroke();
        }

        // Hexagonal or circular relay shell
        ctx.globalAlpha = 0.55 + relay.pulse * 0.45;
        if (relay.shape === 'hex') {
          drawHexagon(ctx, rx, ry, radius);
        } else {
          ctx.beginPath();
          ctx.arc(rx, ry, radius, 0, Math.PI * 2);
        }
        ctx.fillStyle = sig.glow;
        ctx.fill();
        ctx.strokeStyle = sig.core;
        ctx.lineWidth = 1.2;
        ctx.stroke();

        // Crisp inner core
        ctx.globalAlpha = 0.9;
        ctx.beginPath();
        ctx.arc(rx, ry, 1.8, 0, Math.PI * 2);
        ctx.fillStyle = sig.head;
        ctx.fill();
      }

      // 5. Render Elongated Glowing Data Packets with Fading Comet Tails
      for (const pkt of packets) {
        const path = PATHWAYS[pkt.pathwayIndex];
        const sig = palette.signals[pkt.kind];
        const segments = 7;

        for (let s = segments; s >= 0; s--) {
          const segT = (pkt.t - (s / segments) * pkt.length + 1) % 1;
          const pos = getPoint(path, segT, parallaxX, parallaxY);
          const angle = Math.atan2(pos.ty, pos.tx);
          const ratio = 1 - s / (segments + 1);

          ctx.save();
          ctx.translate(pos.x, pos.y);
          ctx.rotate(angle);

          if (s === 0) {
            ctx.globalAlpha = palette.isLight ? 0.38 : 0.55;
            ctx.beginPath();
            ctx.ellipse(0, 0, 12, 4.2, 0, 0, Math.PI * 2);
            ctx.fillStyle = sig.glow;
            ctx.fill();

            ctx.globalAlpha = 0.98;
            ctx.beginPath();
            ctx.ellipse(0, 0, 6.5, 1.8, 0, 0, Math.PI * 2);
            ctx.fillStyle = sig.head;
            ctx.fill();
          } else {
            ctx.globalAlpha = ratio * 0.42;
            ctx.beginPath();
            ctx.ellipse(0, 0, 5.5 * ratio, 1.6 * ratio, 0, 0, Math.PI * 2);
            ctx.fillStyle = sig.core;
            ctx.fill();
          }
          ctx.restore();
        }
      }

      ctx.restore();
    };

    resize();
    window.addEventListener('resize', resize);
    window.addEventListener('pointermove', handlePointerMove, { passive: true });
    window.addEventListener('pointerleave', handlePointerLeave);

    if (isReducedMotion) {
      drawFrame(0, true);
    } else {
      lastTime = performance.now();
      const tick = (now: number) => {
        const dt = Math.min(0.05, Math.max(0.001, (now - lastTime) / 1000));
        lastTime = now;
        drawFrame(dt, false);
        animId = window.requestAnimationFrame(tick);
      };
      animId = window.requestAnimationFrame(tick);
    }

    return () => {
      if (animId) window.cancelAnimationFrame(animId);
      window.removeEventListener('resize', resize);
      window.removeEventListener('pointermove', handlePointerMove);
      window.removeEventListener('pointerleave', handlePointerLeave);
    };
  }, [isReducedMotion, palette]);

  return (
    <div
      className="fixed inset-0 pointer-events-none z-0 overflow-hidden select-none"
      aria-hidden="true"
      data-testid="cyber-background"
      data-reduced-motion={isReducedMotion ? 'true' : 'false'}
    >
      <canvas ref={canvasRef} className="block w-full h-full" />
    </div>
  );
};

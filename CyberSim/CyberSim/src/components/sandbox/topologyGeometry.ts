import type { NetworkNode, NetworkPacket } from '@/simulation/networkEngine';

export const CARD_WIDTH = 176;
export const CARD_HEIGHT = 84;

export interface PortLinkGeometry {
  sx: number;
  sy: number;
  ex: number;
  ey: number;
  pathD: string;
  labelX: number;
  labelY: number;
  pointAt: (t: number) => { x: number; y: number };
}

/**
 * Computes card-perimeter port coordinates, SVG path, gap-centered interface
 * label coordinates, and a parametric point sampler for animated packets.
 */
export function computePortLinkGeometry(
  src: NetworkNode,
  dst: NetworkNode
): PortLinkGeometry {
  const sameRow = Math.abs(src.y - dst.y) <= 24;
  const sameCol = Math.abs(src.x - dst.x) <= 24;

  // 1. Horizontal backbone link: right-edge port -> left-edge port
  if (sameRow && dst.x >= src.x) {
    const sx = src.x + CARD_WIDTH;
    const sy = src.y + CARD_HEIGHT / 2;
    const ex = dst.x;
    const ey = dst.y + CARD_HEIGHT / 2;
    return {
      sx,
      sy,
      ex,
      ey,
      pathD: `M ${sx} ${sy} L ${ex} ${ey}`,
      labelX: (sx + ex) / 2,
      labelY: (sy + ey) / 2,
      pointAt: (t: number) => ({
        x: sx + (ex - sx) * t,
        y: sy + (ey - sy) * t,
      }),
    };
  }

  // 2. Straight vertical downward branch: bottom-edge port -> top-edge port
  if (sameCol && dst.y > src.y) {
    const sx = src.x + CARD_WIDTH / 2;
    const sy = src.y + CARD_HEIGHT;
    const ex = dst.x + CARD_WIDTH / 2;
    const ey = dst.y;
    return {
      sx,
      sy,
      ex,
      ey,
      pathD: `M ${sx} ${sy} L ${ex} ${ey}`,
      labelX: sx,
      labelY: (sy + ey) / 2,
      pointAt: (t: number) => ({
        x: sx + (ex - sx) * t,
        y: sy + (ey - sy) * t,
      }),
    };
  }

  // 3. Downward side-branch orthogonal elbow: bottom-edge port -> left/right-edge port
  if (dst.y > src.y) {
    const sx = src.x + CARD_WIDTH / 2;
    const sy = src.y + CARD_HEIGHT;
    const goingRight = dst.x >= src.x;
    const ex = goingRight ? dst.x : dst.x + CARD_WIDTH;
    const ey = dst.y + CARD_HEIGHT / 2;
    const signX = goingRight ? 1 : -1;
    const r = Math.min(12, Math.abs(ey - sy) * 0.4, Math.abs(ex - sx) * 0.4);
    const pathD = `M ${sx} ${sy} L ${sx} ${ey - r} Q ${sx} ${ey} ${sx + signX * r} ${ey} L ${ex} ${ey}`;
    const vLen = Math.max(1, Math.abs(ey - sy));
    const hLen = Math.max(1, Math.abs(ex - sx));
    const totalLen = vLen + hLen;
    const splitT = vLen / totalLen;

    return {
      sx,
      sy,
      ex,
      ey,
      pathD,
      labelX: sx + (ex - sx) * 0.5,
      labelY: ey,
      pointAt: (t: number) => {
        if (t <= splitT) {
          const local = t / splitT;
          return { x: sx, y: sy + (ey - sy) * local };
        }
        const local = (t - splitT) / (1 - splitT);
        return { x: sx + (ex - sx) * local, y: ey };
      },
    };
  }

  // 4. Reverse / upward fallback: horizontal or vertical edge-to-edge
  const sx = dst.x < src.x ? src.x : src.x + CARD_WIDTH;
  const sy = src.y + CARD_HEIGHT / 2;
  const ex = dst.x < src.x ? dst.x + CARD_WIDTH : dst.x;
  const ey = dst.y + CARD_HEIGHT / 2;
  return {
    sx,
    sy,
    ex,
    ey,
    pathD: `M ${sx} ${sy} L ${ex} ${ey}`,
    labelX: (sx + ex) / 2,
    labelY: (sy + ey) / 2,
    pointAt: (t: number) => ({
      x: sx + (ex - sx) * t,
      y: sy + (ey - sy) * t,
    }),
  };
}

/**
 * Computes animated packet coordinates along perimeter-to-perimeter paths.
 */
export function getPacketPositionOnPortPath(
  nodes: NetworkNode[],
  pkt: NetworkPacket
): { x: number; y: number } | null {
  if (pkt.pathNodeIds.length < 2) return null;
  const totalSegs = pkt.pathNodeIds.length - 1;
  const scaled = (pkt.progress / 100) * totalSegs;
  const idx = Math.min(totalSegs - 1, Math.floor(scaled));
  const localT = scaled - idx;
  const a = nodes.find((n) => n.id === pkt.pathNodeIds[idx]);
  const b = nodes.find((n) => n.id === pkt.pathNodeIds[idx + 1]);
  if (!a || !b) return null;
  return computePortLinkGeometry(a, b).pointAt(localT);
}

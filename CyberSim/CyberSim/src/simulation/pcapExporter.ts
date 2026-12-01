import { NetworkPacket } from './networkEngine';

function ipv4ToBytes(ip: string): [number, number, number, number] {
  const parts = ip.split('.').map((p) => Math.max(0, Math.min(255, Number(p) || 0)));
  return [parts[0] || 10, parts[1] || 0, parts[2] || 0, parts[3] || 1];
}

function writeUint16BE(buf: Uint8Array, offset: number, val: number) {
  buf[offset] = (val >>> 8) & 0xff;
  buf[offset + 1] = val & 0xff;
}

function writeUint32LE(buf: Uint8Array, offset: number, val: number) {
  buf[offset] = val & 0xff;
  buf[offset + 1] = (val >>> 8) & 0xff;
  buf[offset + 2] = (val >>> 16) & 0xff;
  buf[offset + 3] = (val >>> 24) & 0xff;
}

function writeUint32BE(buf: Uint8Array, offset: number, val: number) {
  buf[offset] = (val >>> 24) & 0xff;
  buf[offset + 1] = (val >>> 16) & 0xff;
  buf[offset + 2] = (val >>> 8) & 0xff;
  buf[offset + 3] = val & 0xff;
}

function encodePacketFrame(pkt: NetworkPacket): Uint8Array {
  const payloadBytes = new TextEncoder().encode(pkt.payload || '');
  const isUdp = pkt.protocol === 'DNS_TUNNEL';
  const l4Len = isUdp ? 8 : 20;
  const ipTotalLen = 20 + l4Len + payloadBytes.length;
  const frameLen = 14 + ipTotalLen;
  const frame = new Uint8Array(frameLen);

  // 14-byte Ethernet II header (Dst MAC, Src MAC, EtherType 0x0800 IPv4)
  frame.set([0x02, 0x00, 0x00, 0x00, 0x00, 0x02], 0);
  frame.set([0x02, 0x00, 0x00, 0x00, 0x00, 0x01], 6);
  writeUint16BE(frame, 12, 0x0800);

  // 20-byte IPv4 Header (offset 14)
  const ipOff = 14;
  frame[ipOff] = 0x45; // Version 4, IHL 5
  frame[ipOff + 1] = 0x00;
  writeUint16BE(frame, ipOff + 2, ipTotalLen);
  writeUint16BE(frame, ipOff + 4, pkt.seq & 0xffff);
  writeUint16BE(frame, ipOff + 6, 0x4000); // Don't Fragment
  frame[ipOff + 8] = Math.max(1, Math.min(255, pkt.ttl ?? 64));
  frame[ipOff + 9] = isUdp ? 17 : 6; // UDP=17, TCP=6
  const srcBytes = ipv4ToBytes(pkt.natSrcIp || pkt.srcIp);
  const dstBytes = ipv4ToBytes(pkt.natDstIp || pkt.dstIp);
  frame.set(srcBytes, ipOff + 12);
  frame.set(dstBytes, ipOff + 16);

  // IPv4 Header Checksum
  let sum = 0;
  for (let i = 0; i < 20; i += 2) {
    if (i === 10) continue;
    sum += (frame[ipOff + i] << 8) | frame[ipOff + i + 1];
  }
  while (sum >>> 16) sum = (sum & 0xffff) + (sum >>> 16);
  writeUint16BE(frame, ipOff + 10, (~sum) & 0xffff);

  // L4 Header (offset 34)
  const l4Off = 34;
  writeUint16BE(frame, l4Off, pkt.srcPort & 0xffff);
  writeUint16BE(frame, l4Off + 2, pkt.dstPort & 0xffff);
  if (isUdp) {
    writeUint16BE(frame, l4Off + 4, 8 + payloadBytes.length);
    writeUint16BE(frame, l4Off + 6, 0);
  } else {
    writeUint32BE(frame, l4Off + 4, pkt.seq * 1000);
    writeUint32BE(frame, l4Off + 8, pkt.seq * 1000 + 1);
    frame[l4Off + 12] = 0x50; // Data offset = 5 (20 bytes)
    frame[l4Off + 13] = pkt.protocol === 'SYN_FLOOD' ? 0x02 : 0x18; // SYN or PSH+ACK
    writeUint16BE(frame, l4Off + 14, 64240);
  }

  frame.set(payloadBytes, l4Off + l4Len);
  return frame;
}

export function buildPcapBytes(packets: NetworkPacket[]): Uint8Array {
  // 24-byte libpcap global header (little-endian magic 0xa1b2c3d4)
  const globalHeader = new Uint8Array(24);
  writeUint32LE(globalHeader, 0, 0xa1b2c3d4);
  globalHeader[4] = 2; // major version 2
  globalHeader[5] = 0;
  globalHeader[6] = 4; // minor version 4
  globalHeader[7] = 0;
  writeUint32LE(globalHeader, 16, 65535); // snaplen
  writeUint32LE(globalHeader, 20, 1); // LINKTYPE_ETHERNET

  const ordered = [...packets].reverse();
  const records: Uint8Array[] = [globalHeader];
  const baseSec = Math.floor(Date.now() / 1000);

  ordered.forEach((pkt, idx) => {
    const frame = encodePacketFrame(pkt);
    const recHdr = new Uint8Array(16);
    writeUint32LE(recHdr, 0, baseSec + idx);
    writeUint32LE(recHdr, 4, (idx * 50000) % 1000000);
    writeUint32LE(recHdr, 8, frame.length);
    writeUint32LE(recHdr, 12, frame.length);
    records.push(recHdr, frame);
  });

  const totalLen = records.reduce((acc, r) => acc + r.length, 0);
  const out = new Uint8Array(totalLen);
  let offset = 0;
  for (const r of records) {
    out.set(r, offset);
    offset += r.length;
  }
  return out;
}

export async function computeSha256Hex(data: Uint8Array | string): Promise<string> {
  const bytes = typeof data === 'string' ? new TextEncoder().encode(data) : data;
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  const digest = await globalThis.crypto.subtle.digest('SHA-256', copy.buffer);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

export async function downloadPcapFile(
  packets: NetworkPacket[],
  filename = `cybersim-capture-${Date.now()}.pcap`
): Promise<{ sha256: string; filename: string; bytes: number }> {
  const bytes = buildPcapBytes(packets);
  const sha256 = await computeSha256Hex(bytes);
  const blob = new Blob([bytes.buffer as ArrayBuffer], {
    type: 'application/vnd.tcpdump.pcap',
  });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
  return { sha256, filename, bytes: bytes.length };
}

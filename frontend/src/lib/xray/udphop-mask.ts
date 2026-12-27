type Raw = Record<string, unknown>;

// URL only accepts one port. Keep the full Hysteria2 authority list for the
// label and UDP mask, matching cutHysteria2HopPorts in the subscription parser.
export function splitHysteria2HopPorts(link: string): { urlText: string; hopPorts: string } | null {
  const match = /^((?:hysteria2|hy2):\/\/[^/?#]*:)([\d,-]+)(?=[/?#]|$)/i.exec(link);
  if (!match || !/[,-]/.test(match[2])) return { urlText: link, hopPorts: '' };

  const ranges: string[] = [];
  for (const part of match[2].split(',')) {
    const span = /^(\d+)(?:-(\d+))?$/.exec(part);
    if (!span) return null;
    const lo = Number(span[1]);
    const hi = Number(span[2] ?? span[1]);
    if (lo < 1 || hi < 1 || lo > 65535 || hi > 65535) return null;
    ranges.push(lo > hi ? `${span[2]}-${span[1]}` : part);
  }
  const hopPorts = ranges.join(',');
  const first = hopPorts.split(/[,-]/, 1)[0];
  return { urlText: match[1] + first + link.slice(match[0].length), hopPorts };
}

function isEmptyHopValue(value: unknown): boolean {
  return value == null || value === 0 || (typeof value === 'string' && value.trim() === '');
}

// xray-core 26.9.9 hops a client only through the "udphop" UDP mask. Mirrors
// internal/util/maskcompat: quicParams.udpHop becomes an intervalRemote mask.
export function upgradeLegacyUdpHop(finalmask: Raw): { next: Raw; changed: boolean } {
  const quicParams = finalmask.quicParams;
  if (!quicParams || typeof quicParams !== 'object' || !('udpHop' in quicParams)) {
    return { next: finalmask, changed: false };
  }
  const { udpHop, ...restQuic } = quicParams as Raw;
  const next: Raw = { ...finalmask };
  if (Object.keys(restQuic).length > 0) next.quicParams = restQuic;
  else delete next.quicParams;

  const hop = (udpHop && typeof udpHop === 'object' ? udpHop : {}) as Raw;
  const udp = Array.isArray(finalmask.udp) ? [...(finalmask.udp as unknown[])] : [];
  const hasMask = udp.some(isUdpHopMask);
  if (!isEmptyHopValue(hop.ports) && !hasMask) {
    const settings: Raw = { mode: 'intervalRemote', remotePorts: hop.ports };
    if (!isEmptyHopValue(hop.interval)) settings.interval = hop.interval;
    udp.push({ type: 'udphop', settings });
    next.udp = udp;
  }
  return { next, changed: true };
}

function isUdpHopMask(mask: unknown): boolean {
  return String((mask as Raw | null)?.type ?? '').toLowerCase() === 'udphop';
}

// Mirrors maskcompat.NormalizeUDPHop: the core reverses the UDP masks and refuses ("incorrect
// index") a udphop anywhere but the socket end, so the last one listed is kept alone, last.
export function normalizeUdpHop(finalmask: Raw): { next: Raw; changed: boolean } {
  const udp = Array.isArray(finalmask.udp) ? (finalmask.udp as unknown[]) : [];
  const hops = udp.filter(isUdpHopMask);
  if (hops.length === 0 || (hops.length === 1 && isUdpHopMask(udp[udp.length - 1]))) {
    return { next: finalmask, changed: false };
  }
  const next = {
    ...finalmask,
    udp: [...udp.filter((m) => !isUdpHopMask(m)), hops[hops.length - 1]],
  };
  return { next, changed: true };
}

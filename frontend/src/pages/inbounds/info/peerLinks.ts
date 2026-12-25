import type { HostRecord } from '@/schemas/api/host';
import { hostLinksClosed, withHostEndpoints } from '@/lib/hosts/host-link';
import { inboundFromDb } from '@/lib/xray/inbound-from-db';
import {
  type GenWireguardFanoutInput,
  genAmneziaWGPeerConfigs,
  genAmneziaWGPeerLinks,
  genAwgConfig,
  genAwgLink,
  genWireguardPeerConfigs,
  genWireguardPeerLinks,
  preferPublicHost,
  resolveAddr,
} from '@/lib/xray/inbound-link';
import type { AwgInboundSettings } from '@/schemas/protocols/inbound/awg';

import type { DBInboundLike } from './types';

export function infoLinkInput(
  dbInbound: DBInboundLike,
  hosts: HostRecord[],
  nodeAddress = '',
  publicHost = '',
  peerOffset = 0,
): GenWireguardFanoutInput | undefined {
  const baseInbound = inboundFromDb(dbInbound);
  if (hostLinksClosed(baseInbound, dbInbound.id, hosts)) return undefined;
  const fallbackHostname = preferPublicHost(window.location.hostname, publicHost);
  return {
    inbound: withHostEndpoints(baseInbound, dbInbound.id, hosts, nodeAddress, fallbackHostname),
    remark: dbInbound.remark,
    hostOverride: nodeAddress,
    fallbackHostname,
    peerOffset,
  };
}

function awgPeerOutputs(input: GenWireguardFanoutInput) {
  const settings = input.inbound.settings as AwgInboundSettings;
  const clients = settings.clients ?? [];
  const offset = input.peerOffset ?? 0;
  const address = resolveAddr(input.inbound, input.hostOverride ?? '', input.fallbackHostname);
  const configs: string[][] = [];
  const links: string[][] = [];
  for (let i = 0; i < clients.length; i++) {
    const peerIndex = offset + i;
    configs.push([
      genAwgConfig({
        settings,
        address,
        port: input.inbound.port,
        remark: input.remark,
        peerIndex,
      }),
    ]);
    links.push([
      genAwgLink({
        settings,
        address,
        port: input.inbound.port,
        remark: input.remark,
        peerIndex,
      }),
    ]);
  }
  return { configs, links };
}

export function tunnelInfoOutputs(input?: GenWireguardFanoutInput) {
  switch (input?.inbound.protocol) {
    case 'wireguard':
      return { configs: genWireguardPeerConfigs(input), links: genWireguardPeerLinks(input) };
    case 'amneziawg':
      return { configs: genAmneziaWGPeerConfigs(input), links: genAmneziaWGPeerLinks(input) };
    case 'awg':
      return awgPeerOutputs(input);
    default:
      return { configs: [], links: [] };
  }
}

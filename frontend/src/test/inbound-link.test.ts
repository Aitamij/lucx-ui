/// <reference types="vite/client" />
import { describe, expect, it } from 'vitest';

import {
  amneziawgConfigFromLink,
  genAmneziaWGConfig,
  genAmneziaWGLink,
  genAllLinks,
  genInboundLinks,
  genTuicLink,
  genVlessLink,
  genWireguardConfig,
  genWireguardLink,
  isPostQuantumLink,
  preferPublicHost,
  resolveAddr,
  wireguardServerPublicKey,
} from '@/lib/xray/inbound-link';
import { InboundSchema } from '@/schemas/api/inbound';
import type { AmneziawgInboundSettings } from '@/schemas/protocols/inbound/amneziawg';
import type { WireguardInboundSettings } from '@/schemas/protocols/inbound/wireguard';
import { vpnConfFromLink } from '@/lib/awg/vpnuri';

// Snapshot baseline for the share-link generators. Snapshots were locked
// at the close of the legacy class migration — at that point each
// generator was verified byte-equal to the corresponding legacy Inbound
// class method. Future drift past this baseline is a regression.

const fullFixtures = import.meta.glob<unknown>('./golden/fixtures/inbound-full/*.json', {
  eager: true,
  import: 'default',
});
// LUCX-HOOK: AWG — version-gated share-link + .conf generation. The emitted
// field set is gated by settings.awgVersion (the server ceiling): S3/S4 and
// I1-I5 are AWG v2+; HeaderProtectionKey is AWG3-only. An override below the
// ceiling clamps the .conf set (clients-page export selector); share-links use
// the ceiling.
import { genAwgConfig, genAwgLink } from '@/lib/xray/inbound-link';
import type { AwgInboundSettings } from '@/schemas/protocols/inbound/awg';

function awgSettings(version: '1.5' | '2' | '3' | '3.1'): AwgInboundSettings {
  return {
    privateKey: 'serverPrivKeyBase64',
    publicKey: '',
    address: '10.8.0.1/24',
    mtu: 1320,
    obfLevel: 3,
    mimicryProfile: 'quic',
    browserProfile: 'chrome',
    region: 'world',
    jc: 5,
    jmin: 50,
    jmax: 200,
    s1: 30,
    s2: 60,
    s3: 20,
    s4: 25,
    h1: '100000-500000',
    h2: '600000-900000',
    h3: '1000000-1500000',
    h4: '1600000-2000000',
    i1: '<b 0xaa>',
    i2: '<b 0xbb>',
    i3: '<b 0xcc>',
    i4: '<b 0xdd>',
    i5: '<b 0xee>',
    headerProtectionKey: 'aBcD...base64hpk==',
    awgVersion: version,
    contentPaddingAddition: '0',
    rekeyAfterTime: '0',
    rekeyTimeout: '0',
    rejectAfterTime: '0',
    keepaliveTimeout: '0',
    maxHandshakeAttempts: '0',
    randomTrailers: version === '3.1',
    disableCookies: false,
    routeThroughXray: true,
    outboundTag: '',
    p2p: false,
    clients: [
      {
        privateKey: 'clientPrivKeyBase64',
        publicKey: 'peerPub',
        preSharedKey: 'psk',
        allowedIPs: ['10.8.0.2/32'],
        keepAlive: '25',
        email: 'u',
        limitIp: 0,
        totalGB: 0,
        expiryTime: 0,
        enable: true,
        tgId: 0,
        subId: '',
        comment: '',
        reset: 0,
      },
    ] as AwgInboundSettings['clients'],
  };
}

describe('genAwgLink + genAwgConfig version gating', () => {
  it('encodes spaces in i1-i5 as %20, never + (#315 — Throne tag grammar)', () => {
    const link = genAwgLink({
      settings: awgSettings('2'),
      address: 'wg.example.test',
      port: 51820,
      peerIndex: 0,
    });
    expect(link).toContain('i1=%3Cb%200xaa%3E');
    expect(link).toMatch(/i1=%3Cb%200xaa%3E/);
    expect(link).not.toMatch(/i1=[^&]*\+/);
    expect(new URL(link).searchParams.get('i1')).toBe('<b 0xaa>');
  });

  it('v3 emits S3/S4, I1-I5, and headerprotectionkey', () => {
    const link = genAwgLink({
      settings: awgSettings('3'),
      address: 'wg.example.test',
      port: 51820,
      peerIndex: 0,
    });
    const config = genAwgConfig({
      settings: awgSettings('3'),
      address: 'wg.example.test',
      port: 51820,
      peerIndex: 0,
    });
    const u = new URL(link);
    expect(u.searchParams.get('s3')).toBe('20');
    expect(u.searchParams.get('s4')).toBe('25');
    expect(u.searchParams.get('i5')).toBe('<b 0xee>');
    expect(u.searchParams.get('headerprotectionkey')).toBe('aBcD...base64hpk==');
    expect(config).toContain('S3 = 20');
    expect(config).toContain('HeaderProtectionKey = aBcD...base64hpk==');
  });

  it('v2 emits S3/S4 and I1-I5 but NOT headerprotectionkey', () => {
    const link = genAwgLink({
      settings: awgSettings('2'),
      address: 'wg.example.test',
      port: 51820,
      peerIndex: 0,
    });
    const config = genAwgConfig({
      settings: awgSettings('2'),
      address: 'wg.example.test',
      port: 51820,
      peerIndex: 0,
    });
    const u = new URL(link);
    expect(u.searchParams.get('s3')).toBe('20');
    expect(u.searchParams.get('headerprotectionkey')).toBeNull();
    expect(config).toContain('S3 = 20');
    expect(config).not.toContain('HeaderProtectionKey');
  });

  it('v1.5 omits S3/S4, I1-I5, and headerprotectionkey', () => {
    const link = genAwgLink({
      settings: awgSettings('1.5'),
      address: 'wg.example.test',
      port: 51820,
      peerIndex: 0,
    });
    const config = genAwgConfig({
      settings: awgSettings('1.5'),
      address: 'wg.example.test',
      port: 51820,
      peerIndex: 0,
    });
    const u = new URL(link);
    expect(u.searchParams.get('s3')).toBeNull();
    expect(u.searchParams.get('i1')).toBeNull();
    expect(u.searchParams.get('headerprotectionkey')).toBeNull();
    expect(config).not.toContain('S3 =');
    expect(config).toContain('S1 = 30');
  });

  it('genAwgConfig clamps an override below the ceiling', () => {
    const config = genAwgConfig({
      settings: awgSettings('3'),
      address: 'wg.example.test',
      port: 51820,
      peerIndex: 0,
      awgVersionOverride: '1.5',
    });
    expect(config).not.toContain('S3 =');
    expect(config).not.toContain('HeaderProtectionKey');
    expect(config).toContain('Jc = 5');
  });

  it('does not treat form password as PresharedKey', () => {
    const settings = awgSettings('2');
    settings.clients[0] = {
      ...settings.clients[0],
      preSharedKey: '',
      password: 'vgmg2ms952ceemgc',
    };
    const config = genAwgConfig({
      settings,
      address: 'wg.example.test',
      port: 51820,
      peerIndex: 0,
    });
    const link = genAwgLink({
      settings,
      address: 'wg.example.test',
      port: 51820,
      peerIndex: 0,
    });
    expect(config).not.toContain('PresharedKey');
    expect(new URL(link).searchParams.get('presharedkey')).toBeNull();
  });

  it('v3.1 emits RandomTrailers and keeps HPK', () => {
    const settings = awgSettings('3.1');
    const link = genAwgLink({ settings, address: 'wg.example.test', port: 51820, peerIndex: 0 });
    const config = genAwgConfig({
      settings,
      address: 'wg.example.test',
      port: 51820,
      peerIndex: 0,
    });
    const u = new URL(link);
    expect(u.searchParams.get('headerprotectionkey')).toBe('aBcD...base64hpk==');
    expect(u.searchParams.get('randomtrailers')).toBe('true');
    expect(u.searchParams.get('disablecookies')).toBeNull();
    expect(config).toContain('HeaderProtectionKey = aBcD...base64hpk==');
    expect(config).toContain('RandomTrailers = on');
    expect(config).not.toContain('DisableCookies');
  });

  it('v3 does NOT emit AdvancedSecurity (kernel ignores it, risks parse errors)', () => {
    const config = genAwgConfig({
      settings: awgSettings('3'),
      address: 'wg.example.test',
      port: 51820,
      peerIndex: 0,
    });
    expect(config).not.toContain('AdvancedSecurity');
  });

  it('v2 does NOT emit AdvancedSecurity', () => {
    const config = genAwgConfig({
      settings: awgSettings('2'),
      address: 'wg.example.test',
      port: 51820,
      peerIndex: 0,
    });
    expect(config).not.toContain('AdvancedSecurity');
  });

  it('v1.5 does NOT emit AdvancedSecurity', () => {
    const config = genAwgConfig({
      settings: awgSettings('1.5'),
      address: 'wg.example.test',
      port: 51820,
      peerIndex: 0,
    });
    expect(config).not.toContain('AdvancedSecurity');
  });

  it('v3 config does not emit zero-valued AWG3 device timers', () => {
    const config = genAwgConfig({
      settings: awgSettings('3'),
      address: 'wg.example.test',
      port: 51820,
      peerIndex: 0,
    });
    expect(config).not.toContain('ContentPaddingAddition');
    expect(config).not.toContain('RekeyAfterTime');
    expect(config).not.toContain('RekeyTimeout');
    expect(config).not.toContain('RejectAfterTime');
    expect(config).not.toContain('KeepaliveTimeout');
    expect(config).not.toContain('MaxHandshakeAttempts');
  });

  // Д3: a local inbound whose host lacks 3.1 tools must not enable
  // RandomTrailers — the server .conf drops it (awg.AwgVersionFieldsAllowed).
  it('local inbound + unsupported host strips RandomTrailers from genAwgConfig', () => {
    const config = genAwgConfig({
      settings: awgSettings('3.1'),
      address: 'wg.example.test',
      port: 51820,
      peerIndex: 0,
      nodeId: null,
      hostAwgSupport: { moduleAwg3: false, moduleAwg31: false },
    });
    expect(config).not.toContain('RandomTrailers');
  });

  it('node-hosted inbound keeps RandomTrailers in genAwgConfig regardless of this host', () => {
    const config = genAwgConfig({
      settings: awgSettings('3.1'),
      address: 'wg.example.test',
      port: 51820,
      peerIndex: 0,
      nodeId: 7,
      hostAwgSupport: { moduleAwg3: false, moduleAwg31: false },
    });
    expect(config).toContain('RandomTrailers = on');
  });

  it('local inbound + unsupported host strips randomtrailers from genAwgLink', () => {
    const link = genAwgLink({
      settings: awgSettings('3.1'),
      address: 'wg.example.test',
      port: 51820,
      peerIndex: 0,
      nodeId: null,
      hostAwgSupport: { moduleAwg3: false, moduleAwg31: false },
    });
    expect(new URL(link).searchParams.get('randomtrailers')).toBeNull();
  });

  it('node-hosted inbound keeps randomtrailers in genAwgLink regardless of this host', () => {
    const link = genAwgLink({
      settings: awgSettings('3.1'),
      address: 'wg.example.test',
      port: 51820,
      peerIndex: 0,
      nodeId: 7,
      hostAwgSupport: { moduleAwg3: false, moduleAwg31: false },
    });
    expect(new URL(link).searchParams.get('randomtrailers')).toBe('true');
  });
});

// Д3, round 2: the InboundsPage "Export" button goes through genInboundLinks,
// not genAwgConfigs directly — the gate must survive that extra hop too.
describe('genInboundLinks awg export path', () => {
  const inbound = { protocol: 'awg', port: 51820, settings: awgSettings('3.1') };

  it('local inbound + unsupported host strips RandomTrailers via genInboundLinks', () => {
    const block = genInboundLinks({
      inbound: inbound as never,
      hostOverride: 'wg.example.test',
      fallbackHostname: 'fallback.test',
      nodeId: null,
      hostAwgSupport: { moduleAwg3: false, moduleAwg31: false },
    });
    expect(block).not.toContain('RandomTrailers');
  });

  it('node-hosted inbound keeps RandomTrailers via genInboundLinks', () => {
    const block = genInboundLinks({
      inbound: inbound as never,
      hostOverride: 'wg.example.test',
      fallbackHostname: 'fallback.test',
      nodeId: 7,
      hostAwgSupport: { moduleAwg3: false, moduleAwg31: false },
    });
    expect(block).toContain('RandomTrailers = on');
  });
});
// END LUCX-HOOK

describe('wireguardServerPublicKey', () => {
  it.each(['bad!', btoa('x'.repeat(31)), btoa('x'.repeat(33))])(
    'rejects malformed or wrong-length key %s',
    (secret) => {
      expect(wireguardServerPublicKey(secret)).toBe('');
    },
  );

  it('derives the RFC 7748 section 6.1 public key', () => {
    expect(wireguardServerPublicKey('dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo=')).toBe(
      'hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo=',
    );
  });
});

function fixtureName(path: string): string {
  const file = path.split('/').pop() ?? path;
  return file.replace(/\.json$/, '');
}

function fixturesForProtocol(protocol: string): Array<[string, Record<string, unknown>]> {
  return Object.entries(fullFixtures)
    .filter(([, raw]) => (raw as { protocol?: string }).protocol === protocol)
    .map(([path, raw]): [string, Record<string, unknown>] => [
      fixtureName(path),
      raw as Record<string, unknown>,
    ])
    .sort(([a], [b]) => a.localeCompare(b));
}

describe('genWireguardLink + genWireguardConfig', () => {
  const fixtures = fixturesForProtocol('wireguard');
  expect(fixtures.length, 'need at least one wireguard full-inbound fixture').toBeGreaterThan(0);

  for (const [name, raw] of fixtures) {
    it(`${name}: byte-stable`, () => {
      const typed = InboundSchema.parse(raw);
      if (typed.protocol !== 'wireguard') throw new Error('not a wireguard fixture');
      // InboundSchema is an intersection of two DUs, so TS can't auto-narrow
      // `settings` from `protocol`. The runtime guard above is the real
      // check; this cast just helps the type checker.
      const settings = typed.settings as WireguardInboundSettings;

      const link = genWireguardLink({
        settings,
        address: 'wg.example.test',
        port: typed.port,
        remark: 'wg-peer-1',
        peerIndex: 0,
      });
      const config = genWireguardConfig({
        settings,
        address: 'wg.example.test',
        port: typed.port,
        remark: 'wg-peer-1',
        peerIndex: 0,
      });
      expect({ link, config }).toMatchSnapshot();
    });
  }
});

describe('genWireguardLink + genWireguardConfig multi allowedIPs', () => {
  const settings = {
    secretKey: '',
    mtu: 1280,
    dns: '',
    peers: [
      {
        privateKey: 'cLI',
        allowedIPs: ['10.0.0.2/32', 'fd00::2/128'],
      },
    ],
  } as unknown as WireguardInboundSettings;

  it('joins every allowed IP into the share-link address param', () => {
    const link = genWireguardLink({
      settings,
      address: 'wg.example.test',
      port: 51820,
      remark: 'dual-stack',
      peerIndex: 0,
    });
    const u = new URL(link);
    expect(u.searchParams.get('address')).toBe('10.0.0.2/32,fd00::2/128');
  });

  it('joins every allowed IP into the .conf Address line', () => {
    const config = genWireguardConfig({
      settings,
      address: 'wg.example.test',
      port: 51820,
      remark: 'dual-stack',
      peerIndex: 0,
    });
    expect(config).toContain('Address = 10.0.0.2/32, fd00::2/128\n');
  });
});

describe('genWireguardLink peer parameters', () => {
  // The subscription link carries these (internal/sub genWireguardLink); a panel QR
  // without the preshared key imports a peer whose handshake the server drops.
  it('carries the preshared key, keepalive and DNS like the subscription link', () => {
    const settings = {
      secretKey: '',
      dns: '1.1.1.1, 1.0.0.1',
      peers: [
        {
          privateKey: 'cLI',
          allowedIPs: ['10.0.0.2/32'],
          preSharedKey: 'q+3Lr/Hk0zYp7cXmVd2aWf9tGn1sBe4uJo6iR8lKwE0=',
          keepAlive: 25,
        },
      ],
    } as unknown as WireguardInboundSettings;

    const link = genWireguardLink({
      settings,
      address: 'wg.example.test',
      port: 51820,
      remark: 'psk',
      peerIndex: 0,
    });

    const params = new URL(link).searchParams;
    expect(params.get('presharedkey')).toBe('q+3Lr/Hk0zYp7cXmVd2aWf9tGn1sBe4uJo6iR8lKwE0=');
    expect(params.get('keepalive')).toBe('25');
    expect(params.get('dns')).toBe('1.1.1.1, 1.0.0.1');
  });
});

// Real AmneziaVPN app's import path (confirmed by reading its own source)
// base64url-decodes a vpn:// link, best-effort decompresses it (falling back
// to the raw bytes for plain text, which is never qCompress-framed), then
// parses the result as a flat "Key = Value" bag -- so genAmneziaWGLink just
// needs to wrap genAmneziaWGConfig's already-correct .conf text.
describe('genAmneziaWGLink vpn:// scheme', () => {
  const settings = {
    server: {
      publicKey: 'serverPubKey==',
      mtu: 1420,
      primaryDns: '8.8.8.8',
      secondaryDns: '8.8.4.4',
      jc: 5,
      jmin: 10,
      jmax: 50,
      s1: 30,
      s2: 45,
      s3: 10,
      s4: 5,
      h1: '',
      h2: '',
      h3: '',
      h4: '',
      i1: '',
    },
    clients: [
      {
        email: 'peer-1',
        privateKey: 'clientPrivKey==',
        allowedIPs: ['10.8.1.2/32'],
        keepAlive: 25,
      },
    ],
  } as unknown as AmneziawgInboundSettings;

  const input = {
    settings,
    address: 'awg.example.test',
    port: 51820,
    remark: 'awg-peer-1',
    peerIndex: 0,
  };

  it('wraps the .conf text in the Amnezia JSON container; the async decoder recovers it byte-identical', async () => {
    const link = genAmneziaWGLink(input);
    expect(link.startsWith('vpn://')).toBe(true);

    const conf = await vpnConfFromLink(link);
    expect(conf).toBe(genAmneziaWGConfig(input));
    expect(conf).toContain('PrivateKey = clientPrivKey==\n');
    expect(conf).toContain('PublicKey = serverPubKey==\n');
    expect(conf).toContain('Endpoint = awg.example.test:51820');
    expect(conf.endsWith('PersistentKeepalive = 25')).toBe(true);
  });

  it('omits every unset 3.1 field — a lone HeaderProtectionKey line would break the handshake', async () => {
    const conf = await vpnConfFromLink(genAmneziaWGLink(input));
    for (const absent of [
      'I2',
      'HeaderProtectionKey',
      'ContentPaddingAddition',
      'RekeyAfterTime',
      'RekeyTimeout',
      'RejectAfterTime',
      'KeepaliveTimeout',
      'MaxHandshakeAttempts',
      'RandomTrailers',
      'DisableCookies',
    ]) {
      expect(conf).not.toContain(absent);
    }
  });

  it('returns an empty string when the peer index has no client', () => {
    expect(genAmneziaWGLink({ ...input, peerIndex: 5 })).toBe('');
  });

  // The subscription page's own reverse of the above: recovers a vpn://
  // link's .conf text for the same copy/download/QR "Config" block
  // WireGuard already gets there (wireguardConfigFromLink's AmneziaWG
  // counterpart) -- found missing from that page in production (no
  // download-config affordance for AmneziaWG links, unlike WireGuard's),
  // even though every other surface in the panel (InboundInfoModal,
  // ClientInfoModal, ClientQrModal) already had parity.
  it('sync amneziawgConfigFromLink refuses the envelope; the async decoder round-trips it', async () => {
    const link = genAmneziaWGLink(input);
    expect(amneziawgConfigFromLink(link)).toBe('');
    expect(await vpnConfFromLink(link)).toBe(genAmneziaWGConfig(input));
  });
});

describe('amneziawgConfigFromLink edge cases', () => {
  it('returns an empty string for a non-vpn:// link', () => {
    expect(amneziawgConfigFromLink('wireguard://abc')).toBe('');
    expect(amneziawgConfigFromLink('')).toBe('');
  });

  it('returns an empty string for an unparseable vpn:// payload', () => {
    expect(amneziawgConfigFromLink('vpn://not-valid-base64url!!!')).toBe('');
  });
});

/*
 * The full AmneziaWG 3.1 parameter block, pinned line-by-line and in order:
 * the emitted client config must carry the identical block the Go server
 * emitter writes (internal/amneziawg.writeObfuscation) or the tunnel breaks.
 */
describe('genAmneziaWGConfig 3.1 parameters', () => {
  const settings = {
    server: {
      publicKey: 'serverPubKey==',
      jc: 4,
      jmin: 40,
      jmax: 100,
      s1: 30,
      s2: 90,
      s3: 20,
      s4: 10,
      h1: '10-2000',
      h2: '3000-5000',
      h3: '6000-8000',
      h4: '9000-11000',
      i1: '<r 64>',
      i2: '<r 80>',
      i3: '',
      i4: '',
      i5: '',
      headerProtectionKey: 'MCPfRGcDGotJ6TcnIdDqsemj2cMIiGHnPUHM5ivXN18=',
      contentPaddingAddition: '16-48',
      rekeyAfterTime: '110-140',
      rekeyTimeout: '4-8',
      rejectAfterTime: '190-250',
      keepaliveTimeout: '9-15',
      maxHandshakeAttempts: '20-40',
      randomTrailers: true,
      disableCookies: true,
    },
    clients: [{ email: 'peer-1', privateKey: 'clientPrivKey==', allowedIPs: ['10.8.1.2/32'] }],
  } as unknown as AmneziawgInboundSettings;

  const input = {
    settings,
    address: 'awg.example.test',
    port: 51820,
    remark: 'awg-31',
    peerIndex: 0,
  };

  it('emits every 3.1 line in the shared emitter order and round-trips through vpn://', async () => {
    const cfg = genAmneziaWGConfig(input);
    const expectedOrder = [
      'Jc = 4',
      'H4 = 9000-11000',
      'I1 = <r 64>',
      'I2 = <r 80>',
      'HeaderProtectionKey = MCPfRGcDGotJ6TcnIdDqsemj2cMIiGHnPUHM5ivXN18=',
      'ContentPaddingAddition = 16-48',
      'RekeyAfterTime = 110-140',
      'RekeyTimeout = 4-8',
      'RejectAfterTime = 190-250',
      'KeepaliveTimeout = 9-15',
      'MaxHandshakeAttempts = 20-40',
      'RandomTrailers = on',
      'DisableCookies = on',
      '[Peer]',
    ];
    let pos = -1;
    for (const line of expectedOrder) {
      const i = cfg.indexOf(line);
      expect(i, `missing or out-of-order: ${line}\n${cfg}`).toBeGreaterThan(pos);
      pos = i;
    }
    expect(cfg).not.toContain('I3');
    expect(await vpnConfFromLink(genAmneziaWGLink(input))).toBe(cfg);
  });
});

describe('resolveAddr precedence', () => {
  const baseInbound = {
    listen: '',
    port: 443,
    protocol: 'vless' as const,
  };

  it('prefers hostOverride over listen and fallback', () => {
    expect(
      resolveAddr(
        { ...baseInbound, listen: '10.0.0.1' } as never,
        'cdn.example.test',
        'fallback.test',
      ),
    ).toBe('cdn.example.test');
  });

  it('uses listen when override is empty and listen is explicit', () => {
    expect(resolveAddr({ ...baseInbound, listen: '10.0.0.1' } as never, '', 'fallback.test')).toBe(
      '10.0.0.1',
    );
  });

  it('skips listen when it is 0.0.0.0 and falls through to fallbackHostname', () => {
    expect(resolveAddr({ ...baseInbound, listen: '0.0.0.0' } as never, '', 'fallback.test')).toBe(
      'fallback.test',
    );
  });

  it('skips a unix socket path listen and falls through to fallbackHostname', () => {
    expect(
      resolveAddr({ ...baseInbound, listen: '/run/xray/in.sock' } as never, '', 'fallback.test'),
    ).toBe('fallback.test');
    expect(
      resolveAddr({ ...baseInbound, listen: '@xray-abstract' } as never, '', 'fallback.test'),
    ).toBe('fallback.test');
  });

  it('falls through to fallbackHostname when listen is empty', () => {
    expect(resolveAddr(baseInbound as never, '', 'fallback.test')).toBe('fallback.test');
  });

  it('uses listen strategy with a shareable IPv6 listen before node override', () => {
    expect(
      resolveAddr(
        {
          ...baseInbound,
          listen: '[2001:db8::1]',
          shareAddrStrategy: 'listen',
          shareAddr: '',
        } as never,
        'node.example.test',
        'fallback.test',
      ),
    ).toBe('[2001:db8::1]');
  });

  it('uses listen strategy to prefer listen and fall back to node override', () => {
    expect(
      resolveAddr(
        { ...baseInbound, listen: '10.0.0.1', shareAddrStrategy: 'listen', shareAddr: '' } as never,
        'node.example.test',
        'fallback.test',
      ),
    ).toBe('10.0.0.1');
    expect(
      resolveAddr(
        { ...baseInbound, listen: '0.0.0.0', shareAddrStrategy: 'listen', shareAddr: '' } as never,
        'node.example.test',
        'fallback.test',
      ),
    ).toBe('node.example.test');
    expect(
      resolveAddr(
        {
          ...baseInbound,
          listen: 'localhost',
          shareAddrStrategy: 'listen',
          shareAddr: '',
        } as never,
        'node.example.test',
        'fallback.test',
      ),
    ).toBe('node.example.test');
  });

  it('uses custom strategy address before node override', () => {
    expect(
      resolveAddr(
        {
          ...baseInbound,
          listen: '10.0.0.1',
          shareAddrStrategy: 'custom',
          shareAddr: 'edge.example.test',
        } as never,
        'node.example.test',
        'fallback.test',
      ),
    ).toBe('edge.example.test');
  });

  it('normalizes a bare IPv6 custom strategy address', () => {
    expect(
      resolveAddr(
        {
          ...baseInbound,
          listen: '10.0.0.1',
          shareAddrStrategy: 'custom',
          shareAddr: '2001:db8::2',
        } as never,
        'node.example.test',
        'fallback.test',
      ),
    ).toBe('[2001:db8::2]');
  });

  it('ignores invalid custom strategy addresses and falls back to node override', () => {
    for (const shareAddr of [
      'https://edge.example.test',
      'edge.example.test:8443',
      '[2001:db8::2]:8443',
      'bad host',
    ]) {
      expect(
        resolveAddr(
          { ...baseInbound, listen: '10.0.0.1', shareAddrStrategy: 'custom', shareAddr } as never,
          'node.example.test',
          'fallback.test',
        ),
      ).toBe('node.example.test');
    }
  });
});

// #4829: reaching the panel through an SSH tunnel (127.0.0.1/localhost) must not
// leak the loopback host into share/QR links; a configured public host wins.
describe('preferPublicHost (loopback fallback)', () => {
  it('keeps a routable browser host as-is even when a public host is configured', () => {
    expect(preferPublicHost('panel.example.com', 'sub.example.com')).toBe('panel.example.com');
    expect(preferPublicHost('203.0.113.7', 'sub.example.com')).toBe('203.0.113.7');
  });

  it('substitutes the public host for loopback browser hosts', () => {
    for (const loop of ['127.0.0.1', 'localhost', '::1', '[::1]', '127.5.6.7']) {
      expect(preferPublicHost(loop, 'sub.example.com')).toBe('sub.example.com');
    }
  });

  it('leaves loopback untouched when no public host is configured', () => {
    expect(preferPublicHost('127.0.0.1', '')).toBe('127.0.0.1');
    expect(preferPublicHost('localhost', '')).toBe('localhost');
  });

  it('an explicit per-inbound listen still wins over the loopback fallback', () => {
    const inbound = { listen: '203.0.113.9', port: 443, protocol: 'vless' as const };
    expect(
      resolveAddr(inbound as never, '', preferPublicHost('127.0.0.1', 'sub.example.com')),
    ).toBe('203.0.113.9');
  });
});

describe('IPv6 bracket wrapping in share-link authority', () => {
  it('genWireguardLink brackets a bare IPv6 address', () => {
    const [, raw] = fixturesForProtocol('wireguard')[0];
    const typed = InboundSchema.parse(raw);
    if (typed.protocol !== 'wireguard') throw new Error('not a wireguard fixture');
    const settings = typed.settings as WireguardInboundSettings;

    const link = genWireguardLink({
      settings,
      address: '2001:db8::1',
      port: 443,
      peerIndex: 0,
    });
    expect(new URL(link).host).toBe('[2001:db8::1]:443');
  });

  it('does not bracket IPv4 addresses or hostnames', () => {
    const [, raw] = fixturesForProtocol('vless')[0];
    const typed = InboundSchema.parse(raw);
    const clientId = (raw as { settings: { clients: Array<{ id: string }> } }).settings.clients[0]
      .id;

    const v4 = genVlessLink({ inbound: typed, address: '203.0.113.7', port: 443, clientId });
    expect(new URL(v4).host).toBe('203.0.113.7:443');

    const host = genVlessLink({ inbound: typed, address: 'example.test', port: 443, clientId });
    expect(new URL(host).host).toBe('example.test:443');
  });
});

describe('external proxy pinned cert (pcs)', () => {
  const [, raw] = fixturesForProtocol('vless').find(([name]) => name === 'vless-ws-tls')!;
  const typed = InboundSchema.parse(raw);
  const clientId = (raw as { settings: { clients: Array<{ id: string }> } }).settings.clients[0].id;

  it('emits the external proxy pin list as pcs when forcing TLS', () => {
    const link = genVlessLink({
      inbound: typed,
      address: 'edge.example.com',
      port: 8443,
      forceTls: 'tls',
      remark: 'ep-pin',
      clientId,
      externalProxy: {
        forceTls: 'tls',
        dest: 'edge.example.com',
        port: 8443,
        remark: 'ep-pin',
        pinnedPeerCertSha256: ['aa11', 'bb22'],
      },
    });

    expect(new URL(link).searchParams.get('pcs')).toBe('aa11,bb22');
  });

  it('omits pcs when the external proxy forces security off', () => {
    const link = genVlessLink({
      inbound: typed,
      address: 'edge.example.com',
      port: 8080,
      forceTls: 'none',
      remark: 'ep-none',
      clientId,
      externalProxy: {
        forceTls: 'none',
        dest: 'edge.example.com',
        port: 8080,
        remark: 'ep-none',
        pinnedPeerCertSha256: ['aa11'],
      },
    });

    expect(new URL(link).searchParams.has('pcs')).toBe(false);
  });
});

// #5322: the panel copy-link must carry XTLS Vision `flow` for VLESS+XHTTP
// when VLESS encryption (vlessenc) is on, matching the form's flow display
// and the backend subscription. Gating is via canEnableTlsFlow.
describe('genVlessLink flow gating (#5322)', () => {
  function vlessXhttp(encryption: string) {
    return InboundSchema.parse({
      id: 1,
      up: 0,
      down: 0,
      total: 0,
      remark: 'vlessenc',
      enable: true,
      expiryTime: 0,
      listen: '',
      port: 443,
      tag: 'inbound-vless-xhttp',
      sniffing: {
        enabled: false,
        destOverride: [],
        metadataOnly: false,
        routeOnly: false,
        ipsExcluded: [],
        domainsExcluded: [],
      },
      protocol: 'vless',
      settings: {
        clients: [
          {
            id: '11111111-2222-3333-4444-555555555555',
            email: 'a@example.test',
            flow: 'xtls-rprx-vision',
            limitIp: 0,
            totalGB: 0,
            expiryTime: 0,
            enable: true,
            tgId: 0,
            subId: 's1',
            comment: '',
            reset: 0,
          },
        ],
        decryption: 'none',
        encryption,
        fallbacks: [],
      },
      streamSettings: {
        network: 'xhttp',
        xhttpSettings: {},
        security: 'none',
      },
    });
  }

  const clientId = '11111111-2222-3333-4444-555555555555';

  it('emits flow for VLESS+XHTTP when vless encryption is enabled', () => {
    const link = genVlessLink({
      inbound: vlessXhttp('mlkem768x25519plus.native.0rtt.SGVsbG8'),
      address: 'example.test',
      port: 443,
      clientId,
      flow: 'xtls-rprx-vision',
    });
    expect(new URL(link).searchParams.get('flow')).toBe('xtls-rprx-vision');
  });

  it('omits flow for VLESS+XHTTP without vless encryption', () => {
    const link = genVlessLink({
      inbound: vlessXhttp('none'),
      address: 'example.test',
      port: 443,
      clientId,
      flow: 'xtls-rprx-vision',
    });
    expect(new URL(link).searchParams.has('flow')).toBe(false);
  });

  it('still emits flow for classic TCP+REALITY Vision', () => {
    const [, raw] = fixturesForProtocol('vless').find(([name]) => name === 'vless-tcp-reality')!;
    const typed = InboundSchema.parse(raw);
    const link = genVlessLink({
      inbound: typed,
      address: 'example.test',
      port: 443,
      clientId: (raw as { settings: { clients: Array<{ id: string }> } }).settings.clients[0].id,
      flow: 'xtls-rprx-vision',
    });
    expect(new URL(link).searchParams.get('flow')).toBe('xtls-rprx-vision');
  });
});

describe('genVlessLink XHTTP extra compatibility', () => {
  it('emits both sessionID and legacy session keys in XHTTP extra', () => {
    const typed = InboundSchema.parse({
      id: 1,
      up: 0,
      down: 0,
      total: 0,
      remark: 'xhttp-session',
      enable: true,
      expiryTime: 0,
      listen: '',
      port: 443,
      tag: 'inbound-vless-xhttp',
      sniffing: {
        enabled: false,
        destOverride: [],
        metadataOnly: false,
        routeOnly: false,
        ipsExcluded: [],
        domainsExcluded: [],
      },
      protocol: 'vless',
      settings: {
        clients: [
          {
            id: '11111111-2222-3333-4444-555555555555',
            email: 'a@example.test',
            flow: '',
            limitIp: 0,
            totalGB: 0,
            expiryTime: 0,
            enable: true,
            tgId: 0,
            subId: 's1',
            comment: '',
            reset: 0,
          },
        ],
        decryption: 'none',
        encryption: 'none',
        fallbacks: [],
      },
      streamSettings: {
        network: 'xhttp',
        security: 'none',
        xhttpSettings: {
          path: '/sp',
          host: 'edge.example.test',
          mode: 'auto',
          sessionIDPlacement: 'header',
          sessionIDKey: 'X-Session',
        },
      },
    });

    const link = genVlessLink({
      inbound: typed,
      address: 'example.test',
      port: 443,
      clientId: '11111111-2222-3333-4444-555555555555',
    });
    const extra = JSON.parse(new URL(link).searchParams.get('extra') ?? '{}') as Record<
      string,
      unknown
    >;

    expect(extra.sessionIDPlacement).toBe('header');
    expect(extra.sessionIDKey).toBe('X-Session');
    expect(extra.sessionPlacement).toBe('header');
    expect(extra.sessionKey).toBe('X-Session');
  });
});

describe('genTuicLink', () => {
  it('canonicalizes legacy flat controller values to the Go runtime default', () => {
    const cases = [
      { value: '', expected: 'bbr' },
      { value: ' ', expected: 'bbr' },
      { value: 'BBR', expected: 'bbr' },
      { value: ' CuBiC ', expected: 'cubic' },
      { value: 'reno', expected: 'new_reno' },
      { value: 'invalid', expected: 'new_reno' },
    ];
    for (const { value, expected } of cases) {
      const inbound = InboundSchema.parse({
        id: 10,
        protocol: 'tuic',
        port: 8443,
        settings: {
          congestion_control: value,
          clients: [
            {
              uuid: '11111111-2222-3333-4444-555555555555',
              password: 'secretpassword',
              email: 'user@tuic',
            },
          ],
        },
      });
      const link = genTuicLink({
        inbound,
        address: 'example.com',
        clientUuid: '11111111-2222-3333-4444-555555555555',
        clientPassword: 'secretpassword',
      });
      expect(new URL(link).searchParams.get('congestion_control')).toBe(expected);
    }
  });

  it('builds a standard tuic share link with all parameters', () => {
    const inbound = InboundSchema.parse({
      id: 1,
      tag: 'tuic-test',
      protocol: 'tuic',
      port: 8443,
      listen: '0.0.0.0',
      enable: true,
      settings: {
        server: {
          certificate: '/etc/cert.pem',
          private_key: '/etc/key.pem',
          congestion_control: 'bbr',
          alpn: ['h3', 'spdy/3.1'],
          udp_relay_mode: 'native',
          zero_rtt_handshake: true,
          sni: 'tuic.example.com',
        },
        clients: [
          {
            uuid: '11111111-2222-3333-4444-555555555555',
            password: 'secretpassword',
            email: 'user@tuic',
            enable: true,
          },
        ],
      },
    });

    const link = genTuicLink({
      inbound,
      address: 'example.com',
      port: 8443,
      remark: 'TUIC-Node',
      clientUuid: '11111111-2222-3333-4444-555555555555',
      clientPassword: 'secretpassword',
    });

    expect(link).toContain(
      'tuic://11111111-2222-3333-4444-555555555555:secretpassword@example.com:8443',
    );
    expect(link).toContain('congestion_control=bbr');
    expect(link).toContain('alpn=h3%2Cspdy%2F3.1');
    expect(link).toContain('sni=tuic.example.com');
    expect(link).toContain('udp_relay_mode=native');
    expect(link).toContain('allow_insecure=0');
    expect(link).toContain('#TUIC-Node');
  });

  it('falls back to default alpn and udp_relay_mode when server settings are empty', () => {
    const inbound = InboundSchema.parse({
      id: 2,
      tag: 'tuic-default-test',
      protocol: 'tuic',
      port: 8443,
      listen: '0.0.0.0',
      enable: true,
      settings: {
        clients: [
          {
            uuid: '11111111-2222-3333-4444-555555555555',
            password: 'secretpassword',
            email: 'user@tuic',
            enable: true,
          },
        ],
      },
    });

    const link = genTuicLink({
      inbound,
      address: 'example.com',
      port: 8443,
      remark: 'TUIC-Default',
      clientUuid: '11111111-2222-3333-4444-555555555555',
      clientPassword: 'secretpassword',
    });

    expect(link).toContain('congestion_control=bbr');
    expect(link).toContain('alpn=h3%2Cspdy%2F3.1');
    expect(link).toContain('udp_relay_mode=native');
    expect(link).toContain('allow_insecure=0');
  });

  it('applies externalProxy overrides (sni, alpn, allow_insecure) and does not duplicate remark', () => {
    const inbound = InboundSchema.parse({
      id: 3,
      tag: 'tuic-ep-test',
      protocol: 'tuic',
      port: 8443,
      listen: '0.0.0.0',
      enable: true,
      settings: {
        server: {
          certificate: '/etc/cert.pem',
          private_key: '/etc/key.pem',
          congestion_control: 'bbr',
          alpn: ['h3'],
          sni: 'default.example.com',
        },
        clients: [
          {
            uuid: '11111111-2222-3333-4444-555555555555',
            password: 'secretpassword',
            email: 'user@tuic',
            enable: true,
          },
        ],
      },
      streamSettings: {
        externalProxy: [
          {
            dest: 'host-us.example.com',
            port: 9443,
            remark: 'US',
            sni: 'override.example.com',
            alpn: ['h3', 'h2'],
            allowInsecure: true,
          },
        ],
      },
    });

    const entries = genAllLinks({
      inbound,
      remark: 'TUIC-Node',
      client: {
        uuid: '11111111-2222-3333-4444-555555555555',
        password: 'secretpassword',
        email: 'user@tuic',
      },
      fallbackHostname: 'panel.example.com',
    });

    expect(entries).toHaveLength(1);
    expect(entries[0].remark).toBe('TUIC-Node-US');

    const link = entries[0].link;
    expect(link).toContain(
      'tuic://11111111-2222-3333-4444-555555555555:secretpassword@host-us.example.com:9443',
    );
    expect(link).toContain('sni=override.example.com');
    expect(link).toContain('alpn=h3%2Ch2');
    expect(link).toContain('allow_insecure=1');
    expect(link).toContain('#TUIC-Node-US');
    expect(link).not.toContain('#TUIC-Node-US-US');
  });

  it('rewrites host and path from an externalProxy hostHeader/path when the transport emits them', () => {
    const inbound = InboundSchema.parse({
      id: 4,
      tag: 'vless-xhttp-hp',
      protocol: 'vless',
      port: 8080,
      listen: '127.0.0.1',
      enable: true,
      settings: {
        clients: [
          {
            id: '11111111-2222-3333-4444-555555555555',
            email: 'user@xhttp',
            enable: true,
          },
        ],
      },
      streamSettings: {
        security: 'none',
        network: 'xhttp',
        xhttpSettings: { path: '/xh-inner', mode: 'packet-up' },
        externalProxy: [
          {
            dest: 'front.example.com',
            port: 443,
            remark: 'site',
            forceTls: 'tls',
            hostHeader: 'front.example.com',
            path: '/xh-outer',
          },
        ],
      },
    });

    const entries = genAllLinks({
      inbound,
      remark: 'VLESS-Node',
      client: {
        id: '11111111-2222-3333-4444-555555555555',
        email: 'user@xhttp',
      },
      fallbackHostname: 'panel.example.com',
    });

    expect(entries).toHaveLength(1);
    const link = entries[0].link;
    expect(link).toContain('vless://11111111-2222-3333-4444-555555555555@front.example.com:443?');
    expect(link).toContain('security=tls');
    expect(link).toContain('host=front.example.com');
    expect(link).toContain('path=%2Fxh-outer');
    expect(link).not.toContain('xh-inner');
  });
});

describe('isPostQuantumLink', () => {
  const x25519Key = 'G3cdPSd1-NnlpTbWNSM5vHsT5VNzWfFzYSKwbUMnV1Y';
  const mlkem768Key = 'A'.repeat(1579);

  function realityLink(extra: Record<string, string> = {}): string {
    const params = new URLSearchParams({
      type: 'tcp',
      encryption: 'none',
      security: 'reality',
      pbk: x25519Key,
      fp: 'chrome',
      sni: 'example.test',
      sid: '6ba85179e30d4fc2',
      ...extra,
    });
    return `vless://11111111-2222-4333-8444-555555555555@example.test:443?${params}#reality`;
  }

  // #6730: the REALITY ML-KEM support hint is a short flag, not a large PQ payload.
  it('keeps the QR for a plain REALITY link', () => {
    expect(isPostQuantumLink(realityLink())).toBe(false);
  });

  it('keeps the QR for VLESS encryption authenticated by an X25519 key', () => {
    const encryption = `mlkem768x25519plus.native.0rtt.${x25519Key}`;
    expect(isPostQuantumLink(realityLink({ encryption }))).toBe(false);
  });

  it('hides the QR for VLESS encryption authenticated by an ML-KEM-768 key', () => {
    const encryption = `mlkem768x25519plus.native.0rtt.${mlkem768Key}`;
    expect(isPostQuantumLink(realityLink({ encryption }))).toBe(true);
  });

  it('hides the QR for a REALITY link carrying an ML-DSA-65 verify key', () => {
    expect(isPostQuantumLink(realityLink({ pqv: 'B'.repeat(2603) }))).toBe(true);
  });
});

describe('masque link parity', () => {
  it('always emits security=tls and omits trailing # when remark is empty', () => {
    const parsed = InboundSchema.parse({
      id: 1,
      remark: '',
      enable: true,
      listen: '',
      port: 8443,
      protocol: 'masque',
      settings: {
        clients: [{ email: 'alice', password: 'secret', enable: true }],
      },
      streamSettings: {
        network: 'masque',
        security: 'none',
        masqueSettings: { path: '/masque' },
      },
      tag: 'inbound-8443',
    });
    const links = genAllLinks({
      inbound: parsed,
      fallbackHostname: 'edge.example.test',
      client: { email: 'alice', password: 'secret' },
      remark: '',
    });
    expect(links).toHaveLength(1);
    expect(links[0].link).toContain('security=tls');
    expect(links[0].link).not.toContain('#');
  });
});

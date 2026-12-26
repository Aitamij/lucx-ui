import { describe, expect, it } from 'vitest';

import { genLink } from '@/lib/xray/inbound-link';
import type { Inbound } from '@/schemas/api/inbound';

describe('masque client link generation', () => {
  it('emits security=tls and pins fp=unsafe when cipherSuites are configured', () => {
    const inbound = {
      protocol: 'masque',
      port: 8443,
      streamSettings: {
        network: 'masque',
        security: 'tls',
        tlsSettings: {
          serverName: 'masque.example.test',
          alpn: ['h3'],
          cipherSuites: 'TLS_AES_128_GCM_SHA256',
          settings: {
            fingerprint: '',
            echConfigList: '',
            verifyPeerCertByName: '',
            pinnedPeerCertSha256: [],
          },
        },
        masqueSettings: { path: '/m' },
      },
    } as unknown as Inbound;
    const link = genLink({
      inbound,
      client: { email: 'alice', password: 'secret' },
      address: 'masque.example.test',
      remark: 'edge',
    });
    const parsed = new URL(link);
    expect(parsed.protocol).toBe('masque:');
    expect(parsed.searchParams.get('security')).toBe('tls');
    expect(parsed.searchParams.get('sni')).toBe('masque.example.test');
    expect(parsed.searchParams.get('path')).toBe('/m');
    expect(parsed.searchParams.get('cs')).toBe('TLS_AES_128_GCM_SHA256');
    expect(parsed.searchParams.get('fp')).toBe('unsafe');
  });
});

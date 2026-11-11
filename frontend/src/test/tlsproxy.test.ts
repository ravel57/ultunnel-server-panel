import { describe, expect, it } from 'vitest';
import { genTLSProxyLink } from '@/lib/xray/tlsproxy-links';
import { genTLSProxyLink as docsLink } from '../../../docs/lib/xray/tlsproxy-links';
import { createDefaultInboundSettings } from '@/lib/xray/inbound-defaults';
import { InboundSettingsSchema } from '@/schemas/protocols/inbound';
import { genLink } from '@/lib/xray/inbound-link';
import { inboundFromDb } from '@/lib/xray/inbound-from-db';

const common = {
  address: '2001:db8::1',
  port: 443,
  username: 'alice',
  password: 'secret',
  remark: 'Example',
  settings: {
    server_name: 'vpn.example',
    http3: true,
    handshake_server: 'front.example:443',
    shadowsocks_password: 'inner',
  },
};

function decodeTLV(link: string): Map<number, Uint8Array> {
  const data = Buffer.from(link.slice('tt://?'.length), 'base64url');
  let offset = 0;
  const varint = () => {
    const count = 1 << (data[offset] >> 6);
    let n = data[offset++] & 63;
    for (let i = 1; i < count; i++) n = n * 256 + data[offset++];
    return n;
  };
  const fields = new Map<number, Uint8Array>();
  while (offset < data.length) {
    const tag = varint();
    const size = varint();
    fields.set(tag, data.subarray(offset, offset + size));
    offset += size;
  }
  expect(offset).toBe(data.length);
  return fields;
}

describe('TLS proxy exports', () => {
  it.each(['anytls', 'shadowtls', 'trusttunnel'] as const)(
    'preserves %s credentials through defaults and schema parsing',
    (protocol) => {
      const settings = createDefaultInboundSettings(protocol);
      const parsed = InboundSettingsSchema.parse({ protocol, settings });
      expect('clients' in parsed.settings && parsed.settings.clients?.length).toBe(1);
      expect(genTLSProxyLink({ ...common, protocol })).toBe(docsLink({ ...common, protocol }));
    },
  );
  it('exports AnyTLS with escaped userinfo, IPv6 brackets and verified TLS', () => {
    const link = genTLSProxyLink({ ...common, protocol: 'anytls', password: 'p@ss:word' });
    const url = new URL(link);
    expect(decodeURIComponent(url.username)).toBe('p@ss:word');
    expect(url.hostname).toBe('[2001:db8::1]');
    expect(url.searchParams.get('sni')).toBe('vpn.example');
    expect(url.searchParams.get('insecure')).toBe('0');
  });
  it('exports both ShadowTLS and inner Shadowsocks credentials', () => {
    const url = new URL(genTLSProxyLink({ ...common, protocol: 'shadowtls' }));
    expect(Buffer.from(url.username, 'base64url').toString()).toBe('chacha20-ietf-poly1305:inner');
    expect(url.searchParams.get('plugin')).toBe(
      'shadow-tls;version=3;host=vpn.example;password=secret',
    );
    expect(url.searchParams.get('uot')).toBe('1');
  });
  it('encodes official TrustTunnel TLVs including multibyte long credentials', () => {
    const password = 'пароль'.repeat(30);
    const fields = decodeTLV(genTLSProxyLink({ ...common, protocol: 'trusttunnel', password }));
    const text = (tag: number) => new TextDecoder().decode(fields.get(tag));
    expect([...fields.get(0)!]).toEqual([2]);
    expect(text(1)).toBe('vpn.example');
    expect(text(2)).toBe('[2001:db8::1]:443');
    expect(text(5)).toBe('alice');
    expect(text(6)).toBe(password);
    expect(text(12)).toBe('Example');
    expect([...fields.get(9)!]).toEqual([2]);
    expect(fields.has(7)).toBe(false);
  });
  it('uses the actual client password and endpoint SNI from the inbound dispatcher', () => {
    const inbound = inboundFromDb({
      protocol: 'anytls',
      port: 443,
      listen: '',
      settings: {
        ...common.settings,
        certificate: 'cert',
        private_key: 'key',
        clients: [{ email: 'alice', password: 'secret' }],
      },
      streamSettings: {},
      sniffing: {},
    });
    const result = genLink({
      inbound,
      address: 'vpn.example',
      client: { email: 'alice', password: 'client-secret' },
      externalProxy: {
        dest: 'vpn.example',
        port: 443,
        forceTls: 'same',
        remark: '',
        sni: 'override.example',
      },
    });
    expect(new URL(result).username).toBe('client-secret');
    expect(new URL(result).searchParams.get('sni')).toBe('override.example');
  });
});

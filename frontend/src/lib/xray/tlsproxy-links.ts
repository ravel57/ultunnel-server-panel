export interface TLSProxyLinkInput {
  protocol: 'anytls' | 'shadowtls' | 'trusttunnel' | 'naive';
  address: string;
  port: number;
  username: string;
  password: string;
  remark: string;
  settings: {
    server_name?: string;
    handshake_server?: string;
    shadowsocks_password?: string;
    http3?: boolean;
  };
}

function base64url(bytes: Uint8Array): string {
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
}

function varint(n: number): number[] {
  if (n < 64) return [n];
  if (n < 16384) return [0x40 | (n >> 8), n & 255];
  return [0x80 | (n >>> 24), (n >>> 16) & 255, (n >>> 8) & 255, n & 255];
}

export function genTLSProxyLink(input: TLSProxyLinkInput): string {
  const { protocol, address, port, username, password, remark, settings } = input;
  if (!address || !password || port < 1 || port > 65535) return '';
  const bare = address.replace(/^\[|\]$/g, '');
  const endpoint = `${bare.includes(':') ? `[${bare}]` : bare}:${port}`;
  const encoder = new TextEncoder();
  let sni = settings.server_name || bare;
  if (protocol === 'naive') {
    const query = new URLSearchParams({ sni });
    if (settings.http3) query.set('quic', '1');
    return `naive+https://${encodeURIComponent(username)}:${encodeURIComponent(password)}@${endpoint}?${query}#${encodeURIComponent(remark)}`;
  }
  if (protocol === 'trusttunnel') {
    const bytes: number[] = [];
    const add = (tag: number, value: Uint8Array) =>
      bytes.push(tag, ...varint(value.length), ...value);
    add(0, new Uint8Array([2]));
    add(1, encoder.encode(sni));
    add(2, encoder.encode(endpoint));
    add(5, encoder.encode(username));
    add(6, encoder.encode(password));
    add(12, encoder.encode(remark));
    add(9, new Uint8Array([settings.http3 ? 2 : 1]));
    return `tt://?${base64url(new Uint8Array(bytes))}`;
  }
  if (protocol === 'shadowtls') {
    if (!settings.server_name)
      sni = (settings.handshake_server || '').replace(/:\d+$/, '').replace(/^\[|\]$/g, '');
    const escape = (value: string) => value.replace(/[\\;=]/g, '\\$&');
    const plugin = `shadow-tls;version=3;host=${escape(sni)};password=${escape(password)}`;
    const query = new URLSearchParams({ plugin, uot: '1' });
    const credential = base64url(
      encoder.encode(`chacha20-ietf-poly1305:${settings.shadowsocks_password || ''}`),
    );
    return `ss://${credential}@${endpoint}?${query}#${encodeURIComponent(remark)}`;
  }
  return `anytls://${encodeURIComponent(password)}@${endpoint}?${new URLSearchParams({ insecure: '0', sni })}#${encodeURIComponent(remark)}`;
}

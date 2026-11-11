import { z } from 'zod';
import { TrojanClientSchema } from './trojan';

export const TLSProxySettingsSchema = z.object({
  clients: z.array(TrojanClientSchema).default([]),
  certificate: z.string().default(''),
  private_key: z.string().default(''),
  server_name: z.string().default(''),
  handshake_server: z.string().default(''),
  shadowsocks_password: z.string().default(''),
  http3: z.boolean().default(false),
});
export type TLSProxySettings = z.infer<typeof TLSProxySettingsSchema>;
export const TLSProxyRequiredTextSchema = z.string().min(1, 'pages.inbounds.tlsProxy.required');

import { z } from 'zod';
import { TrojanClientSchema } from './trojan';

export const OLCRTCSettingsSchema = z.object({
  clients: z.array(TrojanClientSchema).default([]),
  room: z.string().default(''),
  provider: z.string().default('jitsi'),
  transport: z.enum(['datachannel', 'vp8channel', 'seichannel']).default('datachannel'),
  provider_token: z.string().default(''),
  udp: z.boolean().default(false),
});
export type OLCRTCSettings = z.infer<typeof OLCRTCSettingsSchema>;

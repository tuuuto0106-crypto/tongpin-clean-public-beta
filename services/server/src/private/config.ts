import { readFileSync } from 'node:fs';
import { z } from 'zod/v4';

export const scope = 'playback:read';
export const control = 'playback:control';
export const notes = 'notes:write';
export const supportedScopes = [scope, control, notes];
export const path = '/mcp/private';
export const metadata = '/.well-known/oauth-protected-resource' + path;
const shape = z.object({
  origin: z
    .string()
    .url()
    .refine((s) => s.startsWith('https://') && new URL(s).origin === s),
  clientId: z.string().regex(/^[a-zA-Z0-9_-]{6,100}$/),
  clientSecret: z.string().regex(/^[A-Za-z0-9_-]{43,128}$/),
  ownerHash: z.string().regex(/^[a-f0-9]{64}$/),
  redirect: z
    .string()
    .regex(/^https:\/\/chatgpt\.com\/(connector_platform_oauth_redirect|connector\/oauth\/[A-Za-z0-9_-]+)$/),
  code: z.string().regex(/^[ABCDEFGHJKLMNPQRSTUVWXYZ23456789]{6}$/),
  secret: z.string().regex(/^[A-Za-z0-9_-]{32}$/)
});
export type Config = z.infer<typeof shape>;
export function config(env: NodeJS.ProcessEnv): Config {
  function confidential(key: string) {
    const file = env[key + '_FILE'];
    if (file && env[key]) throw new Error('Ambiguous secret source');
    return file ? readFileSync(file, 'utf8').trim() : env[key];
  }
  return shape.parse({
    origin: env.PUBLIC_BASE_URL,
    clientId: env.OAUTH_CLIENT_ID,
    clientSecret: confidential('OAUTH_CLIENT_SECRET'),
    ownerHash: confidential('OWNER_KEY_SHA256'),
    redirect: env.OAUTH_REDIRECT_URI,
    code: confidential('BOUND_ROOM_CODE'),
    secret: confidential('BOUND_ROOM_SECRET')
  });
}

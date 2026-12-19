import express, { type RequestHandler, type Express, type ErrorRequestHandler } from 'express';
import { authorizationHandler } from '@modelcontextprotocol/sdk/server/auth/handlers/authorize.js';
import { tokenHandler } from '@modelcontextprotocol/sdk/server/auth/handlers/token.js';
import { revocationHandler } from '@modelcontextprotocol/sdk/server/auth/handlers/revoke.js';
import type { OAuthTokenVerifier } from '@modelcontextprotocol/sdk/server/auth/provider.js';
import { perform, receipt, type BoundStore, type Action } from './actions.js';
import { OwnerOAuth } from './auth.js';
import { config, path, scope, supportedScopes, metadata, type Config } from './config.js';
import { project } from './playback.js';
import { privateMcp } from './mcp.js';

export function requireRead(c: Config, verifier: OAuthTokenVerifier): RequestHandler {
  return async (req, res, next) => {
    const challenge =
      'Bearer resource_metadata="' + c.origin + metadata + '", scope="' + supportedScopes.join(' ') + '"';
    const reject = () => res.set('WWW-Authenticate', challenge).sendStatus(401);
    const token = req.headers.authorization?.match(/^Bearer ([\w-]{43})$/i)?.[1];
    if (!token) {
      reject();
      return;
    }
    try {
      const auth = await verifier.verifyAccessToken(token);
      if (
        auth.resource?.href !== c.origin + path ||
        auth.clientId !== c.clientId ||
        auth.extra?.iss !== c.origin ||
        !auth.expiresAt ||
        auth.expiresAt <= Date.now() / 1000
      ) {
        reject();
        return;
      }
      if (auth.extra.sub !== 'owner' || !auth.scopes.includes(scope)) {
        res.set('WWW-Authenticate', challenge + ', error="insufficient_scope"').sendStatus(403);
        return;
      }
      res.locals.scopes = auth.scopes;
    } catch {
      reject();
      return;
    }
    next();
  };
}

const discovery = '/.well-known/oauth-authorization-server';
const endpoints = [
  path,
  metadata,
  discovery,
  '/authorize',
  '/token',
  '/revoke',
  '/oauth/confirm',
  '/oauth/manage'
];
export function mountPrivate(app: Express, store: BoundStore, env: NodeJS.ProcessEnv) {
  if (env.PRIVATE_MCP_ENABLED !== 'true') return;
  try {
    const c = config(env);
    const provider = new OwnerOAuth(c);
    app.use(
      privateRoutes(
        c,
        provider,
        (withReceipt) => {
          const room = store.authenticate(c.code, c.secret);
          const result = { ...project(room), ...(withReceipt ? { lastCommand: receipt(room) } : {}) };
          // Also guard against a secret copied verbatim into a track title or lyric.
          const encoded = JSON.stringify(result);
          if ([c.secret, c.clientSecret, c.ownerHash].some((s) => encoded.includes(s)))
            throw new Error('Private data blocked');
          return result;
        },
        (action) => perform(store, c, action)
      )
    );
  } catch {
    console.error('Private MCP disabled: check configuration');
  }
}

export function privateRoutes(
  c: Config,
  provider: OwnerOAuth,
  read: (withReceipt: boolean) => ReturnType<typeof project>,
  write?: (action: Action) => ReturnType<typeof perform>
) {
  const router = express.Router();
  const resource = c.origin + path;
  const methods = ['client_secret_post', 'client_secret_basic'];
  router.use(endpoints, (req, res, next) => {
    res.set({
      'Cache-Control': 'no-store',
      'Referrer-Policy': 'no-referrer',
      'X-Content-Type-Options': 'nosniff',
      'X-Frame-Options': 'DENY'
    });
    next();
  });
  router.get(metadata, (_req, res) => {
    res.json({ resource, authorization_servers: [c.origin], scopes_supported: supportedScopes });
  });
  router.get(discovery, (_req, res) => {
    res.json({
      issuer: c.origin,
      authorization_endpoint: c.origin + '/authorize',
      token_endpoint: c.origin + '/token',
      revocation_endpoint: c.origin + '/revoke',
      response_types_supported: ['code'],
      grant_types_supported: ['authorization_code', 'refresh_token'],
      scopes_supported: supportedScopes,
      code_challenge_methods_supported: ['S256'],
      authorization_response_iss_parameter_supported: true,
      token_endpoint_auth_methods_supported: methods,
      revocation_endpoint_auth_methods_supported: methods
    });
  });

  // Single-owner global budgets avoid trusting proxy-supplied client IPs.
  const rateLimit = { windowMs: 60_000, max: 40, keyGenerator: () => 'owner' };
  const form = express.urlencoded({ extended: false, limit: '12kb', parameterLimit: 24 });
  router.use(
    '/authorize',
    form,
    (_req, res, next) => {
      // The SDK handles pre-consent error redirects. RFC 9207 applies to them too.
      const redirect = res.redirect.bind(res);
      res.redirect = ((status: number | string, dest?: string) => {
        const url = new URL(typeof status === 'string' ? status : dest!);
        url.searchParams.set('iss', c.origin);
        redirect(typeof status === 'number' ? status : 302, url.href);
      }) as typeof res.redirect;
      next();
    },
    authorizationHandler({ provider, rateLimit })
  );
  let manageWindow = 0,
    requests = 0;
  router.get('/oauth/manage', (_req, res) => {
    if (Date.now() >= manageWindow) {
      manageWindow = Date.now() + 60000;
      requests = 0;
    }
    if (++requests > 12) {
      res.sendStatus(429);
      return;
    }
    provider.manage(res);
  });
  router.post('/oauth/confirm', form, (req, res) => {
    if (req.headers.origin !== c.origin) {
      res.status(403).type('text').send('无法验证表单来源。请从原入口重新发起授权，不要重新提交旧表单。');
      return;
    }
    provider.confirm(req, res);
  });
  router.use(['/token', '/revoke'], form, (req, res, next) => {
    if (req.method !== 'POST' || !req.is('application/x-www-form-urlencoded') || !req.body) {
      res.sendStatus(400);
      return;
    }
    if (req.headers.authorization) {
      const match = req.headers.authorization.match(/^Basic ([a-zA-Z0-9+/]+=*)$/i);
      if (!match || req.body.client_secret !== undefined) {
        res.sendStatus(401);
        return;
      }
      const [id, secret, extra] = Buffer.from(match[1], 'base64').toString().split(':');
      if (extra !== undefined || (req.body.client_id && req.body.client_id !== id)) {
        res.sendStatus(401);
        return;
      }
      req.body.client_id = id;
      req.body.client_secret = secret;
    }
    if (
      req.body.grant_type === 'authorization_code' &&
      (typeof req.body.code_verifier !== 'string' ||
        !/^[A-Za-z0-9._~-]{43,128}$/.test(req.body.code_verifier))
    ) {
      res.status(400).json({ error: 'invalid_request' });
      return;
    }
    next();
  });
  router.use('/token', tokenHandler({ provider, rateLimit }));
  router.use('/revoke', revocationHandler({ provider, rateLimit }));
  router.all(
    path,
    (req, res, next) => {
      const origin = req.headers.origin;
      if (origin !== undefined && origin !== c.origin && origin !== 'https://chatgpt.com') {
        res.sendStatus(403);
        return;
      }
      if (req.method !== 'POST') {
        res.set('Allow', 'POST').sendStatus(405);
        return;
      }
      if (req.originalUrl.includes('?')) {
        res.sendStatus(400);
        return;
      }
      next();
    },
    requireRead(c, provider),
    express.json({ limit: '32kb' }),
    async (req, res) => {
      const body = req.body;
      if (!body || Array.isArray(body) || body.jsonrpc !== '2.0' || typeof body.method !== 'string') {
        res
          .status(400)
          .json({ jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Invalid request' } });
        return;
      }
      if (body.method === 'tools/call') {
        const args = body.params?.arguments;
        if (
          typeof body.params?.name !== 'string' ||
          !(typeof body.id === 'string' || Number.isSafeInteger(body.id)) ||
          (args !== undefined &&
            (!args ||
              typeof args !== 'object' ||
              Array.isArray(args) ||
              Object.prototype.hasOwnProperty.call(args, '__proto__'))) ||
          Object.keys(body.params).some((k) => !['name', 'arguments', '_meta'].includes(k))
        ) {
          res.json({
            jsonrpc: '2.0',
            id: body.id ?? null,
            error: { code: -32602, message: 'Invalid tool or arguments' }
          });
          return;
        }
      }
      await privateMcp(
        req,
        res,
        read,
        res.locals.scopes,
        write &&
          (async (action) => {
            // Recheck the live grant after body parsing, immediately before any mutation.
            const token = req.headers.authorization!.slice(7);
            const verified = await provider.verifyAccessToken(token);
            const payload = JSON.stringify(action);
            if (
              [token, c.secret, c.ownerHash, c.clientSecret].some((s) => payload.includes(s)) ||
              !verified.scopes.every((s) => res.locals.scopes.includes(s)) ||
              !res.locals.scopes.every((s: string) => verified.scopes.includes(s))
            )
              throw new Error();
            return write(action);
          })
      );
    }
  );
  router.use(endpoints, (_req, res) => {
    res.sendStatus(404);
  });
  const safeError: ErrorRequestHandler = (_err, _req, res, _next) => {
    if (!res.headersSent) res.status(400).json({ error: 'invalid_request' });
    else res.end();
  };
  router.use(safeError);
  return router;
}

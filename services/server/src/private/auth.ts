import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import type { Request, Response } from 'express';
import type {
  OAuthServerProvider,
  AuthorizationParams
} from '@modelcontextprotocol/sdk/server/auth/provider.js';
import type { OAuthClientInformationFull as Client } from '@modelcontextprotocol/sdk/shared/auth.js';
import {
  InvalidGrantError,
  InvalidTokenError,
  InvalidScopeError,
  InvalidRequestError
} from '@modelcontextprotocol/sdk/server/auth/errors.js';
import { path, scope, control, notes, supportedScopes, type Config } from './config.js';

function requested(input: string[] | undefined, allowed = supportedScopes) {
  const values = input?.length ? input : [scope];
  if (!values.includes(scope) || values.some((s) => !allowed.includes(s)))
    throw new InvalidScopeError('Unsupported permissions');
  return supportedScopes.filter((s) => values.includes(s));
}

const random = () => randomBytes(32).toString('base64url');
const hash = (value: string) => createHash('sha256').update(value).digest('hex');
type Pending = { expires: number; cookie: string; request?: AuthorizationParams };
type Grant = {
  access: string;
  refresh: string;
  expiry: number;
  until: number;
  spent: Set<string>;
  scopes: string[];
};

// One owner, one registered client, one active grant. All grants die on restart.
// The SDK validates client credentials and S256 before exchangeAuthorizationCode.
export class OwnerOAuth implements OAuthServerProvider {
  private pending = new Map<string, Pending>();
  private code?: { digest: string; expires: number; challenge: string; scopes: string[] };
  private grant?: Grant;
  readonly resource: string;
  constructor(
    private readonly cfg: Config,
    private readonly now = Date.now
  ) {
    this.resource = cfg.origin + path;
  }
  readonly clientsStore = {
    getClient: (id: string) =>
      id === this.cfg.clientId
        ? {
            client_id: id,
            client_secret: this.cfg.clientSecret,
            redirect_uris: [this.cfg.redirect],
            token_endpoint_auth_method: 'client_secret_post',
            scope: supportedScopes.join(' ')
          }
        : undefined
  };
  private page(res: Response, request?: AuthorizationParams) {
    for (const [id, item] of this.pending) if (item.expires <= this.now()) this.pending.delete(id);
    if (this.pending.size >= 128) {
      res.sendStatus(429);
      return;
    }
    const id = random(),
      cookie = random();
    this.pending.set(id, { cookie: hash(cookie), request, expires: this.now() + 300_000 });
    res.cookie('__Host-tp', cookie, {
      httpOnly: true,
      sameSite: 'lax',
      secure: true,
      path: '/',
      maxAge: 300_000
    });
    // no-referrer makes browser form POSTs send Origin: null. Never send the query string.
    res.set('Referrer-Policy', 'strict-origin');
    res.set(
      'Content-Security-Policy',
      "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'self' https://chatgpt.com"
    );
    const permissions = request?.scopes ?? [];
    const label = !request
      ? '撤销全部 ChatGPT 授权'
      : permissions.length > 1
        ? '允许 ChatGPT 使用以下权限'
        : '允许 ChatGPT 只读访问';
    res
      .type('html')
      .send(
        [
          '<!doctype html><html lang="zh"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">',
          '<title>同频 Clean 授权</title>',
          '<style>body{font:16px/1.7 system-ui;background:#f1f6f5;color:#123539;margin:0;padding:5vw}main{max-width:29rem;margin:6vh auto;padding:2rem;background:white;border-radius:1rem}h1{font-size:1.55rem}input,button{padding:.75rem;font:inherit;border:1px solid #92a9ab;border-radius:.5rem}input{display:block;width:100%;box-sizing:border-box;margin:.4rem 0 1rem}button{cursor:pointer;margin:.25rem;background:#08635c;color:white}button+button{color:#123539;background:white}</style>',
          '<main><strong>同频 Clean · 私人连接</strong><h1>' + label + '</h1>',
          request
            ? '<p>仅限绑定房间，新授权将替换旧授权。</p><ul><li>读取歌曲、播放器、歌词、进度与播放状态</li>' +
              (permissions.includes(control)
                ? '<li>控制手机播放、暂停、切歌、跳转及搜索播放，可能发出声音或打开播放器。读取命令状态。</li>'
                : '') +
              (permissions.includes(notes)
                ? '<li>添加听歌笔记，房间成员可见，最多保留最近 200 条。</li>'
                : '') +
              '</ul><p>授权在服务重启或撤销时失效，最长 7 天。</p>'
            : '<p>所有现有授权和待确认请求将立即失效。</p>',
          '<p>仅在你本人发起操作时继续。请输入独立的房主授权口令，切勿输入房间密钥。</p>',
          '<form method="post" action="/oauth/confirm"><input type="hidden" name="nonce" value="' + id + '">',
          '<label>房主授权口令 <input name="owner" type="password" maxlength="128" autocomplete="off"></label>',
          '<button name="decision" value="allow">' + label + '</button>',
          '<button name="decision" value="deny">取消</button></form></main></html>'
        ].join('')
      );
  }
  manage(res: Response) {
    this.page(res);
  }
  async authorize(_client: Client, p: AuthorizationParams, res: Response) {
    if (
      !p.state ||
      p.state.length > 2048 ||
      !/^[\w-]{43}$/.test(p.codeChallenge) ||
      p.resource?.href !== this.resource ||
      p.redirectUri !== this.cfg.redirect
    )
      throw new InvalidRequestError('Invalid authorization request');
    this.page(res, { ...p, scopes: requested(p.scopes) });
  }
  confirm(req: Request, res: Response) {
    const id = req.body?.nonce;
    const item = this.pending.get(id);
    const cookie = req.headers.cookie?.match(/(?:^|;\s*)__Host-tp=([\w-]{43})(?:;|$)/)?.[1];
    if (!item || !cookie || item.expires <= this.now() || hash(cookie) !== item.cookie) {
      res
        .status(403)
        .type('text')
        .send('授权会话已失效。请允许本站 Cookie，返回原入口重新发起，并在 5 分钟内提交最新页面。');
      return;
    }
    this.pending.delete(id);
    const p = item.request;
    const callback = new URL(this.cfg.redirect);
    callback.searchParams.set('iss', this.cfg.origin);
    callback.searchParams.set('state', p?.state || '');
    if (req.body.decision === 'deny') {
      if (!p) {
        res.sendStatus(204);
        return;
      }
      callback.searchParams.set('error', 'access_denied');
      res.redirect(303, callback.href);
      return;
    }
    const key = req.body.owner;
    if (
      req.body.decision !== 'allow' ||
      typeof key !== 'string' ||
      !/^[\w-]{43,128}$/.test(key) ||
      !timingSafeEqual(Buffer.from(hash(key), 'hex'), Buffer.from(this.cfg.ownerHash, 'hex'))
    ) {
      res
        .status(403)
        .type('text')
        .send(
          '房主授权口令校验失败。请重新发起授权，使用房主口令原文，切勿填写房间密钥、哈希值或客户端密钥。'
        );
      return;
    }
    if (!p) {
      this.pending.clear();
      this.code = undefined;
      this.grant = undefined;
      res.type('text').send('已撤销全部同频 ChatGPT 授权。');
      return;
    }
    const code = random();
    this.code = {
      digest: hash(code),
      challenge: p.codeChallenge,
      expires: this.now() + 60_000,
      scopes: requested(p.scopes)
    };
    callback.searchParams.set('code', code);
    res.redirect(303, callback.href);
  }
  private validCode(client: Client, code: string) {
    if (
      client.client_id !== this.cfg.clientId ||
      !this.code ||
      this.code.digest !== hash(code) ||
      this.code.expires <= this.now()
    )
      throw new InvalidGrantError('Invalid code');
    return this.code;
  }
  async challengeForAuthorizationCode(client: Client, code: string) {
    return this.validCode(client, code).challenge;
  }
  async exchangeAuthorizationCode(
    client: Client,
    code: string,
    _verifier?: string,
    redirect?: string,
    resource?: URL
  ) {
    const approved = this.validCode(client, code);
    if (redirect !== this.cfg.redirect || resource?.href !== this.resource)
      throw new InvalidGrantError('Invalid binding');
    this.code = undefined;
    return this.issue(this.now() + 7 * 86400_000, new Set(), approved.scopes);
  }
  private issue(until: number, spent: Set<string>, scopes: string[]) {
    const access = random(),
      refresh = random();
    const lifetime = Math.min(600, Math.floor((until - this.now()) / 1000));
    if (lifetime <= 0) throw new InvalidGrantError('Expired');
    this.grant = {
      access: hash(access),
      refresh: hash(refresh),
      expiry: this.now() + lifetime * 1000,
      until,
      spent,
      scopes
    };
    return {
      token_type: 'Bearer',
      access_token: access,
      refresh_token: refresh,
      scope: scopes.join(' '),
      expires_in: lifetime
    };
  }
  async exchangeRefreshToken(client: Client, token: string, scopes?: string[], resource?: URL) {
    const g = this.grant,
      key = hash(token);
    if (client.client_id !== this.cfg.clientId || (resource && resource.href !== this.resource))
      throw new InvalidGrantError('Invalid binding');
    if (g?.spent.has(key)) this.grant = undefined;
    if (!g || key !== g.refresh || g.until <= this.now() || g.spent.size >= 4096)
      throw new InvalidGrantError('Invalid refresh token');
    const next = requested(scopes?.length ? scopes : g.scopes, g.scopes);
    g.spent.add(key);
    return this.issue(g.until, g.spent, next);
  }
  async verifyAccessToken(token: string) {
    const g = this.grant;
    if (!g || g.access !== hash(token) || g.expiry <= this.now())
      throw new InvalidTokenError('Invalid token');
    return {
      token,
      clientId: this.cfg.clientId,
      scopes: [...g.scopes],
      expiresAt: Math.floor(g.expiry / 1000),
      resource: new URL(this.resource),
      extra: { sub: 'owner', iss: this.cfg.origin }
    };
  }
  async revokeToken(client: Client, request: { token: string }) {
    const g = this.grant,
      key = hash(request.token);
    if (
      client.client_id === this.cfg.clientId &&
      g &&
      (key === g.access || key === g.refresh || g.spent.has(key))
    )
      this.grant = undefined;
  }
}

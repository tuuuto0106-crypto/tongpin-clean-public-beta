import test, { type TestContext } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import express from 'express';
import { RoomStore } from '../store.js';
import type { Room } from '../types.js';
import { config, metadata, path, scope } from './config.js';
import { OwnerOAuth } from './auth.js';
import { project } from './playback.js';
import { mountPrivate, privateRoutes } from './routes.js';

const rnd = () => randomBytes(32).toString('base64url');
const owner = rnd(),
  verifier = rnd();
const env = {
  PRIVATE_MCP_ENABLED: 'true',
  PUBLIC_BASE_URL: 'https://example.invalid',
  OAUTH_CLIENT_ID: 'test-owner',
  OAUTH_CLIENT_SECRET: rnd(),
  OAUTH_REDIRECT_URI: 'https://chatgpt.com/connector_platform_oauth_redirect',
  OWNER_KEY_SHA256: createHash('sha256').update(owner).digest('hex'),
  BOUND_ROOM_CODE: 'ABCDEF',
  BOUND_ROOM_SECRET: rnd().slice(0, 32)
};
const c = config(env);
const resource = c.origin + path;
const client = { client_id: c.clientId, client_secret: c.clientSecret };
const auth = {
  client_id: c.clientId,
  redirect_uri: c.redirect,
  resource,
  scope,
  response_type: 'code',
  state: rnd(),
  code_challenge_method: 'S256',
  code_challenge: createHash('sha256').update(verifier).digest('base64url')
};
const sample = (): Room => ({
  code: c.code,
  secret: c.secret,
  revision: 1,
  createdAt: 1,
  updatedAt: 2,
  notes: [],
  pendingCommand: null,
  lastCommandResult: null,
  playback: {
    title: 'Demo',
    artist: 'Test',
    durationMs: 90000,
    positionMs: 8000,
    playing: false,
    observedAt: 1,
    publishedAt: Date.now()
  }
});
const accept = 'application/json, text/event-stream';
async function listen(t: TestContext, app: express.Express) {
  const server = app.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => {
    server.close();
    server.closeAllConnections();
  });
  return 'http://127.0.0.1:' + (server.address() as { port: number }).port;
}
function http(base: string) {
  const form = (url: string, data: Record<string, string>, headers: Record<string, string> = {}) =>
    fetch(base + url, { method: 'POST', body: new URLSearchParams(data), headers, redirect: 'manual' });
  const rpc = (
    token = '',
    method = 'tools/call',
    params: unknown = { name: 'get_room', arguments: {} },
    headers: Record<string, string> = {},
    route = path
  ) =>
    fetch(base + route, {
      method: 'POST',
      headers: {
        accept,
        'Content-Type': 'application/json',
        ...(token ? { Authorization: 'Bearer ' + token } : {}),
        ...headers
      },
      body: JSON.stringify({
        jsonrpc: '2.0',
        method,
        params,
        id: method.startsWith('notifications/') ? undefined : 1
      })
    });
  async function approve(page: Response, key = owner, decision = 'allow', origin = c.origin) {
    assert.equal(page.status, 200);
    assert.equal(page.headers.get('referrer-policy'), 'strict-origin');
    const nonce = (await page.text()).match(/name="nonce" value="([^"]+)"/)?.[1];
    assert.ok(nonce);
    return form(
      '/oauth/confirm',
      { nonce, owner: key, decision },
      { origin, cookie: page.headers.get('set-cookie')!.split(';')[0] }
    );
  }
  const start = (changes: Record<string, string> = {}) =>
    fetch(base + '/authorize?' + new URLSearchParams({ ...auth, ...changes }), { redirect: 'manual' });
  async function code() {
    const result = await approve(await start());
    assert.equal(result.status, 303);
    const url = new URL(result.headers.get('location')!);
    assert.equal(url.origin + url.pathname, c.redirect);
    assert.equal(url.searchParams.get('state'), auth.state);
    assert.equal(url.searchParams.get('iss'), c.origin);
    return url.searchParams.get('code')!;
  }
  const exchange = (value: string, changes: Record<string, string> = {}) =>
    form('/token', {
      ...client,
      grant_type: 'authorization_code',
      code: value,
      code_verifier: verifier,
      redirect_uri: c.redirect,
      resource,
      ...changes
    });
  async function login() {
    const result = await exchange(await code());
    assert.equal(result.status, 200);
    return (await result.json()) as { access_token: string; refresh_token: string; scope: string };
  }
  const refresh = (token: string) =>
    form('/token', { ...client, grant_type: 'refresh_token', refresh_token: token, resource });
  return { base, form, rpc, approve, start, code, exchange, login, refresh };
}
async function fixture(t: TestContext, room = sample()) {
  const app = express();
  const clock = { now: Date.now() };
  const provider = new OwnerOAuth(c, () => clock.now);
  let reads = 0;
  app.use(
    privateRoutes(c, provider, () => {
      reads++;
      return project(room);
    })
  );
  return { ...http(await listen(t, app)), clock, provider, reads: () => reads };
}

test('T01 discovery and authentication before every method', async (t) => {
  const f = await fixture(t);
  const meta = await (await fetch(f.base + metadata)).json();
  assert.deepEqual(meta, { resource, authorization_servers: [c.origin], scopes_supported: [scope] });
  const as = await (await fetch(f.base + '/.well-known/oauth-authorization-server')).json();
  assert.deepEqual(as.code_challenge_methods_supported, ['S256']);
  assert.equal(as.issuer, c.origin);
  for (const method of ['initialize', 'notifications/initialized', 'tools/list', 'tools/call']) {
    const r = await f.rpc('', method);
    assert.equal(r.status, 401);
    assert.ok(r.headers.get('www-authenticate')?.includes(c.origin + metadata));
  }
  assert.equal(f.reads(), 0);
});

test('T02 PKCE S256, client, redirect, resource, expiry and opaque tokens', async (t) => {
  const f = await fixture(t);
  assert.equal((await f.start({ redirect_uri: 'https://example.invalid/other' })).status, 400);
  for (const change of Array.of<Record<string, string>>(
    { code_challenge_method: 'plain' },
    { resource: c.origin },
    { scope: 'playback:control' }
  )) {
    const denied = await f.start(change);
    const url = new URL(denied.headers.get('location')!);
    assert.equal(url.searchParams.get('iss'), c.origin);
    assert.ok(url.searchParams.has('error'));
  }
  const wrong = await f.approve(await f.start(), rnd());
  assert.equal(wrong.status, 403);
  assert.match(await wrong.text(), /房主授权口令校验失败/);
  const opaque = await f.approve(await f.start(), owner, 'allow', 'null');
  assert.equal(opaque.status, 403);
  assert.match(await opaque.text(), /无法验证表单来源/);
  assert.equal((await f.approve(await f.start(), owner, 'allow', 'https://other.invalid')).status, 403);
  assert.equal(
    new URL((await f.approve(await f.start(), owner, 'deny')).headers.get('location')!).searchParams.get(
      'error'
    ),
    'access_denied'
  );
  const basic = await f.form(
    '/token',
    {
      grant_type: 'authorization_code',
      code: await f.code(),
      resource,
      redirect_uri: c.redirect,
      code_verifier: verifier
    },
    { authorization: 'Basic ' + Buffer.from(c.clientId + ':' + c.clientSecret).toString('base64') }
  );
  assert.equal(basic.status, 200);
  const code = await f.code();
  for (const change of Array.of<Record<string, string>>(
    { code_verifier: rnd() },
    { client_secret: rnd() },
    { resource: c.origin },
    { redirect_uri: c.origin }
  )) {
    assert.equal((await f.exchange(code, change)).status, 400);
  }
  const r = await f.exchange(code);
  assert.equal(r.status, 200);
  assert.equal((await f.exchange(code)).status, 400);
  const { access_token, refresh_token } = await r.json();
  for (const bad of [rnd(), access_token + 'x', 'fake.id.token', refresh_token, code])
    assert.equal((await f.rpc(bad)).status, 401);
  const expiredCode = await f.code();
  f.clock.now += 601000;
  assert.equal((await f.exchange(expiredCode)).status, 400);
  f.clock.now += 7 * 86400_000;
  assert.equal((await f.refresh(refresh_token)).status, 400);
  assert.equal((await f.rpc(access_token)).status, 401);
  assert.equal(f.reads(), 0);
});

test('T03 read-only MCP lifecycle, empty parameters and exact fields', async (t) => {
  const f = await fixture(t);
  const { access_token: token, scope: s } = await f.login();
  assert.equal(s, scope);
  const init = await (
    await f.rpc(token, 'initialize', {
      protocolVersion: '2025-11-25',
      capabilities: {},
      clientInfo: { name: 'test', version: '1' }
    })
  ).json();
  assert.equal(init.result.protocolVersion, '2025-11-25');
  assert.equal((await f.rpc(token, 'notifications/initialized', {})).status, 202);
  const tools = (await (await f.rpc(token, 'tools/list', {})).json()).result.tools;
  assert.deepEqual(
    tools.map((v: { name: string }) => v.name),
    ['get_room']
  );
  assert.equal(tools[0].annotations.readOnlyHint, true);
  assert.equal(tools[0].annotations.openWorldHint, false);
  assert.equal(tools[0].inputSchema.additionalProperties, false);
  assert.deepEqual(tools[0].securitySchemes, [{ type: 'oauth2', scopes: [scope] }]);
  for (const params of [{ name: 'get_room' }, { name: 'get_room', arguments: {} }]) {
    const { result } = await (await f.rpc(token, 'tools/call', params)).json();
    assert.deepEqual(JSON.parse(result.content[0].text), result.structuredContent);
    assert.deepEqual(
      Object.keys(result.structuredContent.playback).sort(),
      'title artist album player playing positionMs durationMs lyric nextLyric lyricsSynced lyricsSource lyricsMatchStatus'.split(' ').sort()
    );
  }
});

test('lyrics source is independent of LRCLIB and unrecognized text is never echoed', () => {
  const room = sample();
  const p = room.playback!;
  Object.assign(p, { lyricsSource: '酷狗媒体会话', lyric: '窗外有孩童在嬉戏', lyricsSynced: true, lyricsMatchStatus: 'not_found' });
  const view = project(room).playback!;
  assert.equal(view.lyricsSource, '酷狗媒体会话');
  assert.equal(view.lyricsMatchStatus, 'not_found');
  assert.equal(view.lyricsSynced, true);
  p.lyricsSource = p.lyricsMatchStatus = 'not-allowed';
  assert.equal(project(room).playback!.lyricsSource, null);
  assert.equal(project(room).playback!.lyricsMatchStatus, 'unknown');
});

test('older clients report library outcomes through source labels', () => {
  const room = sample();
  for (const [source, status] of [['LRCLIB','matched'], ['歌词加载中…','loading'], ['纯音乐','instrumental'],
    ['歌词服务暂不可用','unavailable'], ['暂未找到同步歌词','not_found'], ['QQ 音乐界面','unknown']]) {
    room.playback!.lyricsSource = source;
    assert.equal(project(room).playback!.lyricsMatchStatus, status);
  }
});

test('T04 identity, issuer, audience, scope and owner revocation', async (t) => {
  const f = await fixture(t);
  const { access_token: token, refresh_token } = await f.login();
  const original = f.provider.verifyAccessToken.bind(f.provider);
  const info = await original(token);
  for (const [patch, status] of [
    [{ extra: { ...info.extra, sub: 'other' } }, 403],
    [{ scopes: ['playback:control'] }, 403],
    [{ scopes: [] }, 403],
    [{ resource: new URL(c.origin) }, 401],
    [{ extra: { ...info.extra, iss: 'foreign' } }, 401],
    [{ clientId: 'other' }, 401]
  ] as const) {
    f.provider.verifyAccessToken = async () => ({ ...info, ...patch }) as typeof info;
    assert.equal((await f.rpc(token)).status, status);
  }
  f.provider.verifyAccessToken = original;
  assert.equal((await f.approve(await fetch(f.base + '/oauth/manage'))).status, 200);
  assert.equal((await f.rpc(token)).status, 401);
  assert.equal((await f.refresh(refresh_token)).status, 400);
  assert.equal(f.reads(), 0);
});

test('T05 cross-room and nonempty arguments rejected before lookup', async (t) => {
  const f = await fixture(t);
  const { access_token: token } = await f.login();
  for (const args of [
    { code: 'SECOND' },
    { roomSecret: 'marker' },
    { command: 'next' },
    { url: 'marker' },
    { positionMs: 100 },
    null,
    [],
    { other: true }
  ]) {
    const body = await (await f.rpc(token, 'tools/call', { name: 'get_room', arguments: args })).json();
    assert.equal(body.error.code, -32602);
    assert.ok(!JSON.stringify(body).includes('marker'));
  }
  assert.equal(f.reads(), 0);
  const r = await f.rpc(token, 'tools/call', { name: 'get_room' }, { 'X-Room-Code': 'SECOND' });
  assert.equal((await r.json()).result.structuredContent.playback.title, 'Demo');
});

test('T06 missing room, incorrect secret and re-created room', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'tp-read-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const file = join(dir, 'rooms.json');
  const store = new RoomStore(file),
    app = express();
  const secretPath = join(dir, 'room-secret');
  await writeFile(secretPath, c.secret);
  assert.throws(() => config({ ...env, BOUND_ROOM_SECRET_FILE: secretPath }));
  mountPrivate(app, store, { ...env, BOUND_ROOM_SECRET: undefined, BOUND_ROOM_SECRET_FILE: secretPath });
  const f = http(await listen(t, app)),
    { access_token: token } = await f.login();
  for (const rooms of [[], [{ ...sample(), secret: rnd() }], [sample()], [{ ...sample(), secret: rnd() }]]) {
    await writeFile(file, JSON.stringify(rooms));
    await store.load();
    const result = (await (await f.rpc(token)).json()).result;
    if (rooms[0]?.secret === c.secret) assert.equal(result.structuredContent.status, 'ready');
    else assert.deepEqual(result, { isError: true, content: [{ type: 'text', text: 'ROOM_UNAVAILABLE' }] });
    assert.equal(readFileSync(file, 'utf8'), JSON.stringify(rooms));
  }
});

const writes = [
  'create_room',
  'set_playback_command',
  'search_and_play',
  'add_listening_note',
  'playback_control',
  'seek_song',
  'refresh_sync'
];
test('T07 no write handler for read or dual scopes', async (t) => {
  const room = sample(),
    before = structuredClone(room);
  const f = await fixture(t, room),
    { access_token: token } = await f.login();
  const info = await f.provider.verifyAccessToken(token);
  for (const scopes of [[scope], [scope, 'playback:control']]) {
    f.provider.verifyAccessToken = async () => ({ ...info, scopes });
    for (const name of writes) {
      const answer = await (await f.rpc(token, 'tools/call', { name, arguments: {} })).json();
      assert.equal(answer.error.code, -32602);
    }
  }
  assert.deepEqual(room, before);
  assert.equal(f.reads(), 0);
});

test('T08 concurrent reads, identity isolation and unchanged snapshot', async (t) => {
  const room = sample();
  room.playback!.playing = true;
  Object.freeze(room.notes);
  Object.freeze(room.playback);
  Object.freeze(room);
  const before = structuredClone(room);
  const f = await fixture(t, room),
    { access_token: token } = await f.login();
  await Promise.all(
    Array.from({ length: 20 }, async (_, i) => {
      const res = await f.rpc(i % 2 ? token : rnd());
      assert.equal(res.status, i % 2 ? 200 : 401);
      if (i % 2) assert.equal((await res.json()).result.structuredContent.status, 'ready');
    })
  );
  assert.deepEqual(room, before);
  assert.equal(f.reads(), 10);
});

test('T09 offline, 15s boundary, missing media, resume and single projection', () => {
  const room = sample(),
    now = Date.now();
  assert.equal(project({ ...room, playback: null }).status, 'no_data');
  const p = room.playback!;
  for (const publishedAt of [undefined, 0, NaN, now + 1]) {
    assert.equal(project({ ...room, playback: { ...p, publishedAt } }, now).status, 'unknown');
  }
  p.publishedAt = now - 14999;
  assert.equal(project(room, now).playback?.playing, false);
  assert.deepEqual(project(room, now + 1), { status: 'stale', ageMs: 15000, playback: null });
  p.playing = true;
  assert.equal(project(room, now).playback?.positionMs, 13000);
  assert.equal(p.positionMs, 8000);
  p.publishedAt = now;
  assert.equal(project(room, now).status, 'ready');
  assert.equal(
    project({ ...room, playback: { ...p, playing: false, title: '等待播放器', durationMs: 0 } }, now).status,
    'waiting_player'
  );
});

test('T10 no raw secrets, notes, commands, URL, or exceptions in responses and logs', async (t) => {
  const room = sample(),
    marker = rnd();
  const app = express();
  mountPrivate(
    app,
    { authenticate: () => ({ ...room, playback: { ...room.playback!, lyric: c.secret } }) },
    env
  );
  const protectedData = http(await listen(t, app));
  const guarded = await protectedData.rpc((await protectedData.login()).access_token);
  assert.equal((await guarded.json()).result.content[0].text, 'ROOM_UNAVAILABLE');
  Object.assign(room.playback!, { sourceUrl: marker, packageName: marker, extra: marker });
  room.notes.push({ id: marker, text: marker, positionMs: 1, createdAt: 1, trackTitle: marker });
  room.pendingCommand = { id: marker, type: 'search_play', query: marker, createdAt: 1 };
  const logs: string[] = [];
  for (const k of ['error', 'warn', 'log', 'info', 'debug'] as const)
    t.mock.method(console, k, (...v: unknown[]) => logs.push(JSON.stringify(v)));
  const f = await fixture(t, room),
    { access_token: token } = await f.login();
  const visible = [await (await f.rpc(token)).text()];
  Object.defineProperty(room, 'playback', {
    get() {
      throw new Error(marker);
    }
  });
  visible.push(await (await f.rpc(token)).text());
  assert.ok(visible[1].includes('ROOM_UNAVAILABLE'));
  const invalid = await fetch(f.base + path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + token },
    body: '{' + marker
  });
  assert.equal(invalid.status, 400);
  visible.push(await invalid.text());
  for (const value of [marker, c.secret, c.clientSecret, token, owner, c.ownerHash, c.code])
    assert.ok(![...visible, ...logs].join('').includes(value), 'unexpected private field');
});

test('T11 Origin, issuer unavailable, disabled and incomplete configuration', async (t) => {
  const f = await fixture(t),
    { access_token: token } = await f.login();
  assert.equal((await f.rpc(token, 'tools/list', {}, { Origin: 'https://example.org' })).status, 403);
  assert.equal((await f.rpc(token, 'tools/list', {}, { Origin: 'https://chatgpt.com' })).status, 200);
  assert.equal((await fetch(f.base + path)).status, 405);
  f.provider.verifyAccessToken = async () => {
    throw new Error('unavailable');
  };
  assert.equal((await f.rpc(token)).status, 401);
  for (const values of [
    { ...env, PRIVATE_MCP_ENABLED: 'false' },
    { ...env, BOUND_ROOM_SECRET: '' }
  ]) {
    const app = express();
    mountPrivate(app, new RoomStore('unused'), values);
    const h = http(await listen(t, app));
    assert.equal((await h.rpc(token)).status, 404);
  }
});

test('T12 production entrypoint: original REST, five schemas, private route and disabled flag', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'tp-regression-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const file = join(dir, 'rooms.json');
  for (const enabled of ['true', 'false']) {
    await writeFile(file, JSON.stringify([sample()]));
    const temp = express().listen(0, '127.0.0.1');
    await once(temp, 'listening');
    const port = (temp.address() as { port: number }).port;
    await new Promise<void>((resolve) => temp.close(() => resolve()));
    const child = spawn(process.execPath, ['dist/index.js'], {
      windowsHide: true,
      env: {
        ...env,
        PRIVATE_MCP_ENABLED: enabled,
        DATA_FILE: file,
        NODE_ENV: 'test',
        PORT: String(port),
        SystemRoot: process.env.SystemRoot
      }
    });
    try {
      await once(child.stdout, 'data', { signal: AbortSignal.timeout(10000) });
      const h = http('http://127.0.0.1:' + port);
      assert.equal((await (await fetch(h.base + '/health')).json()).version, '1.3.1');
      const tools = (await (await h.rpc('', 'tools/list', {}, {}, '/mcp')).json()).result.tools;
      assert.deepEqual(tools, JSON.parse(readFileSync('src/private/legacy-tools.json', 'utf8')));
      const rest = await fetch(h.base + '/api/rooms/' + c.code, {
        headers: { Authorization: 'Bearer ' + c.secret }
      });
      assert.equal((await rest.json()).playback.title, 'Demo');
      assert.equal((await h.rpc()).status, enabled === 'true' ? 401 : 404);
      if (enabled === 'true') {
        const { access_token: token } = await h.login();
        const data = await (await h.rpc(token)).json();
        assert.equal(data.result.structuredContent.playback.title, 'Demo');
        const update = await fetch(h.base + '/api/rooms/' + c.code + '/playback', {
          method: 'POST',
          headers: { Authorization: 'Bearer ' + c.secret, 'Content-Type': 'application/json' },
          body: JSON.stringify({
            title: '比生日那天更拥挤', artist: '知鱼', album: '比生日那天更拥挤',
            durationMs: 210000, positionMs: 12000, packageName: 'com.kugou.android',
            lyric: '窗外有孩童在嬉戏', lyricsSource: '酷狗媒体会话',
            lyricsMatchStatus: 'not_found', lyricsSynced: true
          })
        });
        assert.equal(update.status, 200);
        const snapshot = (await (await h.rpc(token)).json()).result.structuredContent.playback;
        assert.equal(snapshot.title, '比生日那天更拥挤');
        assert.equal(snapshot.artist, '知鱼');
        assert.equal(snapshot.lyric, '窗外有孩童在嬉戏');
        assert.equal(snapshot.lyricsSource, '酷狗媒体会话');
        assert.equal(snapshot.lyricsMatchStatus, 'not_found');
        assert.equal(snapshot.lyricsSynced, true);
        assert.equal(snapshot.nextLyric, null);
        assert.equal(
          (await fetch(h.base + '/api/rooms/' + c.code, { headers: { Authorization: 'Bearer ' + token } }))
            .status,
          404
        );
        assert.equal((await h.rpc(c.secret)).status, 401);
      }
    } finally {
      if (child.exitCode === null) {
        const done = once(child, 'exit');
        child.kill();
        await done;
      }
    }
  }
});

test('T13 grant rotation, revocation, replay, independent control denial and zero writes', async (t) => {
  const app = express(),
    store = new RoomStore('unused');
  const room = sample();
  t.mock.method(store, 'authenticate', () => room);
  const spies = (['create', 'publishPlayback', 'setCommand', 'acknowledgeCommand', 'addNote'] as const).map(
    (k) =>
      t.mock.method(store, k, () => {
        throw new Error('write prohibited');
      })
  );
  mountPrivate(app, store, env);
  const h = http(await listen(t, app));
  const a = await h.login();
  const b = await (await h.refresh(a.refresh_token)).json();
  assert.equal((await h.rpc(a.access_token)).status, 401);
  assert.equal((await h.rpc(b.access_token)).status, 200);
  assert.equal((await h.refresh(a.refresh_token)).status, 400);
  assert.equal((await h.rpc(b.access_token)).status, 401);
  for (const hint of ['access_token', 'refresh_token'] as const) {
    const grant = await h.login();
    for (const name of writes)
      assert.ok((await (await h.rpc(grant.access_token, 'tools/call', { name })).json()).error);
    const res = await h.form('/revoke', { ...client, token: grant[hint], token_type_hint: hint });
    assert.equal(res.status, 200);
    assert.equal((await h.rpc(grant.access_token)).status, 401);
    assert.equal((await h.refresh(grant.refresh_token)).status, 400);
  }
  assert.ok(spies.every((s) => s.mock.callCount() === 0));
});

test('T14 opt-in startup recreates an empty binding, never overwrites existing data', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'tp-free-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const file = join(dir, 'rooms.json');
  const store = new RoomStore(file);
  await store.load();
  await store.provisionBoundRoom(c.code, c.secret);
  const reloaded = new RoomStore(file);
  await reloaded.load();
  const room = reloaded.authenticate(c.code, c.secret);
  assert.equal(room.playback, null);
  assert.equal(room.pendingCommand, null);
  assert.equal(room.notes.length, 0);
  await reloaded.publishPlayback(c.code, c.secret, sample().playback!);
  const before = readFileSync(file);
  await reloaded.provisionBoundRoom(c.code, c.secret);
  await assert.rejects(reloaded.provisionBoundRoom(c.code, rnd().slice(0,32)));
  assert.deepEqual(readFileSync(file), before);
  assert.equal(reloaded.authenticate(c.code,c.secret).playback?.title, 'Demo');
});

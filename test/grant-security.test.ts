import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { after, before, test } from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { fakePresence } from './fake-presence.ts';

// Adversarial security and stability stress suite for Agent Grants (#1).
// Tries to break every claimed invariant: grace bypass, presence approval, cross-boundary token
// confusion, CSRF/Host/Origin, cross-grant isolation, limit escalation, concurrent mint/budget
// races, mid-stream client disconnect, DB tampering, snapshot rollback, secret leakage, restart
// survival, credential deletion, notifications, and CLI end-to-end.

const home = fs.mkdtempSync(path.join(os.tmpdir(), 'wickey-grants-'));
process.env.WICKEY_HOME = home;
process.env.WICKEY_SCRYPT_N = '1024';
process.env.WICKEY_GRACE = '300';
const PASS = 'correct horse battery staple';

const { createProxyServer } = await import('../src/proxy.ts');
const store = await import('../src/store.ts');
const session = await import('../src/session.ts');
const events = await import('../src/events.ts');
const notify = await import('../src/notify.ts');
const vault = await import('../src/vault.ts');
const presence = await import('../src/presence.ts');
const presencemode = await import('../src/presencemode.ts');
const { redact } = await import('../src/logfile.ts');

session.setUp(PASS);

let server: http.Server;
let port = 0;
let upstream: http.Server;
let upstreamPort = 0;
let upstreamDelayMs = 0;
let upstreamTokensIn = 100;
let upstreamTokensOut = 50;
let upstreamStreamMode = false;
let upstreamHits = 0;

const dbFile = path.join(home, 'wickey.db');
const script = fileURLToPath(new URL('../bin/wickey.js', import.meta.url));
const sentNotifications: { title: string; body: string }[] = [];

before(async () => {
  notify.setCoalesceWindow(60_000);
  notify.setNotifier({
    name: 'test',
    available: true,
    send(title, body) {
      sentNotifications.push({ title, body });
    },
  });

  upstream = http.createServer((req, res) => {
    if (req.method === 'GET' && req.url?.endsWith('/models')) {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ data: [{ id: 'gpt-4o-mini' }, { id: 'gpt-4o' }] }));
      return;
    }
    upstreamHits++;
    const chunks: Buffer[] = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const reply = () => {
        if (upstreamStreamMode) {
          res.writeHead(200, { 'content-type': 'text/event-stream' });
          res.write('data: {"choices":[{"delta":{"content":"hi"}}]}\n\n');
          setTimeout(() => {
            res.write(`data: {"usage":{"prompt_tokens":${upstreamTokensIn},"completion_tokens":${upstreamTokensOut}}}\n\n`);
            res.write('data: [DONE]\n\n');
            res.end();
          }, upstreamDelayMs || 15);
          return;
        }
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({
          id: 'resp_1',
          usage: { prompt_tokens: upstreamTokensIn, completion_tokens: upstreamTokensOut },
        }));
      };
      if (!upstreamStreamMode && upstreamDelayMs > 0) setTimeout(reply, upstreamDelayMs);
      else reply();
    });
  });
  await new Promise<void>((r) => upstream.listen(0, '127.0.0.1', () => r()));
  upstreamPort = (upstream.address() as net.AddressInfo).port;

  server = createProxyServer();
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', () => r()));
  port = (server.address() as net.AddressInfo).port;

  store.addCredential({ name: 'alpha', provider: 'custom', apiKey: 'sk-REAL-alpha', baseUrl: `http://127.0.0.1:${upstreamPort}/v1` });
  store.addCredential({ name: 'beta', provider: 'custom', apiKey: 'sk-REAL-beta', baseUrl: `http://127.0.0.1:${upstreamPort}/v1` });
});

after(() => {
  presence.setPresenceDeps(null);
  notify.resetNotifyState();
  notify.setNotifier(null);
  store.closeStore();
  server.close();
  upstream.close();
  fs.rmSync(home, { recursive: true, force: true });
});

interface Res { status: number; body: any; text: string; headers: http.IncomingHttpHeaders }

function raw(opts: { method?: string; path: string; headers?: Record<string, string | undefined>; body?: unknown }): Promise<Res> {
  return new Promise((resolve, reject) => {
    const payload = opts.body === undefined ? undefined : JSON.stringify(opts.body);
    const headers: Record<string, string> = { host: `127.0.0.1:${port}`, ...(payload ? { 'content-type': 'application/json' } : {}) };
    for (const [k, v] of Object.entries(opts.headers ?? {})) {
      if (v === undefined) delete headers[k];
      else headers[k] = v;
    }
    const req = http.request({ host: '127.0.0.1', port, method: opts.method ?? 'GET', path: opts.path, headers }, (res) => {
      let text = '';
      res.on('data', (c) => (text += c));
      res.on('end', () => {
        let body: any = text;
        try { body = JSON.parse(text); } catch { /* not JSON */ }
        resolve({ status: res.statusCode!, body, text, headers: res.headers });
      });
    });
    req.on('error', reject);
    req.end(payload);
  });
}

async function signIn(): Promise<string> {
  const res = await raw({ method: 'POST', path: '/api/signin', headers: { 'x-wickey': '1' }, body: { passphrase: PASS } });
  assert.equal(res.status, 200);
  return String(res.headers['set-cookie']?.[0] ?? '').split(';')[0];
}

function api(cookie: string, method: string, p: string, body?: unknown): Promise<Res> {
  return raw({ method, path: p, headers: { 'x-wickey': '1', cookie }, body });
}

function grantReq(token: string | null, method: string, p: string, body?: unknown, extraHeaders?: Record<string, string | undefined>): Promise<Res> {
  return raw({
    method,
    path: p,
    headers: { ...(token !== null ? { authorization: `Bearer ${token}` } : {}), ...extraHeaders },
    body,
  });
}

function proxyCall(proxyId: string, token: string, model = 'gpt-4o-mini', extra: Record<string, unknown> = {}): Promise<Res> {
  return raw({
    method: 'POST',
    path: `/p/${proxyId}/chat/completions`,
    headers: { authorization: `Bearer ${token}` },
    body: { model, messages: [{ role: 'user', content: 'hi' }], ...extra },
  });
}

function runCli(args: string[], envExtra: Record<string, string> = {}): Promise<{ code: number; stdout: string; stderr: string }> {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [script, ...args], {
      detached: true,
      stdio: ['ignore', 'pipe', 'pipe'],
      env: { ...process.env, WICKEY_HOME: home, WICKEY_PORT: String(port), WICKEY_NOTIFY: '0', WICKEY_KEYCHAIN: '0', ...envExtra },
    });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (c) => (stdout += c));
    child.stderr.on('data', (c) => (stderr += c));
    child.on('close', (code) => resolve({ code: code ?? 1, stdout, stderr }));
  });
}

function rawDbBytes(): string {
  return ['', '-wal', '-shm'].map((ext) => (fs.existsSync(dbFile + ext) ? fs.readFileSync(dbFile + ext).toString('latin1') : '')).join('\n');
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

// ---- 1. Human auth, grace-period refusal & presence approval ----

test('creating a grant NEVER rides on the grace period and always requires the passphrase', async () => {
  const cookie = await signIn();
  assert.ok(session.graceRemaining() > 0, 'grace period is active');

  // Even inside grace, omitting passphrase must fail with 401 passphrase_required.
  const noPass = await api(cookie, 'POST', '/api/grants', {
    name: 'grace-probe', credentials: ['alpha'], ttl: '1h', maxKeyTtl: '10m', maxKeys: 5, models: ['gpt-4o-mini'], tokenBudget: 10000, rpm: 30,
  });
  assert.equal(noPass.status, 401);
  assert.equal(noPass.body.error.code, 'passphrase_required');
  assert.equal(noPass.body.error.humanRequired, true);

  // Wrong passphrase fails too.
  const badPass = await api(cookie, 'POST', '/api/grants', {
    name: 'grace-probe', credentials: ['alpha'], ttl: '1h', maxKeyTtl: '10m', maxKeys: 5, models: ['gpt-4o-mini'], tokenBudget: 10000, rpm: 30, passphrase: 'wrong-passphrase-value',
  });
  assert.equal(badPass.status, 401);
  assert.equal(badPass.body.error.code, 'wrong_passphrase');
  assert.equal(store.getGrant('grace-probe'), null);

  // Correct passphrase succeeds and returns a wg- token once.
  const ok = await api(cookie, 'POST', '/api/grants', {
    name: 'grace-probe', credentials: ['alpha'], ttl: '1h', maxKeyTtl: '10m', maxKeys: 5, models: ['gpt-4o-mini'], tokenBudget: 10000, rpm: 30, passphrase: PASS,
  });
  assert.equal(ok.status, 201);
  assert.ok(ok.body.token.startsWith('wg-'));
  assert.equal(ok.body.grant.name, 'grace-probe');
  await api(cookie, 'DELETE', `/api/grants/${ok.body.grant.id}`);
});

test('when presence mode is on, creating a grant requires Secure Enclave approval and cancellation creates nothing', async () => {
  const fake = fakePresence();
  fake.install();
  await presencemode.enablePresenceMode(PASS, 'terminal');
  try {
    const cookie = await signIn();
    fake.mode = 'cancel';
    const cancelled = await api(cookie, 'POST', '/api/grants', {
      name: 'presence-blocked', credentials: ['alpha'], ttl: '1h', maxKeyTtl: '10m', maxKeys: 5, models: ['gpt-4o-mini'], passphrase: PASS,
    });
    assert.equal(cancelled.status, 400);
    assert.equal(store.getGrant('presence-blocked'), null);
    assert.ok(fake.uses().some((p) => p.includes('create grant')), 'prompt asked specifically for create grant');

    fake.mode = 'approve';
    const approved = await api(cookie, 'POST', '/api/grants', {
      name: 'presence-ok', credentials: ['alpha'], ttl: '1h', maxKeyTtl: '10m', maxKeys: 5, models: ['gpt-4o-mini'], passphrase: PASS,
    });
    assert.equal(approved.status, 201);
    await api(cookie, 'DELETE', `/api/grants/${approved.body.grant.id}`);
  } finally {
    fake.mode = 'approve';
    await presencemode.disablePresenceMode(PASS);
    fake.uninstall();
  }
});

// ---- 2. Cross-boundary token confusion, CSRF & secret redaction ----

test('token boundaries: wg- cannot forward or call /api, sk-wick- and cookies cannot call /g, wg- cannot be saved as provider key or logged', async () => {
  const cookie = await signIn();
  const created = await api(cookie, 'POST', '/api/grants', {
    name: 'boundary', credentials: ['alpha'], ttl: '1h', maxKeyTtl: '10m', maxKeys: 5, models: ['gpt-4o-mini'], passphrase: PASS,
  });
  assert.equal(created.status, 201);
  const grantToken: string = created.body.token;
  const grantId: string = created.body.grant.id;

  const minted = await grantReq(grantToken, 'POST', '/g/keys', { label: 'child-1' });
  assert.equal(minted.status, 201);
  const proxyId: string = minted.body.proxy.id;
  const proxyToken: string = minted.body.token;
  assert.ok(proxyToken.startsWith('sk-wick-'));

  // wg- sent to /p/:id -> 401
  const wgOnProxy = await proxyCall(proxyId, grantToken);
  assert.equal(wgOnProxy.status, 401);
  assert.match(wgOnProxy.text, /grant token/i);

  // sk-wick- sent to /g/* -> 401
  const skOnGrant = await grantReq(proxyToken, 'GET', '/g/status');
  assert.equal(skOnGrant.status, 401);
  assert.match(skOnGrant.text, /proxy key/i);

  // Human session cookie sent to /g/* without bearer -> 401
  const cookieOnGrant = await grantReq(null, 'GET', '/g/status', undefined, { cookie, 'x-wickey': '1' });
  assert.equal(cookieOnGrant.status, 401);

  // wg- sent to /api/* (including trying to chain /api/grants) -> 401 session_required
  const wgOnApi = await raw({
    method: 'POST', path: '/api/grants',
    headers: { 'x-wickey': '1', authorization: `Bearer ${grantToken}` },
    body: { name: 'chained', credentials: ['alpha'], ttl: '1h', maxKeyTtl: '10m', maxKeys: 5 },
  });
  assert.equal(wgOnApi.status, 401);
  assert.equal(wgOnApi.body.error.code, 'session_required');

  // No chaining endpoint under /g/*
  const gChain = await grantReq(grantToken, 'POST', '/g/grants', { name: 'chained' });
  assert.equal(gChain.status, 404);

  // Masked wg- token rejected with helpful message (both ASCII `wg-...` and UTF-8 `…` bytes)
  const maskedAscii = await grantReq('wg-...abcde', 'GET', '/g/status');
  assert.equal(maskedAscii.status, 401);
  assert.match(maskedAscii.text, /masked form/i);
  const maskedUtf8 = await grantReq(Buffer.from(created.body.grant.maskedToken, 'utf8').toString('latin1'), 'GET', '/g/status');
  assert.equal(maskedUtf8.status, 401);
  assert.match(maskedUtf8.text, /masked form/i);

  // Oversized body (> 64 KB) on /g/keys rejected with 413
  const huge = await grantReq(grantToken, 'POST', '/g/keys', { label: 'a'.repeat(70_000) });
  assert.equal(huge.status, 413);

  // CSRF / DNS rebinding on /g/*: foreign Host or ANY Origin header rejected with 403
  assert.equal((await grantReq(grantToken, 'GET', '/g/status', undefined, { host: 'evil.example:80' })).status, 403);
  assert.equal((await grantReq(grantToken, 'GET', '/g/status', undefined, { origin: 'https://evil.example' })).status, 403);
  assert.equal((await grantReq(grantToken, 'GET', '/g/status', undefined, { origin: `http://127.0.0.1:${port}` })).status, 403);

  // Provider credential add refuses wg- token
  const asCred = await api(cookie, 'POST', '/api/credentials', { name: 'badcred', provider: 'custom', baseUrl: `http://127.0.0.1:${upstreamPort}/v1`, apiKey: grantToken, passphrase: PASS });
  assert.equal(asCred.status, 400);
  assert.match(asCred.body.error.message, /grant token/i);

  // Event log refuses wg- values and logfile redacts wg- tokens
  assert.throws(() => events.appendEvent('test_ev', { leak: grantToken }), /grant token/);
  assert.equal(redact(`WICKEY_GRANT=${grantToken}`), 'WICKEY_GRANT=wg-[hidden]');

  // Zero secret leakage in state, grants list, status, events log, or SQLite files
  const stateRes = await api(cookie, 'GET', '/api/state');
  const statusRes = await grantReq(grantToken, 'GET', '/g/status');
  const eventsRes = await api(cookie, 'GET', '/api/events');
  assert.ok(!stateRes.text.includes(grantToken), '/api/state must never contain grant token');
  assert.ok(!stateRes.text.includes(proxyToken), '/api/state must never contain proxy token');
  assert.ok(!statusRes.text.includes(grantToken), '/g/status must never echo grant token');
  assert.ok(!statusRes.text.includes(proxyToken), '/g/status must never contain child proxy token');
  assert.ok(!eventsRes.text.includes(grantToken), '/api/events must never contain grant token');
  assert.ok(!rawDbBytes().includes(grantToken), 'SQLite DB/WAL/SHM must never contain plaintext grant token');
  assert.ok(!rawDbBytes().includes(proxyToken), 'SQLite DB/WAL/SHM must never contain plaintext child key');

  await api(cookie, 'DELETE', `/api/grants/${grantId}`);
});

// ---- 3. Cross-grant isolation & limit ceiling enforcement ----

test('strict isolation: Grant A cannot see, renew, or expire Grant B or human keys, nor exceed any grant ceiling', async () => {
  const cookie = await signIn();
  const gA = await api(cookie, 'POST', '/api/grants', {
    name: 'agent-a', credentials: ['alpha'], ttl: '1h', maxKeyTtl: '5m', maxKeys: 5, models: ['gpt-4o-mini'], tokenBudget: 5000, rpm: 10, refuseUncounted: true, passphrase: PASS,
  });
  const gB = await api(cookie, 'POST', '/api/grants', {
    name: 'agent-b', credentials: ['beta'], ttl: '1h', maxKeyTtl: '5m', maxKeys: 5, models: ['gpt-4o-mini'], tokenBudget: 5000, rpm: 10, passphrase: PASS,
  });
  const humanKey = await api(cookie, 'POST', '/api/proxies', { credential: 'alpha', ttl: '1h', passphrase: PASS });
  assert.equal(gA.status, 201);
  assert.equal(gB.status, 201);
  assert.equal(humanKey.status, 201);

  const keyA = await grantReq(gA.body.token, 'POST', '/g/keys', { label: 'a-sub' });
  const keyB = await grantReq(gB.body.token, 'POST', '/g/keys', { label: 'b-sub' });
  assert.equal(keyA.status, 201);
  assert.equal(keyB.status, 201);

  // Grant A status shows ONLY keyA
  const stA = await grantReq(gA.body.token, 'GET', '/g/status');
  assert.equal(stA.status, 200);
  assert.deepEqual(stA.body.keys.map((k: any) => k.id), [keyA.body.proxy.id]);

  // Grant A trying to renew or expire keyB or humanKey -> 404 (no existence leak)
  for (const foreignId of [keyB.body.proxy.id, humanKey.body.proxy.id, 'deadbeef']) {
    assert.equal((await grantReq(gA.body.token, 'POST', `/g/keys/${foreignId}/renew`, { ttl: '1m' })).status, 404);
    assert.equal((await grantReq(gA.body.token, 'POST', `/g/keys/${foreignId}/expire`)).status, 404);
  }
  // keyB and humanKey still work unaffected
  assert.equal((await proxyCall(keyB.body.proxy.id, keyB.body.token)).status, 200);
  assert.equal((await proxyCall(humanKey.body.proxy.id, humanKey.body.token)).status, 200);

  // Grant A trying to exceed every ceiling on mint
  assert.equal((await grantReq(gA.body.token, 'POST', '/g/keys', { credential: 'beta' })).status, 403);
  assert.equal((await grantReq(gA.body.token, 'POST', '/g/keys', { ttl: '10m' })).status, 403);
  assert.equal((await grantReq(gA.body.token, 'POST', '/g/keys', { models: null })).status, 403);
  assert.equal((await grantReq(gA.body.token, 'POST', '/g/keys', { models: ['gpt-4o'] })).status, 403);
  assert.equal((await grantReq(gA.body.token, 'POST', '/g/keys', { rpm: 11 })).status, 403);
  assert.equal((await grantReq(gA.body.token, 'POST', '/g/keys', { rpm: null })).status, 403);
  assert.equal((await grantReq(gA.body.token, 'POST', '/g/keys', { tokenCap: 5001 })).status, 403);
  assert.equal((await grantReq(gA.body.token, 'POST', '/g/keys', { refuseUncounted: false })).status, 403);
  assert.equal((await grantReq(gA.body.token, 'POST', '/g/keys', { autoRenew: { windowSeconds: 60, maxLifetime: '2h' } })).status, 400);

  // Even a human API limits patch cannot loosen a grant-owned key past its grant's ceilings or turn on auto-renew
  const loosenModel = await api(cookie, 'PATCH', `/api/proxies/${keyA.body.proxy.id}/limits`, {
    limits: { models: ['gpt-4o'], rpm: 10, tokenCap: null, refuseUncounted: true }, passphrase: PASS,
  });
  assert.equal(loosenModel.status, 400);
  const addAutoRenew = await api(cookie, 'PATCH', `/api/proxies/${keyA.body.proxy.id}/limits`, {
    autoRenew: { windowSeconds: 60, maxLifetime: '2h' }, passphrase: PASS,
  });
  assert.equal(addAutoRenew.status, 400);

  // Grant A CAN expire and renew its own key
  assert.equal((await grantReq(gA.body.token, 'POST', `/g/keys/${keyA.body.proxy.id}/expire`)).status, 200);
  assert.equal((await proxyCall(keyA.body.proxy.id, keyA.body.token)).status, 401);
  assert.equal((await grantReq(gA.body.token, 'POST', `/g/keys/${keyA.body.proxy.id}/renew`, { ttl: '10m' })).status, 403); // > maxKeyTtl
  assert.equal((await grantReq(gA.body.token, 'POST', `/g/keys/${keyA.body.proxy.id}/renew`, { ttl: '2m' })).status, 200);
  assert.equal((await proxyCall(keyA.body.proxy.id, keyA.body.token)).status, 200);

  await api(cookie, 'DELETE', `/api/grants/${gA.body.grant.id}`);
  await api(cookie, 'DELETE', `/api/grants/${gB.body.grant.id}`);
  await api(cookie, 'DELETE', `/api/proxies/${humanKey.body.proxy.id}`);
});

// ---- 4. Concurrent minting race (maxKeys) + once-only first_used ----

test('stress: 25 parallel mints against maxKeys=5 admit exactly 5 keys and fire grant_first_used once', async () => {
  const cookie = await signIn();
  sentNotifications.length = 0;
  const g = await api(cookie, 'POST', '/api/grants', {
    name: 'burst-mint', credentials: ['alpha'], ttl: '1h', maxKeyTtl: '5m', maxKeys: 5, models: ['gpt-4o-mini'], passphrase: PASS,
  });
  assert.equal(g.status, 201);

  const results = await Promise.all(
    Array.from({ length: 25 }, (_, i) => grantReq(g.body.token, 'POST', '/g/keys', { label: `k-${i}` })),
  );
  const ok = results.filter((r) => r.status === 201);
  const blocked = results.filter((r) => r.status === 403);
  assert.equal(ok.length, 5, 'exactly 5 keys minted under concurrency');
  assert.equal(blocked.length, 20, 'all 20 excess requests refused');
  assert.equal(store.getGrant(g.body.grant.id)!.usage.keysCreated, 5);

  const log = events.listEvents({ limit: 100 }).events.filter((e) => e.data.grantId === g.body.grant.id);
  assert.equal(log.filter((e) => e.type === 'grant_first_used').length, 1, 'grant_first_used fires strictly once');
  assert.equal(log.filter((e) => e.type === 'grant_key_issued').length, 5, 'all 5 key mints logged in events.log');
  assert.ok(sentNotifications.some((n) => n.body.includes('created its first proxy key')), 'first-use notification fired');
  assert.ok(!sentNotifications.some((n) => n.body.includes('grant_key_issued')), 'routine per-key mints do not notify');

  await api(cookie, 'DELETE', `/api/grants/${g.body.grant.id}`);
});

// ---- 5. Shared multi-credential token budget, 80% alert, concurrent reservation burst & mid-stream disconnect ----

test('shared budget across multiple credentials + 80% warning once + concurrent multi-key reservation bounding', async () => {
  const cookie = await signIn();
  sentNotifications.length = 0;
  upstreamDelayMs = 0;
  upstreamStreamMode = false;
  upstreamTokensIn = 200;
  upstreamTokensOut = 200; // 400 tokens per request

  const g = await api(cookie, 'POST', '/api/grants', {
    name: 'shared-budget', credentials: ['alpha', 'beta'], ttl: '1h', maxKeyTtl: '10m', maxKeys: 10, models: ['gpt-4o-mini'], tokenBudget: 1000, rpm: 60, passphrase: PASS,
  });
  assert.equal(g.status, 201);
  const kAlpha = await grantReq(g.body.token, 'POST', '/g/keys', { credential: 'alpha', label: 'a1' });
  const kBeta = await grantReq(g.body.token, 'POST', '/g/keys', { credential: 'beta', label: 'b1' });
  assert.equal(kAlpha.status, 201);
  assert.equal(kBeta.status, 201);

  // Request 1 on alpha -> 400/1000 (40%, no 80% warning yet)
  assert.equal((await proxyCall(kAlpha.body.proxy.id, kAlpha.body.token)).status, 200);
  // Request 2 on beta -> 800/1000 (80%, triggers grant_budget_80 once!)
  assert.equal((await proxyCall(kBeta.body.proxy.id, kBeta.body.token)).status, 200);
  // Request 3 on alpha -> 1200/1000 (hits budget)
  assert.equal((await proxyCall(kAlpha.body.proxy.id, kAlpha.body.token)).status, 200);
  // Request 4 on beta -> REFUSED 429 even though kBeta only used 400 tokens itself!
  const blocked = await proxyCall(kBeta.body.proxy.id, kBeta.body.token);
  assert.equal(blocked.status, 429);
  assert.equal(blocked.body.error.code, 'token_cap_reached');
  // Minting another key on exhausted grant is also refused 429
  assert.equal((await grantReq(g.body.token, 'POST', '/g/keys', { credential: 'alpha' })).status, 429);

  // Activity log carries grantName for both keys
  const act = await api(cookie, 'GET', `/api/requests?proxy=${kBeta.body.proxy.id}`);
  assert.equal(act.status, 200);
  assert.ok(act.body.requests.length >= 2);
  assert.equal(act.body.requests[0].grantName, 'shared-budget');

  // Verify 80% notification fired strictly once
  const log = events.listEvents({ limit: 100 }).events.filter((e) => e.data.grantId === g.body.grant.id);
  assert.equal(log.filter((e) => e.type === 'grant_budget_80').length, 1);
  assert.ok(sentNotifications.some((n) => n.body.includes('reached 80% of its token budget')));

  // Concurrent reservation stress across 3 different keys on a fresh grant:
  // Budget = 5000, max_tokens = 3000 -> at most 2 in-flight should pass out of 10 simultaneous slow requests!
  const gRace = await api(cookie, 'POST', '/api/grants', {
    name: 'race-budget', credentials: ['alpha'], ttl: '1h', maxKeyTtl: '10m', maxKeys: 5, models: ['gpt-4o-mini'], tokenBudget: 5000, rpm: 60, passphrase: PASS,
  });
  const keys = await Promise.all([0, 1, 2].map((i) => grantReq(gRace.body.token, 'POST', '/g/keys', { label: `r-${i}` })));
  upstreamDelayMs = 120;
  upstreamTokensIn = 100;
  upstreamTokensOut = 100;
  const hitsBefore = upstreamHits;
  const burst = await Promise.all(
    Array.from({ length: 10 }, (_, i) => {
      const k = keys[i % 3];
      return proxyCall(k.body.proxy.id, k.body.token, 'gpt-4o-mini', { max_tokens: 3000 });
    }),
  );
  upstreamDelayMs = 0;
  const burstOk = burst.filter((r) => r.status === 200);
  const burstRefused = burst.filter((r) => r.status === 429);
  assert.equal(burstOk.length, 2, 'reservation holds back the other 8 concurrent requests across all keys');
  assert.equal(burstRefused.length, 8);
  assert.equal(upstreamHits - hitsBefore, 2, 'only 2 requests ever reached upstream');

  await api(cookie, 'DELETE', `/api/grants/${g.body.grant.id}`);
  await api(cookie, 'DELETE', `/api/grants/${gRace.body.grant.id}`);
});

test('mid-stream client disconnect on a grant-budgeted key still drains upstream and counts tokens toward the grant', async () => {
  const cookie = await signIn();
  upstreamStreamMode = true;
  upstreamDelayMs = 80;
  upstreamTokensIn = 300;
  upstreamTokensOut = 200;

  const g = await api(cookie, 'POST', '/api/grants', {
    name: 'drain-grant', credentials: ['alpha'], ttl: '1h', maxKeyTtl: '10m', maxKeys: 5, models: ['gpt-4o-mini'], tokenBudget: 1000, passphrase: PASS,
  });
  const k = await grantReq(g.body.token, 'POST', '/g/keys');
  assert.equal(k.body.proxy.limits.tokenCap, null, 'child key has no per-key cap; budget lives on grant');

  // Open streaming request and abort immediately after receiving the first SSE chunk.
  await new Promise<void>((resolve, reject) => {
    const req = http.request({
      host: '127.0.0.1', port, method: 'POST', path: `/p/${k.body.proxy.id}/chat/completions`,
      headers: { host: `127.0.0.1:${port}`, authorization: `Bearer ${k.body.token}`, 'content-type': 'application/json' },
    }, (res) => {
      res.once('data', () => {
        req.destroy();
        resolve();
      });
    });
    req.on('error', () => resolve());
    req.end(JSON.stringify({ model: 'gpt-4o-mini', stream: true, messages: [] }));
  });

  // Wait for upstream to finish draining and record usage.
  await sleep(180);
  upstreamStreamMode = false;
  upstreamDelayMs = 0;

  const gu = store.getGrantUsage(g.body.grant.id);
  assert.equal(gu.tokensIn + gu.tokensOut, 500, 'tokens were still counted on the grant despite client hangup');
  await api(cookie, 'DELETE', `/api/grants/${g.body.grant.id}`);
});

// ---- 6. Instant one-click revoke & expiry clamping ----

test('one-click revoke kills all child keys immediately without needing passphrase; keys never outlive their grant', async () => {
  const cookie = await signIn();
  const g = await api(cookie, 'POST', '/api/grants', {
    name: 'kill-all', credentials: ['alpha'], ttl: '1h', maxKeyTtl: '10m', maxKeys: 5, models: ['gpt-4o-mini'], passphrase: PASS,
  });
  const k1 = await grantReq(g.body.token, 'POST', '/g/keys', { label: 'c1' });
  const k2 = await grantReq(g.body.token, 'POST', '/g/keys', { label: 'c2' });
  assert.equal((await proxyCall(k1.body.proxy.id, k1.body.token)).status, 200);
  assert.equal((await proxyCall(k2.body.proxy.id, k2.body.token)).status, 200);

  // End grace period to prove revoke needs only session, NOT passphrase!
  session.endGrace();
  const rev = await api(cookie, 'POST', `/api/grants/${g.body.grant.id}/revoke`, {});
  assert.equal(rev.status, 200);
  assert.equal(rev.body.revokedKeys, 2);
  assert.equal(rev.body.grant.status, 'revoked');

  // Both child keys AND grant token fail immediately
  assert.equal((await proxyCall(k1.body.proxy.id, k1.body.token)).status, 401);
  assert.equal((await proxyCall(k2.body.proxy.id, k2.body.token)).status, 401);
  assert.equal((await grantReq(g.body.token, 'POST', '/g/keys')).status, 401);
  assert.equal((await grantReq(g.body.token, 'GET', '/g/status')).status, 401);
  // Human cannot renew a key under a revoked grant
  assert.equal((await api(cookie, 'POST', `/api/proxies/${k1.body.proxy.id}/renew`, { passphrase: PASS })).status, 400);

  // Expiry clamping + grant_expired once-only notification
  const shortGrant = await api(cookie, 'POST', '/api/grants', {
    name: 'short-lived', credentials: ['alpha'], ttl: '2s', maxKeyTtl: '2s', maxKeys: 5, models: ['gpt-4o-mini'], passphrase: PASS,
  });
  await sleep(600);
  const shortKey = await grantReq(shortGrant.body.token, 'POST', '/g/keys', { ttl: '2s' });
  assert.equal(shortKey.status, 201);
  assert.ok(shortKey.body.proxy.expiresAt <= shortGrant.body.grant.expiresAt, 'child key expiry is clamped to grant expiry');

  await sleep(1600);
  // Grant has now expired -> child key fails immediately & fires grant_expired once
  assert.equal((await proxyCall(shortKey.body.proxy.id, shortKey.body.token)).status, 401);
  assert.equal((await grantReq(shortGrant.body.token, 'GET', '/g/status')).status, 401);
  assert.equal(store.sweepExpiredGrants().length, 0, 'already notified on request path');
  const expEvents = events.listEvents({ limit: 100 }).events.filter((e) => e.type === 'grant_expired' && e.data.grantId === shortGrant.body.grant.id);
  assert.equal(expEvents.length, 1, 'grant_expired logged exactly once');

  await api(cookie, 'DELETE', `/api/grants/${g.body.grant.id}`);
  await api(cookie, 'DELETE', `/api/grants/${shortGrant.body.grant.id}`);
});

// ---- 7. Direct SQLite tampering & signed snapshot rollback attacks ----

test('DB tampering and snapshot rollback attacks on grants, grant_usage, and proxies.grant_id are all caught', async () => {
  const cookie = await signIn();
  const g = await api(cookie, 'POST', '/api/grants', {
    name: 'tamper-target', credentials: ['alpha'], ttl: '1h', maxKeyTtl: '10m', maxKeys: 5, models: ['gpt-4o-mini'], tokenBudget: 5000, passphrase: PASS,
  });
  const k = await grantReq(g.body.token, 'POST', '/g/keys');
  upstreamTokensIn = 100;
  upstreamTokensOut = 100;
  assert.equal((await proxyCall(k.body.proxy.id, k.body.token)).status, 200);

  const d = new DatabaseSync(dbFile);
  try {
    const origGrant = d.prepare('SELECT * FROM grants WHERE id = ?').get(g.body.grant.id) as Record<string, any>;
    const origUsage = d.prepare('SELECT * FROM grant_usage WHERE grant_id = ?').get(g.body.grant.id) as Record<string, any>;
    const origProxy = d.prepare('SELECT * FROM proxies WHERE id = ?').get(k.body.proxy.id) as Record<string, any>;

    // Attack 1: Strip grant_id from child proxy to escape parent grant
    d.prepare('UPDATE proxies SET grant_id = NULL WHERE id = ?').run(k.body.proxy.id);
    assert.equal((await proxyCall(k.body.proxy.id, k.body.token)).status, 401, 'stripping grant_id breaks proxy HMAC');
    d.prepare('UPDATE proxies SET grant_id = ? WHERE id = ?').run(origProxy.grant_id, k.body.proxy.id);
    assert.equal((await proxyCall(k.body.proxy.id, k.body.token)).status, 200);

    // Attack 2: Raise grant token_budget or max_keys directly in SQLite
    d.prepare('UPDATE grants SET token_budget = 9999999 WHERE id = ?').run(g.body.grant.id);
    assert.equal((await proxyCall(k.body.proxy.id, k.body.token)).status, 401, 'editing grant budget breaks grant HMAC');
    assert.equal((await grantReq(g.body.token, 'POST', '/g/keys')).status, 401);
    d.prepare('UPDATE grants SET token_budget = ? WHERE id = ?').run(origGrant.token_budget, g.body.grant.id);

    // Attack 3: Zero grant_usage tokens directly in SQLite (must fail AND must not launder)
    d.prepare('UPDATE grant_usage SET tokens_in = 0 WHERE grant_id = ?').run(g.body.grant.id);
    assert.equal((await proxyCall(k.body.proxy.id, k.body.token)).status, 403);
    assert.equal((await grantReq(g.body.token, 'POST', '/g/keys')).status, 403);
    // Restore valid row and confirm it works again
    const latestUsage = d.prepare('SELECT * FROM grant_usage WHERE grant_id = ?').get(g.body.grant.id) as Record<string, any>;
    assert.equal(latestUsage.tokens_in, 0, 'recordUsage never laundered tampered row');
    // Put back the real usage from before Attack 3 (400 tokens after 2 calls)
    d.prepare('UPDATE grant_usage SET tokens_in = ?, tokens_out = ?, requests = ?, last_used_at = ?, sig = ? WHERE grant_id = ?')
      .run(origUsage.tokens_in, origUsage.tokens_out, origUsage.requests, origUsage.last_used_at, origUsage.sig, g.body.grant.id);

    // Attack 4: Snapshot rollback! origUsage has 200 tokens, but this process already observed 400 tokens!
    const rolledBack = await proxyCall(k.body.proxy.id, k.body.token);
    assert.equal(rolledBack.status, 403, 'restoring an older validly signed grant_usage row triggers high-water rollback');
    assert.equal(rolledBack.body.error.code, 'usage_rollback');
    assert.equal((await grantReq(g.body.token, 'POST', '/g/keys')).status, 403);

    // Attack 4b: Deleting grant_usage row outright to reset budget/key count -> fails closed (403)!
    const gDelU = await api(cookie, 'POST', '/api/grants', {
      name: 'del-usage', credentials: ['alpha'], ttl: '1h', maxKeyTtl: '10m', maxKeys: 5, models: ['gpt-4o-mini'], tokenBudget: 5000, passphrase: PASS,
    });
    const kDelU = await grantReq(gDelU.body.token, 'POST', '/g/keys');
    d.prepare('DELETE FROM grant_usage WHERE grant_id = ?').run(gDelU.body.grant.id);
    assert.equal((await proxyCall(kDelU.body.proxy.id, kDelU.body.token)).status, 403, 'deleted grant_usage fails closed');
    assert.equal((await grantReq(gDelU.body.token, 'POST', '/g/keys')).status, 403, 'cannot mint when grant_usage deleted');
    await api(cookie, 'DELETE', `/api/grants/${gDelU.body.grant.id}`);

    // Attack 5: Grant row version rollback (restore pre-revoke validly signed grant row)
    const g2 = await api(cookie, 'POST', '/api/grants', {
      name: 'ver-rollback', credentials: ['alpha'], ttl: '1h', maxKeyTtl: '10m', maxKeys: 5, models: ['gpt-4o-mini'], passphrase: PASS,
    });
    const k2 = await grantReq(g2.body.token, 'POST', '/g/keys');
    const preRevoke = d.prepare('SELECT * FROM grants WHERE id = ?').get(g2.body.grant.id) as Record<string, any>;
    await api(cookie, 'POST', `/api/grants/${g2.body.grant.id}/revoke`, {});
    // Put back the older validly signed pre-revoke row
    d.prepare('UPDATE grants SET revoked_at = ?, version = ?, sig = ? WHERE id = ?')
      .run(preRevoke.revoked_at, preRevoke.version, preRevoke.sig, g2.body.grant.id);
    const revived = await grantReq(g2.body.token, 'GET', '/g/status');
    assert.equal(revived.status, 403, 'restoring pre-revoke grant row is caught by grantVersionHigh');
    assert.equal(revived.body.error.code, 'usage_rollback');
    assert.equal((await proxyCall(k2.body.proxy.id, k2.body.token)).status, 403);

    await api(cookie, 'DELETE', `/api/grants/${g.body.grant.id}`);
    await api(cookie, 'DELETE', `/api/grants/${g2.body.grant.id}`);
  } finally {
    d.close();
  }
});

// ---- 8. Survives restart / lock & credential removal ----

test('grants survive lock/restart, fail 503 while locked, and handle credential removal cleanly', async () => {
  const cookie = await signIn();
  store.addCredential({ name: 'temp1', provider: 'custom', apiKey: 'sk-REAL-t1', baseUrl: `http://127.0.0.1:${upstreamPort}/v1` });
  store.addCredential({ name: 'temp2', provider: 'custom', apiKey: 'sk-REAL-t2', baseUrl: `http://127.0.0.1:${upstreamPort}/v1` });

  const g = await api(cookie, 'POST', '/api/grants', {
    name: 'restart-grant', credentials: ['temp1', 'temp2'], ttl: '1h', maxKeyTtl: '10m', maxKeys: 10, models: ['gpt-4o-mini'], passphrase: PASS,
  });
  const k = await grantReq(g.body.token, 'POST', '/g/keys', { credential: 'temp2' });
  assert.equal(k.status, 201);

  // Simulate restart: lock vault in memory and close/reopen DB handle
  vault.lockVault();
  store.closeStore();
  assert.equal((await grantReq(g.body.token, 'GET', '/g/status')).status, 503);
  assert.equal((await grantReq(g.body.token, 'POST', '/g/keys', { credential: 'temp2' })).status, 503);
  assert.equal((await proxyCall(k.body.proxy.id, k.body.token)).status, 503);

  // Unlock again -> grant and its existing child key resume seamlessly
  await session.unlock(PASS);
  assert.equal((await grantReq(g.body.token, 'GET', '/g/status')).status, 200);
  assert.equal((await proxyCall(k.body.proxy.id, k.body.token)).status, 200);

  // Deleting temp1 removes it from grant allowlist while keeping grant signed and temp2 working
  const cookie2 = await signIn();
  assert.equal((await api(cookie2, 'DELETE', '/api/credentials/temp1')).status, 200);
  const afterDel1 = store.getGrant(g.body.grant.id)!;
  assert.equal(afterDel1.status, 'active');
  assert.equal(afterDel1.integrityOk, true);
  assert.deepEqual(afterDel1.credentialNames, ['temp2']);
  assert.equal((await grantReq(g.body.token, 'POST', '/g/keys', { credential: 'temp1' })).status, 403);
  assert.equal((await grantReq(g.body.token, 'POST', '/g/keys', { credential: 'temp2' })).status, 201);

  // Deleting the last credential revokes the grant cleanly
  assert.equal((await api(cookie2, 'DELETE', '/api/credentials/temp2')).status, 200);
  const afterDel2 = store.getGrant(g.body.grant.id)!;
  assert.equal(afterDel2.status, 'revoked');
  assert.equal(afterDel2.integrityOk, true);
  assert.equal((await grantReq(g.body.token, 'GET', '/g/status')).status, 401);

  await api(cookie2, 'DELETE', `/api/grants/${g.body.grant.id}`);
});

// ---- 9. CLI end-to-end with WICKEY_GRANT ----

test('CLI: issue --grant, grant status, renew --grant, expire --grant, list shows via grant <name>', async () => {
  const cookie = await signIn();
  const g = await api(cookie, 'POST', '/api/grants', {
    name: 'cli-agent', credentials: ['alpha'], ttl: '1h', maxKeyTtl: '10m', maxKeys: 5, models: ['gpt-4o-mini'], tokenBudget: 50000, rpm: 30, passphrase: PASS,
  });
  assert.equal(g.status, 201);
  const env = { WICKEY_GRANT: g.body.token };

  // Issue without passphrase or terminal using WICKEY_GRANT
  const issued = await runCli(['issue', '--grant', '--ttl', '5m', '--name', 'subtask-1', '--json'], env);
  assert.equal(issued.code, 0, issued.stderr);
  const key = JSON.parse(issued.stdout);
  assert.ok(key.apiKey.startsWith('sk-wick-'));
  assert.equal((await proxyCall(key.id, key.apiKey)).status, 200);

  // grant status works with WICKEY_GRANT
  const st = await runCli(['grant', 'status', '--json'], env);
  assert.equal(st.code, 0, st.stderr);
  const stJson = JSON.parse(st.stdout);
  assert.equal(stJson.grant.name, 'cli-agent');
  assert.equal(stJson.remainingKeys, 4);

  // list shows "via grant cli-agent" and grant list shows the grant
  const listOut = await runCli(['list']);
  assert.equal(listOut.code, 0, listOut.stderr);
  assert.match(listOut.stdout, /via grant cli-agent/);
  const gList = await runCli(['grant', 'list']);
  assert.equal(gList.code, 0, gList.stderr);
  assert.match(gList.stdout, /cli-agent/);
  assert.ok(!gList.stdout.includes(g.body.token), 'grant list never prints raw token');

  // expire --grant and renew --grant work cleanly
  assert.equal((await runCli(['expire', '--grant', key.id], env)).code, 0);
  assert.equal((await proxyCall(key.id, key.apiKey)).status, 401);
  assert.equal((await runCli(['renew', '--grant', key.id, '--ttl', '3m'], env)).code, 0);
  assert.equal((await proxyCall(key.id, key.apiKey)).status, 200);

  await api(cookie, 'DELETE', `/api/grants/${g.body.grant.id}`);
});

// ---- 10. Model & RPM limit hits emit grant_limit_hit notifications (coalesced) & resignAllRows covers grants ----

test('model and RPM refusals on grant keys fire coalesced grant_limit_hit notifications; resignAllRows preserves grants', async () => {
  const cookie = await signIn();
  sentNotifications.length = 0;
  notify.resetNotifyState();
  notify.setCoalesceWindow(60_000);

  const g = await api(cookie, 'POST', '/api/grants', {
    name: 'limit-notify', credentials: ['alpha'], ttl: '1h', maxKeyTtl: '10m', maxKeys: 5, models: ['gpt-4o-mini'], rpm: 1, passphrase: PASS,
  });
  const k = await grantReq(g.body.token, 'POST', '/g/keys');
  // Hit disallowed model 3 times -> all 3 refused 403, logged, notification coalesced to 1 immediate alert!
  for (let i = 0; i < 3; i++) {
    assert.equal((await proxyCall(k.body.proxy.id, k.body.token, 'gpt-4o')).status, 403);
  }
  // Hit RPM limit (1 ok, 2nd 429)
  assert.equal((await proxyCall(k.body.proxy.id, k.body.token, 'gpt-4o-mini')).status, 200);
  assert.equal((await proxyCall(k.body.proxy.id, k.body.token, 'gpt-4o-mini')).status, 429);

  const limitEvents = events.listEvents({ limit: 100 }).events.filter((e) => e.type === 'grant_limit_hit' && e.data.grantId === g.body.grant.id);
  assert.equal(limitEvents.length, 4, '3 model refusals + 1 RPM refusal all logged');
  const limitNotifs = sentNotifications.filter((n) => n.body.includes('limit-notify') && n.body.includes('hit a limit'));
  assert.equal(limitNotifs.length, 1, 'burst of limit hits coalesced into 1 immediate notification');

  // Verify resignAllRows re-signs grants and grant_usage cleanly
  store.resignAllRows();
  assert.equal((await grantReq(g.body.token, 'GET', '/g/status')).status, 200);

  await api(cookie, 'DELETE', `/api/grants/${g.body.grant.id}`);
});

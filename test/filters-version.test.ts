import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { after, before, test } from 'node:test';

const home = fs.mkdtempSync(path.join(os.tmpdir(), 'wickey-filters-'));
process.env.WICKEY_HOME = home;
process.env.WICKEY_SCRYPT_N = '1024';
process.env.WICKEY_GRACE = '300';
const PASS = 'correct horse battery staple';

const { createProxyServer } = await import('../src/proxy.ts');
const store = await import('../src/store.ts');
const session = await import('../src/session.ts');
const events = await import('../src/events.ts');

session.setUp(PASS);

let server: http.Server;
let port = 0;
let cookie = '';
const script = fileURLToPath(new URL('../bin/wickey.js', import.meta.url));
const pkgVersion = (JSON.parse(fs.readFileSync(new URL('../package.json', import.meta.url), 'utf8')) as { version: string }).version;

function req(method: string, p: string, body?: unknown, extra: Record<string, string> = {}): Promise<{ status: number; body: any; headers: http.IncomingHttpHeaders }> {
  return new Promise((resolve, reject) => {
    const payload = body === undefined ? undefined : JSON.stringify(body);
    const headers: Record<string, string> = {
      host: `127.0.0.1:${port}`,
      'x-wickey': '1',
      ...(cookie ? { cookie } : {}),
      ...(payload ? { 'content-type': 'application/json' } : {}),
      ...extra,
    };
    const r = http.request({ host: '127.0.0.1', port, method, path: p, headers }, (res) => {
      let text = '';
      res.on('data', (c) => (text += c));
      res.on('end', () => {
        let parsed: any = text;
        try { parsed = JSON.parse(text); } catch { /* plain text */ }
        resolve({ status: res.statusCode!, body: parsed, headers: res.headers });
      });
    });
    r.on('error', reject);
    r.end(payload);
  });
}

function runCli(args: string[]): Promise<{ code: number; stdout: string; stderr: string }> {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [script, ...args], {
      detached: true,
      stdio: ['ignore', 'pipe', 'pipe'],
      env: { ...process.env, WICKEY_HOME: home, WICKEY_NOTIFY: '0', WICKEY_KEYCHAIN: '0' },
    });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (c) => (stdout += c));
    child.stderr.on('data', (c) => (stderr += c));
    child.on('close', (code) => resolve({ code: code ?? 1, stdout, stderr }));
  });
}

const DAY = 24 * 60 * 60 * 1000;
const now = Date.now();
let pLassoId = '';
let pGrantChildId = '';

before(async () => {
  server = createProxyServer();
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', () => r()));
  port = (server.address() as net.AddressInfo).port;

  const sign = await req('POST', '/api/signin', { passphrase: PASS });
  assert.equal(sign.status, 200);
  cookie = String(sign.headers['set-cookie']?.[0] ?? '').split(';')[0];

  store.addCredential({ name: 'work', provider: 'custom', apiKey: 'sk-REAL-key', baseUrl: 'http://127.0.0.1:9/v1' });
  const p1 = store.issueProxy({ credential: 'work', ttlSeconds: 3600, label: 'lasso' });
  pLassoId = p1.proxy.id;

  const g = store.createGrant({
    name: 'nightly_runner', credentials: ['work'], ttlSeconds: 3600, maxKeyTtlSeconds: 600, maxKeys: 5, models: ['gpt-4o-mini'],
  });
  const minted = store.mintFromGrant(g.token, { label: 'subtask-alpha' });
  assert.equal(minted.ok, true);
  pGrantChildId = minted.issued.proxy.id;

  // Seed requests across 3 distinct dates
  store.logRequest({ proxyId: pLassoId, at: now - 10 * DAY, model: 'openai/gpt-oss-20b', status: 200, tokensIn: 500, tokensOut: 100, durationMs: 400 });
  store.logRequest({ proxyId: pLassoId, at: now - 3 * DAY, model: 'openai/gpt-oss-20b', status: 429, durationMs: 50, refusedReason: 'rate_limit_exceeded' });
  store.logRequest({ proxyId: pGrantChildId, at: now - 60_000, model: 'gpt-4o-mini', status: 200, tokensIn: 200, tokensOut: 80, durationMs: 220 });

  // Seed distinct security events
  events.appendEvent('credential_added', { name: 'Claude', via: 'dashboard' });
  events.appendEvent('grant_created', { grantId: g.grant.id, name: 'nightly_runner', via: 'cli' });
});

after(() => {
  store.closeStore();
  server.close();
  fs.rmSync(home, { recursive: true, force: true });
});

// ---- 1. CLI --version / -v / version ----

test('CLI prints package version for --version, -v, and version', async () => {
  for (const args of [['--version'], ['-v'], ['version']]) {
    const r = await runCli(args);
    assert.equal(r.code, 0, r.stderr);
    assert.equal(r.stdout.trim(), `wickey ${pkgVersion}`);
  }
});

// ---- 2. Activity (/api/requests) date range + search ----

test('GET /api/requests filters by from/to date bounds and search query (model, proxy, grant, status, wildcard-safe)', async () => {
  // Date range: last 5 days excludes the 10-day-old row
  const recent = await req('GET', `/api/requests?from=${now - 5 * DAY}&to=${now}`);
  assert.equal(recent.status, 200);
  assert.equal(recent.body.requests.length, 2);

  // Narrow date window around the 10-day-old row
  const oldOnly = await req('GET', `/api/requests?from=${now - 11 * DAY}&to=${now - 9 * DAY}`);
  assert.equal(oldOnly.status, 200);
  assert.equal(oldOnly.body.requests.length, 1);
  assert.equal(oldOnly.body.requests[0].model, 'openai/gpt-oss-20b');

  // Search by model (case-insensitive)
  const byModel = await req('GET', '/api/requests?q=GPT-OSS');
  assert.equal(byModel.status, 200);
  assert.equal(byModel.body.requests.length, 2);

  // Search by grant name
  const byGrant = await req('GET', '/api/requests?q=nightly_runner');
  assert.equal(byGrant.status, 200);
  assert.equal(byGrant.body.requests.length, 1);
  assert.equal(byGrant.body.requests[0].proxyId, pGrantChildId);

  // Search by status code or refused reason
  const by429 = await req('GET', '/api/requests?q=429');
  assert.equal(by429.status, 200);
  assert.equal(by429.body.requests.length, 1);
  assert.equal(by429.body.requests[0].refusedReason, 'rate_limit_exceeded');

  // SQL LIKE wildcards `%` and `_` are escaped literally (must NOT match everything!)
  const pct = await req('GET', '/api/requests?q=%25');
  assert.equal(pct.status, 200);
  assert.equal(pct.body.requests.length, 0);
  const underscore = await req('GET', '/api/requests?q=nightly_runner');
  assert.equal(underscore.body.requests.length, 1);
  const fakeUnderscore = await req('GET', '/api/requests?q=nightlyXrunner');
  assert.equal(fakeUnderscore.body.requests.length, 0);

  // Validation errors
  assert.equal((await req('GET', `/api/requests?from=${now}&to=${now - 1000}`)).status, 400);
  assert.equal((await req('GET', '/api/requests?from=notanumber')).status, 400);
  assert.equal((await req('GET', `/api/requests?q=${'a'.repeat(121)}`)).status, 400);
});

// ---- 3. Events (/api/events) date range + search ----

test('GET /api/events filters by date bounds and search query while preserving whole-log summary and unseen counts', async () => {
  const all = await req('GET', '/api/events?limit=50');
  assert.equal(all.status, 200);
  assert.ok(all.body.events.length >= 3);

  // Search by description / credential name
  const claude = await req('GET', '/api/events?q=Claude');
  assert.equal(claude.status, 200);
  assert.equal(claude.body.events.length, 1);
  assert.equal(claude.body.events[0].type, 'credential_added');
  // Unseen count and summary still reflect the WHOLE log, not just the filtered slice
  assert.equal(claude.body.summary.entries, all.body.summary.entries);
  assert.deepEqual(claude.body.unseen, all.body.unseen);

  // Search by source label ("Command line")
  const cliEvents = await req('GET', '/api/events?q=command%20line');
  assert.equal(cliEvents.status, 200);
  assert.ok(cliEvents.body.events.some((e: any) => e.type === 'grant_created'));

  // Date filter: future window returns 0 events cleanly
  const future = await req('GET', `/api/events?from=${now + DAY}`);
  assert.equal(future.status, 200);
  assert.equal(future.body.events.length, 0);
  assert.equal(future.body.summary.ok, true);

  // Date filter: window covering now includes our events
  const today = await req('GET', `/api/events?from=${now - DAY}&to=${now + DAY}`);
  assert.equal(today.status, 200);
  assert.equal(today.body.events.length, all.body.events.length);

  // Validation errors
  assert.equal((await req('GET', `/api/events?from=${now}&to=${now - 1000}`)).status, 400);
  assert.equal((await req('GET', `/api/events?q=${'x'.repeat(121)}`)).status, 400);
});

// ---- 4. localFetch (node:http loopback client) ----

test('localFetch rejects cleanly on closed ports, mid-connect drops, and timeouts without throwing uncaught errors', async () => {
  const { localFetch } = await import('../src/localhttp.ts');
  // Normal JSON + header read
  const ok = await localFetch(`http://127.0.0.1:${port}/health`, { timeoutMs: 1500 });
  assert.equal(ok.ok, true);
  assert.equal((await ok.json()).ok, true);

  // Server that immediately destroys sockets on connection (simulates service shutdown mid-probe)
  const dropper = net.createServer((sock) => sock.destroy());
  await new Promise<void>((r) => dropper.listen(0, '127.0.0.1', () => r()));
  const dropPort = (dropper.address() as net.AddressInfo).port;
  try {
    await Promise.all(
      Array.from({ length: 10 }, () =>
        assert.rejects(() => localFetch(`http://127.0.0.1:${dropPort}/health`, { timeoutMs: 1000 })),
      ),
    );
  } finally {
    dropper.close();
  }

  // Server that never answers (tests timeoutMs)
  const stall = net.createServer(() => {});
  await new Promise<void>((r) => stall.listen(0, '127.0.0.1', () => r()));
  const stallPort = (stall.address() as net.AddressInfo).port;
  try {
    await assert.rejects(() => localFetch(`http://127.0.0.1:${stallPort}/health`, { timeoutMs: 80 }), /timed out/i);
  } finally {
    stall.close();
  }
});

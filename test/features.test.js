'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFile } = require('node:child_process');
const express = require('express');
const { botquest, redisStore, turnstile, webhook, fileHistory, audit } = require('../src');

const secret = 'the-same-secret-everywhere';
const wait = (ms) => new Promise((ok) => setTimeout(ok, ms));

async function start(t, options, setup = () => {}) {
  const app = express();
  app.set('trust proxy', true);
  const guard = botquest({ mode: 'protect', delayMs: 0, onError: () => {}, ...options });
  app.use(guard);
  setup(app, guard);
  app.get('/page', (req, res) => res.send('real page'));
  app.get('/api/orders/:id', (req, res) => res.json({ private: true }));
  app.post('/login', express.json(), (req, res) => res.status(req.body.p === 'right' ? 200 : 401).json({ tried: true }));
  const server = await new Promise((ok) => { const s = app.listen(0, '127.0.0.1', () => ok(s)); });
  t.after(() => { server.closeAllConnections(); server.close(); });
  const get = (url, { ip = '192.0.2.1', ua = 'person', ...headers } = {}, init = {}) =>
    fetch(`http://127.0.0.1:${server.address().port}${url}`, { redirect: 'manual', ...init, headers: { 'x-forwarded-for': ip, 'user-agent': ua, ...headers } });
  const login = async (p, who) => (await get('/login', { 'content-type': 'application/json', ...who }, { method: 'POST', body: JSON.stringify({ p }) })).status;
  return { get, login, guard };
}

// ---- limits shared by several servers ----

function memoryStore() {
  const values = new Map();
  const count = (k) => values.get(k) || 0;
  return {
    get: async (k) => values.get(k) ?? null,
    set: async (k, v) => { values.set(k, String(v)); },
    add: async (k, m, limit) => {
      const set = values.get(k) || new Set();
      values.set(k, set);
      if (!set.has(m) && set.size >= limit) return 0;
      set.add(m);
      return 1;
    },
    take: async (k, limit) => (count(k) >= limit ? 0 : (values.set(k, count(k) + 1), 1)),
    giveBack: async (k) => { values.set(k, Math.max(0, count(k) - 1)); },
    keys: () => [...values.keys()].join(),
  };
}

async function sharedLimits(t, makeStore) {
  const options = { secret, loginPaths: ['/login'], idLimits: { '/api/orders/:id': { visitor: 5, total: 12 } } };
  const servers = [];
  for (let i = 0; i < 4; i++) {
    servers.push(await start(t, { ...options, store: await makeStore() }, (app, g) => {
      app.post('/account', express.json(), g.login((q) => q.body.email), (q, r) => r.status(q.body.p === 'right' ? 200 : 401).end());
    }));
  }
  const on = (i) => servers[i % 4];

  let slow = 0;
  for (let i = 0; i < 20; i++) if ((await (await on(i).get(`/api/orders/${i}`)).text()).includes('private')) slow += 1;
  assert.equal(slow, 5, 'one visitor on four servers');

  // In a burst the visitor may be caught before the first replies are sent, so fewer is fine.
  const burst = await Promise.all(Array.from({ length: 40 }, async (_, i) => (await on(i).get(`/api/orders/${50 + i}`, { ip: '192.0.2.77' })).text()));
  assert.ok(burst.filter((b) => b.includes('private')).length <= 5, 'all at once');

  let everyone = 0;
  for (let i = 0; i < 40; i++) {
    const res = await on(i).get(`/api/orders/${100 + i}`, { ip: `198.18.1.${i}` });
    if ((await res.text()).includes('private')) everyone += 1;
  }
  assert.equal(everyone, 2, 'the route total of 12 counts the 10 before');

  const bot = { ip: '198.51.100.7' };
  const tries = await Promise.all(Array.from({ length: 40 }, (_, i) => on(i).login('wrong', bot)));
  assert.equal(tries.filter((s) => s === 401).length, 5, 'password guesses on four servers');

  const person = { ip: '198.51.100.8' };
  for (let i = 0; i < 20; i++) assert.equal(await on(i).login('right', person), 200, 'successful logins cost nothing');

  const account = async (i, p, ip) => (await on(i).get('/account', { ip, 'content-type': 'application/json' }, { method: 'POST', body: JSON.stringify({ email: 'ada', p }) })).status;
  assert.equal(await account(0, 'right', '203.0.113.50'), 200);
  await wait(30);
  const guesses = [];
  for (let i = 0; i < 20; i++) guesses.push(await account(i, `g${i}`, `198.18.2.${i}`));
  assert.equal(guesses.filter((s) => s === 401).length, 5, 'one account, new IP every time');
  assert.equal(await account(3, 'right', '203.0.113.50'), 200, 'the owner gets in on a server that never saw them');
}

test('four servers share one set of limits', async (t) => {
  const store = memoryStore();
  await sharedLimits(t, () => store);
  assert.ok(!/198\.|203\.|ada|orders/.test(store.keys()), 'no IPs, accounts or paths in the store');
});

for (const kind of ['redis', 'ioredis']) {
  test(`four servers share limits through a real ${kind} client`, { skip: !process.env.REDIS_URL }, async (t) => {
    const prefix = `test:${kind}:${Date.now()}:`;
    const clients = [];
    t.after(() => clients.forEach((c) => (c.destroy ? c.destroy() : c.disconnect())));
    await sharedLimits(t, async () => {
      let client;
      if (kind === 'redis') {
        client = require('redis').createClient({ url: process.env.REDIS_URL });
        await client.connect();
      } else {
        client = new (require('ioredis'))(process.env.REDIS_URL);
      }
      clients.push(client);
      return redisStore(client, { prefix });
    });
    const raw = clients[0];
    const keys = kind === 'redis' ? await raw.sendCommand(['KEYS', `${prefix}*`]) : await raw.keys(`${prefix}*`);
    for (const key of keys) {
      const ttl = kind === 'redis' ? await raw.sendCommand(['TTL', key]) : await raw.ttl(key);
      assert.ok(ttl > 0, `${key} expires`);
    }
  });
}

test('limits still hold on each server when the store is down', async (t) => {
  const down = async () => { throw new Error('down'); };
  const { get, login } = await start(t, {
    secret, store: { get: down, set: down, add: down, take: down, giveBack: down },
    loginPaths: ['/login'], idLimits: { '/api/orders/:id': 5 },
  });
  const tries = [];
  for (let i = 0; i < 20; i++) tries.push(await login('wrong'));
  assert.equal(tries.filter((s) => s === 401).length, 5);
  let real = 0;
  for (let i = 0; i < 20; i++) if ((await (await get(`/api/orders/${i}`, { ip: '192.0.2.9' })).text()).includes('private')) real += 1;
  assert.equal(real, 5);
});

// ---- human check ----

const human = () => turnstile({
  siteKey: '0x-site', secretKey: 'private-key',
  fetch: async (url, { body }) => {
    assert.equal(url, 'https://challenges.cloudflare.com/turnstile/v0/siteverify');
    assert.equal(body.get('secret'), 'private-key');
    if (body.get('response') === 'broken') throw new Error('Cloudflare is down');
    return { json: async () => ({ success: body.get('response') === 'person' }) };
  },
});
const solve = (get, token, to, who = {}) => get('/__botquest/check', { 'content-type': 'application/x-www-form-urlencoded', ...who }, {
  method: 'POST', body: new URLSearchParams({ 'cf-turnstile-response': token, to }),
});
const makeSuspicious = async (get, who) => { for (let i = 0; i < 8; i++) await get('/page?q=<script>', who); };

test('suspicious people can prove they are human and continue', async (t) => {
  const { get } = await start(t, { challenge: human(), suspiciousLimit: 5 });
  await makeSuspicious(get);
  const asked = await get('/page?x="><b>', { accept: 'text/html' });
  const html = await asked.text();
  assert.equal(asked.status, 429);
  assert.match(html, /cf-turnstile/);
  assert.ok(!html.includes('"><b>') && !html.includes('private-key'));
  assert.match(asked.headers.get('content-security-policy'), /script-src https:\/\/challenges\.cloudflare\.com;/);
  assert.deepEqual(await (await get('/page')).json(), { error: 'check_required', check: '/__botquest/check' });

  for (const token of ['robot', '', 'broken']) {
    const no = await solve(get, token, '/page');
    assert.equal(no.status, 403);
    assert.equal(no.headers.get('set-cookie'), null);
  }
  const yes = await solve(get, 'person', '/page');
  assert.equal(yes.status, 303);
  assert.equal(yes.headers.get('location'), '/page');
  assert.match(yes.headers.get('set-cookie'), /HttpOnly; SameSite=Lax/);
  const cookie = yes.headers.get('set-cookie').split(';')[0];
  assert.equal(await (await get('/page', { cookie })).text(), 'real page');

  const thief = { ip: '198.51.100.3' };
  await makeSuspicious(get, thief);
  assert.equal((await get('/page', { ...thief, cookie })).status, 429, 'the cookie is useless elsewhere');
  assert.equal((await get('/page', { cookie: cookie.replace(/=\d+/, '=9999999999999') })).status, 429, 'and cannot be extended');
});

test('the check never sends people to another site and ignores huge forms', async (t) => {
  const { get } = await start(t, { challenge: human() });
  for (const to of ['https://evil.example', '//evil.example', '/\\evil.example', 'javascript:alert(1)', '/a\r\nx: y']) {
    assert.equal((await solve(get, 'person', to)).headers.get('location'), '/', to);
  }
  assert.equal((await solve(get, 'person', `/${'a'.repeat(50_000)}`)).status, 403);
});

test('a human pass does not lift traps, id limits or login limits', async (t) => {
  const { get, login } = await start(t, { challenge: human(), loginPaths: ['/login'], idLimits: { '/api/orders/:id': 5 }, busyLimit: 60 });
  const cookie = (await solve(get, 'person', '/')).headers.get('set-cookie').split(';')[0];
  const tries = [];
  for (let i = 0; i < 10; i++) tries.push(await login('wrong', { cookie }));
  assert.equal(tries.filter((s) => s === 401).length, 5);
  let real = 0;
  for (let i = 0; i < 20; i++) if ((await (await get(`/api/orders/${i}`, { cookie })).text()).includes('private')) real += 1;
  assert.equal(real, 5);
  const other = { ip: '198.51.100.4' };
  const pass = (await solve(get, 'person', '/', other)).headers.get('set-cookie').split(';')[0];
  let served = 0;
  for (let i = 0; i < 100; i++) if ((await get('/page', { ...other, cookie: pass })).status === 200) served += 1;
  assert.ok(served <= 60, 'a paid human cannot unlock unlimited speed');
});

test('log mode never shows the human check', async (t) => {
  const { get } = await start(t, { mode: 'log', challenge: human(), suspiciousLimit: 2 });
  await makeSuspicious(get);
  assert.equal((await get('/page', { accept: 'text/html' })).status, 200);
  assert.equal((await get('/__botquest/check')).status, 404);
});

// ---- password spraying ----

test('many failed logins across accounts and IPs turn the human check on for logins', async (t) => {
  const events = [];
  const { get, login, guard } = await start(t, { challenge: human(), loginPaths: ['/login'], sprayLimit: 20, onEvent: (e) => events.push(e) });
  let tried = 0;
  for (let i = 0; i < 100; i++) if (await login('Winter2026', { ip: `198.18.0.${i}` }) === 401) tried += 1;
  assert.equal(tried, 21);
  assert.deepEqual(events, [{ type: 'spray', mode: 'protect' }]);
  assert.equal(guard.stats().underAttack, true);
  assert.equal((await get('/page')).status, 200, 'other pages are not affected');
  assert.equal(await login('right', { ip: '203.0.113.9' }), 429);
  const cookie = (await solve(get, 'person', '/login', { ip: '203.0.113.9' })).headers.get('set-cookie').split(';')[0];
  assert.equal(await login('right', { ip: '203.0.113.9', cookie }), 200);
});

test('without a human check, spraying raises an alarm but logins keep working', async (t) => {
  const { login, guard } = await start(t, { loginPaths: ['/login'], sprayLimit: 5 });
  for (let i = 0; i < 10; i++) assert.equal(await login('x', { ip: `198.18.0.${i}` }), 401);
  assert.equal(guard.stats().underAttack, true);
  assert.equal(await login('right', { ip: '203.0.113.9' }), 200);
});

// ---- alerts and history ----

test('alerts send the first event at once and sum up the rest', async (t) => {
  const sent = [];
  const { get } = await start(t, { mode: 'log', alerts: async (text) => { sent.push(text); }, alertMinutes: 0.005 });
  for (let i = 0; i < 20; i++) await get('/.env', { ip: `198.18.0.${i}` });
  await wait(700);
  assert.equal(sent[0], 'BotQuest (log mode, nothing blocked): Caught a bot: trap /.env, IP 198.18.0.0');
  assert.ok(sent.length >= 2 && sent.length <= 4, String(sent.length));
  assert.match(sent[1], /Caught \d+ bots: trap \d+/);
});

test('a failing alert does not affect visitors', async (t) => {
  const errors = [];
  const { get } = await start(t, { alerts: () => { throw new Error('no network'); }, onError: (e) => errors.push(e.message) });
  assert.equal((await get('/.env')).status, 200);
  await wait(20);
  assert.deepEqual(errors, ['no network']);
});

test('webhook formats for Slack and Discord and refuses plain http', async () => {
  const calls = [];
  const send = async (url, init) => { calls.push(JSON.parse(init.body)); return { ok: true }; };
  await webhook('https://hooks.slack.com/services/x', { fetch: send })('hi');
  await webhook('https://discord.com/api/webhooks/x', { fetch: send })('hi');
  assert.deepEqual(calls, [{ text: 'hi' }, { content: 'hi', allowed_mentions: { parse: [] } }]);
  assert.throws(() => webhook('http://hooks.slack.com/x'));
  await assert.rejects(webhook('https://a.example', { fetch: async () => ({ ok: false, status: 500 }) })('x'));
});

test('only the owner can read the history file', async (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'botquest-'));
  t.after(() => fs.rmSync(dir, { recursive: true }));
  const file = path.join(dir, 'data', 'report.json');
  const { get, guard } = await start(t, { secret, history: fileHistory(file) });
  await get('/.env');
  await guard.flush();
  assert.equal(fs.statSync(file).mode & 0o777, 0o600);
});

test('history survives a restart, and old IPs are removed', async (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'botquest-'));
  t.after(() => fs.rmSync(dir, { recursive: true }));
  const file = path.join(dir, 'data', 'report.json');
  const one = await start(t, { secret, history: fileHistory(file) });
  await one.get('/.env');
  await one.guard.flush();

  const two = await start(t, { secret, history: fileHistory(file) });
  assert.equal(two.guard.stats().trapHits, 1);
  assert.equal(two.guard.stats().days[0].trapHits, 1);
  assert.equal(two.guard.stats().scoreboard[0].ip, '192.0.2.1');

  const saved = JSON.parse(fs.readFileSync(file, 'utf8'));
  saved.bots[0][1].last -= 8 * 86_400_000;
  saved.bots.push(['old', { last: Date.now() - 40 * 86_400_000, level: 9, ip: '192.0.2.2' }]);
  saved.days.push(['2020-01-01', { requests: 5 }]);
  fs.writeFileSync(file, JSON.stringify(saved));
  const three = await start(t, { secret, history: fileHistory(file) });
  const { scoreboard, days } = three.guard.stats();
  assert.equal(scoreboard.length, 1);
  assert.equal(scoreboard[0].ip, undefined);
  assert.equal(days.length, 1);

  fs.writeFileSync(file, '{broken');
  const errors = [];
  const four = await start(t, { history: fileHistory(file), onError: (e) => errors.push(e) });
  assert.equal((await four.get('/page')).status, 200);
  assert.equal(errors.length, 1);
});

// ---- route audit ----

const expected = (result) => result.findings.map((f) => `${f.level} ${f.method} ${f.path}`).sort();
const wanted = [
  'high DELETE /api/users/:id', 'high GET /api/late/:id', 'high GET /early/:id', 'high GET /products/:id', 'high GET /shops/:shop/staff',
  'medium GET /api/invoices/:id', 'medium GET /early/:id', 'medium POST /signin', 'medium POST /signin',
  'review - /other', 'review GET /admin',
];

test('audit finds risky routes in an Express 4 app', () => {
  assert.deepEqual(expected(audit(require('./fixtures/make-app')(require('express4')))), wanted);
});

const cli = (...args) => new Promise((ok) => {
  execFile(process.execPath, [path.join(__dirname, '../bin/botquest.js'), ...args], (err, stdout, stderr) => ok({ code: err ? err.code : 0, stdout, stderr }));
});

test('the audit command works on an Express 5 app and fails CI on high findings', async () => {
  const app = path.join(__dirname, 'fixtures/app5.js');
  const all = await cli('audit', app, '--json');
  assert.equal(all.code, 1, all.stderr);
  assert.deepEqual(expected(JSON.parse(all.stdout)), wanted);
  const open = ['/products/:id', '/early/:x', '/api/users/:id', '/api/late/:id', '/shops/:shop/staff'].flatMap((p) => ['--public', p]);
  const reviewed = await cli('audit', app, ...open);
  assert.equal(reviewed.code, 0);
  assert.match(reviewed.stdout, /0 high/);
  assert.equal((await cli('audit', path.join(__dirname, 'fixtures/make-app.js'))).code, 2);
  assert.equal((await cli()).code, 2);
});

test('audit says so when BotQuest is not used at all', () => {
  const app = express();
  app.get('/x', (req, res) => res.end());
  assert.match(audit(app).findings[0].problem, /was not found/);
});

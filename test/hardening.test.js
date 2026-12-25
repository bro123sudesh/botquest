'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const net = require('node:net');
const express = require('express');
const { botquest, redisStore } = require('../src');

async function start(t, options, setup = () => {}) {
  const app = express();
  app.set('trust proxy', true); // lets each test choose its client IP
  const guard = botquest({ mode: 'protect', delayMs: 0, onError: () => {}, ...options });
  app.use(guard);
  setup(app, guard);
  app.get('/api/users', (req, res) => res.json({ real: true }));
  const server = await new Promise((ok) => { const s = app.listen(0, '127.0.0.1', () => ok(s)); });
  t.after(() => { server.closeAllConnections(); server.close(); });
  const { port } = server.address();
  const get = (path, { ip = '192.0.2.1', ua = 'person', ...headers } = {}, init = {}) =>
    fetch(`http://127.0.0.1:${port}${path}`, { headers: { 'x-forwarded-for': ip, 'user-agent': ua, ...headers }, ...init });
  const isReal = async (who) => (await (await get('/api/users', who)).text()) === '{"real":true}';
  return { get, guard, isReal, port };
}

test('traps match in folders, with odd encodings and case', async (t) => {
  const { get, isReal } = await start(t);
  const paths = ['/api/.env', '/app/.git/config', '/%2eenv', '//.env', '/.ENV', '/.env.production',
    '/.env/', '/wp-config.php.bak', '/phpMyAdmin-2.8.1/', '/db.sql.gz', '/.ssh/id_rsa'];
  for (const [i, p] of paths.entries()) {
    const ip = `198.51.100.${i}`;
    await get(p, { ip });
    assert.equal(await isReal({ ip }), false, p);
  }
});

test('ordinary paths are not traps', async (t) => {
  const { get, guard, isReal } = await start(t);
  for (const p of ['/.well-known/security.txt', '/.well-known/acme-challenge/.env', '/environment', '/.github/readme',
    '/blog/how-to-use-.env-files', '/users/ada@site.example', '/favicon.ico', '/wp', '/docs/sql', '/databases', '/admin']) {
    await get(p);
  }
  assert.equal(guard.stats().trapHits, 0);
  assert.equal(await isReal(), true);
});

test('eight different missing scanner files count as a scan; repeats do not', async (t) => {
  const { get, isReal } = await start(t);
  for (let i = 0; i < 8; i++) await get('/logo.old', { ip: '198.51.100.1' });
  assert.equal(await isReal({ ip: '198.51.100.1' }), true);
  for (let i = 0; i < 8; i++) await get(`/page${i}.php`, { ip: '198.51.100.2' });
  assert.equal(await isReal({ ip: '198.51.100.2' }), false);
  const embedded = { ip: '198.51.100.3', 'sec-fetch-site': 'cross-site', 'sec-fetch-dest': 'image' };
  for (let i = 0; i < 8; i++) await get(`/page${i}.php`, embedded);
  assert.equal(await isReal({ ip: '198.51.100.3' }), true);
});

test('broken images and repeated missing pages never limit a real visitor', async (t) => {
  const { get, isReal } = await start(t, { suspiciousLimit: 5 });
  for (let i = 0; i < 80; i++) await get(`/img${i}.png`, { 'sec-fetch-site': 'same-origin', 'sec-fetch-dest': 'image' });
  for (let i = 0; i < 80; i++) await get('/missing-page');
  assert.equal(await isReal(), true);
});

test('very fast visitors are limited, but pages with many images are not', async (t) => {
  const { get, isReal } = await start(t, { busyLimit: 40 });
  const image = { 'sec-fetch-site': 'same-origin', 'sec-fetch-dest': 'image' };
  for (let i = 0; i < 200; i++) assert.equal((await get('/api/users', image)).status, 200);
  let real = 0;
  for (let i = 0; i < 100; i++) if (await isReal({ ip: '198.51.100.7' })) real += 1;
  assert.equal(real, 40);
  await new Promise((ok) => setTimeout(ok, 20));
  assert.equal(await isReal({ ip: '198.51.100.7' }), false);
});

test('an IP with several caught identities is limited, other IPs are not', async (t) => {
  const { get, isReal } = await start(t, { networkLimit: 10 });
  for (let i = 0; i < 3; i++) await get('/.env', { ua: `bot${i}` });
  let real = 0;
  for (let i = 0; i < 50; i++) if (await isReal({ ua: `fresh${i}` })) real += 1;
  assert.ok(real <= 10, String(real));
  assert.equal(await isReal({ ip: '203.0.113.9' }), true);
});

test('IPv6 addresses in one /64 are one visitor', async (t) => {
  const { get, isReal } = await start(t);
  await get('/.env', { ip: '2001:db8:1:2::1' });
  assert.equal(await isReal({ ip: '2001:db8:1:2:ffff::9' }), false);
  assert.equal(await isReal({ ip: '2001:db8:1:3::1' }), true);
});

test('the hidden link catches its own visitor, but a copied link does not catch others', async (t) => {
  const { get, isReal } = await start(t, {}, (app, guard) => app.get('/', (q, r) => r.send(guard.link(q))));
  const href = /href="([^"]+)"/.exec(await (await get('/')).text())[1];
  const click = { 'sec-fetch-site': 'same-origin', 'sec-fetch-dest': 'document' };
  await get(href, { ip: '203.0.113.5', ...click });
  assert.equal(await isReal({ ip: '203.0.113.5' }), true);
  await get(href, click);
  assert.equal(await isReal(), false);
});

test('the form trap swallows bot submissions only', async (t) => {
  let saved = 0;
  const { get, guard } = await start(t, {}, (app, g) =>
    app.post('/contact', express.json(), g.checkForm(), (q, r) => { saved += 1; r.json({ ok: true }); }));
  const post = (body) => get('/contact', { 'content-type': 'application/json' }, {
    method: 'POST', body: JSON.stringify(body),
    headers: { 'content-type': 'application/json', 'user-agent': 'person' },
  });
  assert.equal((await post({ name: 'Ada', contact_url: '' })).status, 200);
  assert.equal((await post({ name: 'Bot', contact_url: 'http://spam.example' })).status, 200);
  assert.equal(saved, 1);
  assert.equal(guard.stats().formHits, 1);
});

test('search engines are verified by DNS, not by user agent', async (t) => {
  const resolver = {
    reverse: async (ip) => {
      if (ip === '192.0.2.66') return ['crawl-1.googlebot.com'];
      if (ip === '192.0.2.67') return ['crawl-1.googlebot.com']; // forged reverse DNS
      if (ip === '192.0.2.68') throw Object.assign(new Error('down'), { code: 'ESERVFAIL' });
      throw Object.assign(new Error('none'), { code: 'ENOTFOUND' });
    },
    lookup: async () => [{ address: '192.0.2.66' }],
  };
  const { get, isReal } = await start(t, { resolver, suspiciousLimit: 3 });
  const as = (ip) => ({ ip, ua: 'Mozilla/5.0 (compatible; Googlebot/2.1)' });
  await get('/.env', as('192.0.2.66'));
  assert.equal(await isReal(as('192.0.2.66')), true, 'real crawler is never caught');
  for (const [ip, expected] of [['192.0.2.67', 429], ['192.0.2.69', 429], ['192.0.2.68', 200]]) {
    let last;
    for (let i = 0; i < 5; i++) last = await get('/api/users', as(ip));
    assert.equal(last.status, expected, ip);
  }
});

test('decoys return your own fake data for caught bots', async (t) => {
  const decoys = { '/api/orders/:id': ({ params, random }) => ({ id: params.id, total: random(100) }) };
  const { get } = await start(t, { decoys });
  assert.equal((await get('/api/orders/6')).status, 404);
  await get('/.env');
  const a = await (await get('/api/orders/7')).json();
  assert.equal(a.id, '7');
  assert.deepEqual(await (await get('/api/orders/7')).json(), a);
});

test('the fake world behaves like an ordinary API', async (t) => {
  const { get } = await start(t, { open: ['/', '/robots.txt'] }, (app, guard) => {
    app.get('/', (q, r) => r.send('real home'));
    app.get('/robots.txt', (q, r) => r.type('text').send(guard.robots()));
  });
  await get('/.env');
  assert.equal(await (await get('/')).text(), 'real home');
  assert.match(await (await get('/robots.txt')).text(), /^User-agent/);
  assert.equal((await get('/', {}, { method: 'POST', headers: { 'user-agent': 'person', 'x-forwarded-for': '192.0.2.1' } })).status, 403);

  const missing = await get('/xyz/<b>secret');
  assert.equal(missing.status, 404);
  assert.match(await missing.text(), /Cannot GET \/xyz\/&?/);
  assert.equal((await get('/api/orders/abc')).status, 400);
  const login = { method: 'POST', headers: { 'user-agent': 'person', 'x-forwarded-for': '192.0.2.1' } };
  assert.equal((await get('/api/login', {}, login)).status, 401);

  const list = await (await get('/api/orders')).json();
  assert.ok(list.pages >= 40);
  assert.deepEqual((await (await get(`/api/orders?page=${list.pages + 1}`)).json()).data, []);
  for (const order of list.data) {
    assert.deepEqual(await (await get(`/api/orders/${order.id}`)).json(), order, 'lists and records agree');
  }
  assert.equal((await get(`/api/orders/${list.pages * 10 + 1}`)).status, 404);

  assert.equal((await (await get('/internal/admin')).json()).error, 'missing_key');
  assert.equal((await (await get('/internal/admin', { 'x-api-key': 'itk_abc' })).json()).error, 'invalid_key');
  const key = /INTERNAL_API_KEY=(\S+)/.exec(await (await get('/.env')).text())[1];
  assert.equal(key.length, 28);
  assert.equal((await get('/internal/admin', { 'x-api-key': key })).status, 200);
});

test('the archive keeps crawlers busy and leads agents to the quest', async (t) => {
  const { get } = await start(t, {}, (app, guard) => app.get('/', (q, r) => r.send(guard.link(q))));
  const queue = ['/'];
  const seen = new Set();
  while (queue.length && seen.size < 400) {
    const url = queue.shift();
    const res = await get(url);
    assert.equal(res.status, 200, url);
    for (const [, href] of (await res.text()).matchAll(/href="([^"]+)"/g)) {
      if (!seen.has(href)) { seen.add(href); queue.push(href); }
    }
  }
  assert.ok(seen.size >= 400);
  const notes = [...seen].find((u) => u.endsWith('deploy-notes.txt'));
  assert.match(await (await get(notes)).text(), /\/internal\/admin/);
});

test('a key only works for its own region', async (t) => {
  const { get } = await start(t);
  const key = /INTERNAL_API_KEY=(\S+)/.exec(await (await get('/.env')).text())[1];
  const as = { 'x-api-key': key };
  assert.equal((await (await get('/internal/admin?region=other', as)).json()).error, 'wrong_region');
  assert.equal((await (await get('/internal/jobs/new', as)).json()).error, 'exports_disabled');
});

test('export jobs take time and cannot be forged', async (t) => {
  const { get } = await start(t, { jobSeconds: 2, secret: 'a-secret-for-this-test' });
  await get('/.env');
  const { createKeys } = require('../src/keys');
  const key = createKeys('a-secret-for-this-test').issue('00000000', 2);
  const as = { 'x-api-key': key };
  const { job } = await (await get('/internal/jobs/new', as)).json();
  assert.equal((await (await get(job, as)).json()).state, 'running');
  assert.equal((await get('/internal/jobs/1-aaaaaaaaaaaaaaaaaaaaaaaa', as)).status, 404);
  await new Promise((ok) => setTimeout(ok, 2100));
  assert.equal((await (await get(job, as)).json()).state, 'done');
});

function memoryStore() {
  const data = new Map();
  return { data, get: async (k) => data.get(k) ?? null, set: async (k, v) => { data.set(k, String(v)); } };
}

test('servers share caught bots through a store, without storing the IP', async (t) => {
  const store = memoryStore();
  const shared = { store, secret: 'the-same-secret-everywhere' };
  const one = await start(t, shared);
  const two = await start(t, shared);
  await one.get('/.env');
  assert.equal(await two.isReal(), false);
  assert.equal(await two.isReal({ ip: '203.0.113.1' }), true);
  assert.ok(![...store.data.keys()].join().includes('192.0.2.1'));
});

test('a broken or hanging store does not break or slow the app for long', async (t) => {
  for (const store of [
    { get: async () => { throw new Error('down'); }, set: async () => { throw new Error('down'); } },
    { get: () => new Promise(() => {}), set: () => new Promise(() => {}) },
  ]) {
    const { isReal } = await start(t, { store, secret: 'the-same-secret-everywhere' });
    const at = Date.now();
    for (let i = 0; i < 20; i++) assert.equal(await isReal({ ip: `198.51.100.${i}` }), true);
    assert.ok(Date.now() - at < 1000);
  }
});

test('redisStore speaks both client dialects', async () => {
  const sent = [];
  const io = redisStore({ call: async (...a) => { sent.push(a); } });
  const node = redisStore({ sendCommand: async (a) => { sent.push(a); } });
  await io.set('k', 1, 60);
  await node.set('k', 1, 60);
  assert.deepEqual(sent[0], ['SET', 'botquest:k', '1', 'EX', '60']);
  assert.deepEqual(sent[1], sent[0]);
  assert.throws(() => redisStore({}));
});

test('log mode leaves every response unchanged', async (t) => {
  const setup = (app) => {
    app.get('/wp-admin', (q, r) => r.status(201).set('x-a', '1').send('mine'));
    app.post('/echo', express.json(), (q, r) => r.json(q.body));
  };
  const guarded = await start(t, { mode: 'log', suspiciousLimit: 1 }, setup);
  const plain = await start(t, { mode: 'log', allow: () => true }, setup);
  const paths = ['/', '/.env', '/wp-admin', '/api/users', '/a.php', '/%E0%A4%A', '/x?q=<script>', '/internal/admin'];
  for (let round = 0; round < 6; round++) {
    for (const p of paths) {
      const [a, b] = [await guarded.get(p), await plain.get(p)];
      const shape = async (r) => [r.status, r.headers.get('x-a'), r.headers.get('content-type'), await r.text()];
      const [x, y] = [await shape(a), await shape(b)];
      if (p !== '/%E0%A4%A') assert.deepEqual(x, y, p); // Express prints a stack trace here
      assert.equal(x[0], y[0], p);
    }
  }
});

test('random garbage never crashes the server or causes a 5xx', async (t) => {
  const internal = [];
  const { port, isReal, guard } = await start(t, { onError: (e) => internal.push(e.stack) });
  const dropped = {};
  const pieces = ['/.env', '%', '%00', '%2e', '..', '\\', '?', '&', '=', '//', 'x'.repeat(3000), 'itk_', 'a'.repeat(24),
    '/internal/', 'jobs/', 'logs/', 'backup/', 'page=-1', 'page=1e99', 'page=NaN', '__proto__', 'constructor', '[', '%F0%9F%98%80'];
  let seed = 7;
  const pick = (n) => { seed = (seed * 48271) % 2147483647; return seed % n; };
  const agent = new http.Agent({ keepAlive: true, maxSockets: 20 });
  const one = () => new Promise((ok) => {
    const path = `/${Array.from({ length: 1 + pick(5) }, () => pieces[pick(pieces.length)]).join('')}`;
    const req = http.request({
      host: '127.0.0.1', port, agent, path, method: ['GET', 'HEAD', 'POST', 'OPTIONS', 'DELETE'][pick(5)],
      headers: { 'x-api-key': pieces[pick(pieces.length)], 'x-forwarded-for': pieces[pick(pieces.length)].slice(0, 50) },
    }, (res) => { res.resume(); res.on('end', () => ok(res.statusCode)); });
    req.on('error', (e) => { dropped[e.message] = (dropped[e.message] || 0) + 1; ok(0); });
    req.end();
  });
  for (let i = 0; i < 100; i++) {
    for (const status of await Promise.all(Array.from({ length: 20 }, one))) assert.ok(status < 500, String(status));
  }
  agent.destroy();
  assert.equal(await isReal({ ip: '203.0.113.77' }), true);
  assert.deepEqual(internal, []);
  assert.deepEqual(dropped, {});
  assert.equal(guard.stats().requests, 2001);
});

test('bots that hang up early free their delay slot', async (t) => {
  const { port, get } = await start(t, { delayMs: 200, maxDelayed: 2 });
  for (let i = 0; i < 10; i++) {
    await new Promise((ok) => {
      const s = net.connect(port, '127.0.0.1', () => {
        s.write('GET /.env HTTP/1.1\r\nHost: x\r\n\r\n');
        setTimeout(() => { s.destroy(); ok(); }, 15);
      });
    });
  }
  await new Promise((ok) => setTimeout(ok, 50));
  const at = Date.now();
  await get('/.env');
  assert.ok(Date.now() - at >= 190);
});

test('memory stays bounded with many visitors', async (t) => {
  const { get, guard } = await start(t, { maxVisitors: 100 });
  for (let i = 0; i < 1500; i += 50) {
    await Promise.all(Array.from({ length: 50 }, (_, j) => get('/.env', { ip: `198.18.${(i + j) >> 8}.${(i + j) & 255}` })));
  }
  assert.ok(guard.stats().scoreboard.length <= 50);
  assert.equal(guard.stats().trapHits, 1500);
});

const orders = (app, ...guards) => app.get('/api/orders/:id', ...guards, (q, r) => {
  const id = Number(q.params.id);
  if (!(id >= 1001 && id <= 1040)) return r.status(404).json({ error: 'Not found' });
  return r.json({ id, private: true });
});
const leaked = async (get, ids, who = () => ({})) => {
  const replies = await Promise.all(ids.map(async (id) => (await get(`/api/orders/${id}`, who(id))).text()));
  return replies.filter((body) => body.includes('private')).length;
};
const all = Array.from({ length: 40 }, (_, i) => 1001 + i);

test('id limits stop a visitor who goes straight for private records', async (t) => {
  let changed = 0;
  const { get, guard } = await start(t, { idLimits: { '/api/orders/:id': 5 } }, (app) => {
    orders(app);
    app.delete('/api/orders/:id', (q, r) => { changed += 1; r.end(); });
  });
  const mine = await (await get('/api/orders/1007')).text();
  assert.equal(await leaked(get, all), 5, 'even when all requests arrive at once');
  assert.equal(guard.stats().reasons.ids, 1);
  assert.equal(await (await get('/api/orders/1007')).text(), mine, 'records already seen do not change');
  assert.equal(changed, 0);
  await get('/api/orders/1007', {}, { method: 'DELETE', headers: { 'user-agent': 'person', 'x-forwarded-for': '192.0.2.1' } });
  assert.equal(changed, 0, 'a caught visitor can only read them');
});

test('id limits also hold for changing user agents, odd spellings and spoofed headers', async (t) => {
  const { get } = await start(t, { idLimits: { '/api/orders/:id': 5 } }, (app) => orders(app));
  assert.ok(await leaked(get, all, (id) => ({ ua: `x${id}` })) <= 5);
  const odd = all.flatMap((id) => [`0${id}`, `${id}/`, `%31${String(id).slice(1)}`]);
  assert.ok(await leaked(get, odd, () => ({ ip: '198.51.100.8' })) <= 15);
  const spoof = { ip: '198.51.100.9', 'sec-fetch-site': 'cross-site', 'sec-fetch-dest': 'image' };
  assert.ok(await leaked(get, all, () => spoof) <= 5);
});

test('id limits leave normal customers and other routes alone', async (t) => {
  const { get, isReal } = await start(t, { idLimits: { '/api/orders/:id': 5 } }, (app) => {
    orders(app);
    app.get('/api/products/:id', (q, r) => r.send('product'));
  });
  for (let i = 0; i < 30; i++) {
    assert.equal(await leaked(get, [1001 + (i % 5)]), 1);
    assert.equal(await (await get(`/api/products/${i}`)).text(), 'product');
  }
  assert.equal(await isReal(), true);
});

test('a path that was missing stays missing after the visitor is caught', async (t) => {
  const { get } = await start(t, {}, (app) => orders(app));
  assert.equal((await get('/api/orders/7')).status, 404);
  await get('/.env');
  assert.equal((await get('/api/orders/7')).status, 404);
  assert.equal((await get('/api/orders/8')).status, 200);
});

test('owner() protects records in both modes and fails closed', async (t) => {
  for (const mode of ['log', 'protect']) {
    const { get, guard } = await start(t, { mode }, (app, g) => {
      orders(app, g.owner(async (req) => {
        if (req.headers['x-test-user'] === 'broken') throw new Error('database down');
        return req.headers['x-test-user'] === req.params.id;
      }));
    });
    assert.equal(await leaked(get, [1007], () => ({ 'x-test-user': '1007' })), 1);
    assert.equal(await leaked(get, [1007], () => ({ ip: '198.51.100.1', 'x-test-user': 'broken' })), 0);
    assert.equal(await leaked(get, all, (id) => ({ ip: `198.51.100.${id - 990}` })), 0, 'a new IP every time');
    assert.equal(await leaked(get, all), 0);
    assert.ok(guard.stats().denied > 0);
    if (mode === 'protect') assert.equal(guard.stats().reasons['denied records'], 1);
  }
});

test('the report points out routes that hand out records without a login', async (t) => {
  const { get, guard } = await start(t, { mode: 'log' }, (app) => orders(app));
  await leaked(get, all, () => ({ cookie: 'session=1' }));
  assert.deepEqual(guard.stats().exposed, []);
  await leaked(get, all);
  assert.deepEqual(guard.stats().exposed, [{ route: '/api/orders/:id', records: 40 }]);
});

test('rejects bad id limits', () => {
  assert.throws(() => botquest({ idLimits: { '/api/orders': 5 } }));
  assert.throws(() => botquest({ idLimits: { '/api/orders/:id': 0 } }));
  assert.throws(() => botquest().owner());
});

test('password guessing is stopped, but a normal login is not', async (t) => {
  const { port, guard } = await start(t, { loginPaths: ['/api/login'] }, (app) =>
    app.post('/api/login', express.json(), (q, r) => (q.body.p === 'right' ? r.json({ ok: true }) : r.status(401).json({ error: 'bad' }))));
  const login = async (p, ip, ua = 'person') => (await fetch(`http://127.0.0.1:${port}/api/login`, {
    method: 'POST', body: JSON.stringify({ p }),
    headers: { 'content-type': 'application/json', 'x-forwarded-for': ip, 'user-agent': ua },
  })).status;
  const tried = async (n, ip, ua) => (await Promise.all(Array.from({ length: n }, (_, i) => login('wrong', ip, ua(i))))).filter((s) => s === 401).length;
  assert.equal(await tried(100, '198.51.100.1', () => 'x'), 5);
  assert.equal(await tried(100, '198.51.100.2', (i) => `x${i}`), 10);
  for (let i = 0; i < 25; i++) assert.equal(await login('right', '198.51.100.3'), 200);
  assert.equal(await login('wrong', '198.51.100.4'), 401);
  assert.equal(await login('right', '198.51.100.4'), 200);
  assert.equal(guard.stats().quested, 0);
});

test('changing the user agent does not help a path guesser on one IP', async (t) => {
  const { get, isReal } = await start(t, { networkLimit: 90 });
  let answered = 0;
  for (let i = 0; i < 300; i++) if ((await get(`/api/guess${i}`, { ua: `x${i}` })).status === 404) answered += 1;
  assert.ok(answered <= 90, String(answered));
  assert.equal(await isReal({ ip: '203.0.113.4' }), true);
});

test('signed links open one page only, from any IP', async (t) => {
  const secret = 'a-secret-for-this-test';
  let g;
  const { get, guard } = await start(t, { secret, mode: 'log' }, (app, guard_) => { g = guard_; orders(app, g.signed()); });
  assert.equal(await leaked(get, all, (id) => ({ ip: `198.51.100.${id - 990}` })), 0, 'a new IP every time');
  const link = g.sign('/api/orders/1007');
  const open = async (url, init) => (await get(url, { ip: '203.0.113.1' }, init)).status;
  assert.equal(await open(link), 200);
  assert.equal(await open(link.replace('1007', '1008')), 404);
  assert.equal(await open(link.replace(/expires=\d+/, 'expires=9999999999')), 404);
  assert.equal(await open(link.replace(/sig=.*/, 'sig=')), 404);
  assert.equal(await open(link, { method: 'POST' }), 404);
  const old = g.sign('/api/orders/1007', { days: 1e-9 });
  assert.equal(await open(old), 404);
  assert.ok(guard.stats().denied > 40);
  assert.throws(() => botquest().signed());
  assert.throws(() => g.sign('/api/orders/1007?x=1'));
});

test('a route-wide cap holds when every request uses a new IP', async (t) => {
  const { get, guard } = await start(t, { idLimits: { '/api/orders/:id': { visitor: 5, total: 12 } } }, (app) => orders(app));
  assert.equal(await leaked(get, all, (id) => ({ ip: `198.51.100.${id - 990}` })), 12);
  assert.equal(guard.stats().quested, 0, 'nobody is blamed for a shared limit');
});

test('password guessing on one account is stopped across IPs without locking out its owner', async (t) => {
  const { port } = await start(t, {}, (app, g) => app.post('/login', express.json(), g.login((q) => q.body.email), (q, r) =>
    (q.body.p === 'right' ? r.json({ ok: true }) : r.status(401).json({ error: 'bad' }))));
  const login = async (email, p, ip, ua = 'x') => (await fetch(`http://127.0.0.1:${port}/login`, {
    method: 'POST', body: JSON.stringify({ email, p }),
    headers: { 'content-type': 'application/json', 'x-forwarded-for': ip, 'user-agent': ua },
  })).status;
  assert.equal(await login('ada@site.example', 'right', '203.0.113.1'), 200);
  const tries = await Promise.all(Array.from({ length: 200 }, (_, i) =>
    login(i % 2 ? 'ada@site.example' : ' ADA@site.example', `guess${i}`, `198.18.0.${i}`, `x${i}`)));
  assert.equal(tries.filter((s) => s === 401).length, 5);
  assert.equal(await login('ada@site.example', 'right', '198.18.1.1'), 429, 'even the right password');
  assert.equal(await login('ada@site.example', 'right', '203.0.113.1'), 200, 'the owner still gets in');
  assert.equal(await login('bob@site.example', 'right', '198.18.1.1'), 200, 'other accounts are fine');
});

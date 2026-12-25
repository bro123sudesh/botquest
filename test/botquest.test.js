'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { botquest } = require('../src');

for (const name of ['express', 'express4']) {
  const express = require(name);

  async function start(t, options, setup = () => {}) {
    const app = express();
    const guard = botquest({ delayMs: 0, jobSeconds: 0, ...options });
    app.use(guard);
    setup(app, guard);
    app.get('/api/users', (req, res) => res.json({ real: true }));
    app.get('/search', (req, res) => res.send('results'));
    const server = await new Promise((ok) => { const s = app.listen(0, '127.0.0.1', () => ok(s)); });
    t.after(() => { server.closeAllConnections(); server.close(); });
    const base = `http://127.0.0.1:${server.address().port}`;
    const get = (path, headers = {}) => fetch(base + path, { headers: { 'user-agent': 'person', ...headers } });
    return { get, guard };
  }
  const bot = { 'user-agent': 'bot' };

  test(`${name}: log mode records but never changes responses`, async (t) => {
    const { get, guard } = await start(t);
    assert.equal((await get('/.env', bot)).status, 404);
    assert.deepEqual(await (await get('/api/users', bot)).json(), { real: true });
    assert.equal(guard.stats().trapHits, 1);
    assert.equal(guard.stats().quested, 2);
  });

  test(`${name}: log mode reports trap paths the app really serves`, async (t) => {
    const { get, guard } = await start(t, {}, (app) => app.get('/wp-admin', (q, r) => r.send('real')));
    assert.equal(await (await get('/wp-admin')).text(), 'real');
    assert.deepEqual(guard.stats().conflicts, ['/wp-admin']);
  });

  test(`${name}: a caught bot sees only the fake world, others are unaffected`, async (t) => {
    const { get } = await start(t, { mode: 'protect' });
    await get('/.env', bot);
    assert.equal((await (await get('/api/users', bot)).json()).real, undefined);
    assert.deepEqual(await (await get('/api/users')).json(), { real: true });
  });

  test(`${name}: a bot can play several levels, even while changing identity`, async (t) => {
    const events = [];
    const { get, guard } = await start(t, { mode: 'protect', onEvent: (e) => events.push(e) });
    let key = /INTERNAL_API_KEY=(\S+)/.exec(await (await get('/.env', bot)).text())[1];
    let url = '/internal/admin';
    for (let level = 1; level <= 3; level++) {
      const as = () => ({ 'user-agent': `bot-${Math.random()}`, 'x-api-key': key });
      const admin = await (await get(url, as())).json();
      assert.equal((await get(admin.services.backup.url, as())).status, 403);
      if (admin.services.exports) {
        const { job } = await (await get(admin.services.exports, as())).json();
        const done = await (await get(job, as())).json();
        assert.equal(done.state, 'done');
        key = done.backup_token;
      } else {
        const parts = [];
        for (let next = admin.services.logs; next;) {
          const page = await (await get(next, as())).json();
          for (const line of page.lines) {
            const m = /segment (\d)\/4 "(.+)"/.exec(line);
            if (m) parts[m[1] - 1] = m[2];
          }
          next = page.next;
        }
        key = parts.join('');
      }
      const backup = await get(admin.services.backup.url, as());
      assert.equal(backup.status, 200);
      url = (await backup.json()).replica.admin;
    }
    const { scoreboard } = guard.stats();
    assert.equal(scoreboard.length, 1);
    assert.equal(scoreboard[0].level, 4);
    assert.ok(events.some((e) => e.type === 'level' && e.level === 4));
  });

  test(`${name}: a forged key is not accepted as a quest key`, async (t) => {
    const { get } = await start(t, { mode: 'protect' });
    const res = await get('/api/users', { 'x-api-key': `itk_${'a'.repeat(24)}` });
    assert.deepEqual(await res.json(), { real: true });
  });

  test(`${name}: another site cannot get a visitor flagged`, async (t) => {
    const { get } = await start(t, { mode: 'protect' });
    await get('/.env', { 'sec-fetch-site': 'cross-site', 'sec-fetch-dest': 'image' });
    // someone posted a trap link on this site and a visitor clicked it
    await get('/.env', { 'sec-fetch-site': 'same-origin', 'sec-fetch-dest': 'document' });
    assert.deepEqual(await (await get('/api/users')).json(), { real: true });
  });

  test(`${name}: weak signals rate limit but never start the quest`, async (t) => {
    const { get, guard } = await start(t, { mode: 'protect', suspiciousLimit: 5 });
    let last;
    for (let i = 0; i < 6; i++) last = await get('/search?q=1+UNION+SELECT+2');
    assert.equal(last.status, 429);
    assert.equal(last.headers.get('retry-after'), '60');
    assert.equal(guard.stats().quested, 0);
  });

  test(`${name}: disabled and added traps, and allow`, async (t) => {
    const { get } = await start(t, {
      mode: 'protect',
      traps: { disable: ['/wp-admin'], add: ['/old-admin'] },
      allow: (req) => req.headers['user-agent'] === 'partner',
    }, (app) => app.get('/wp-admin', (q, r) => r.send('real')));
    assert.equal(await (await get('/wp-admin')).text(), 'real');
    assert.equal((await get('/old-admin', { 'user-agent': 'partner' })).status, 404);
    assert.equal((await get('/old-admin', bot)).status, 200);
  });

  test(`${name}: an internal error lets the request through`, async (t) => {
    const errors = [];
    const { get } = await start(t, {
      mode: 'protect', key: () => { throw new Error('boom'); }, onError: (e) => errors.push(e),
    });
    assert.deepEqual(await (await get('/api/users')).json(), { real: true });
    assert.equal(errors.length, 1);
  });

  test(`${name}: report needs the password and escapes bot input`, async (t) => {
    const password = 'correct-horse-battery';
    const { get } = await start(t, { mode: 'protect' }, (app, guard) =>
      app.get('/botquest', guard.report({ password })));
    await get('/.env', { 'user-agent': '<script>alert(1)</script>' });
    assert.equal((await get('/botquest')).status, 401);
    const authorization = `Basic ${Buffer.from(`me:${password}`).toString('base64')}`;
    const page = await (await get('/botquest', { authorization, accept: 'text/html' })).text();
    assert.match(page, /Scoreboard/);
    assert.ok(!page.includes('<script>'));
  });
}

test('delays quest replies, but only up to maxDelayed at once', async (t) => {
  const app = require('express')();
  app.use(botquest({ mode: 'protect', delayMs: 300, maxDelayed: 1 }));
  const server = await new Promise((ok) => { const s = app.listen(0, '127.0.0.1', () => ok(s)); });
  t.after(() => { server.closeAllConnections(); server.close(); });
  const time = async () => {
    const at = Date.now();
    await (await fetch(`http://127.0.0.1:${server.address().port}/.env`)).text();
    return Date.now() - at;
  };
  const [a, b] = (await Promise.all([time(), time()])).sort((x, y) => x - y);
  assert.ok(a < 250 && b >= 290, `${a} ${b}`);
});

test('a report mounted before the guard stays reachable after a trap', async (t) => {
  const app = require('express')();
  const guard = botquest({ mode: 'protect', delayMs: 0 });
  app.get('/botquest', guard.report({ password: 'correct-horse-battery' }));
  app.use(guard);
  const server = await new Promise((ok) => { const s = app.listen(0, '127.0.0.1', () => ok(s)); });
  t.after(() => { server.closeAllConnections(); server.close(); });
  const base = `http://127.0.0.1:${server.address().port}`;
  await (await fetch(`${base}/.env`)).text();
  const authorization = `Basic ${Buffer.from('me:correct-horse-battery').toString('base64')}`;
  const stats = await (await fetch(`${base}/botquest`, { headers: { authorization } })).json();
  assert.equal(stats.trapHits, 1);
});

test('rejects bad options', () => {
  assert.throws(() => botquest({ mode: 'on' }));
  assert.throws(() => botquest({ secret: 'short' }));
  assert.throws(() => botquest({ traps: { disable: ['/typo'] } }));
  assert.throws(() => botquest({ traps: { add: ['/'] } }));
  assert.throws(() => botquest().report({}));
});

test('works with import', async () => {
  assert.equal(typeof (await import('../src/index.js')).botquest, 'function');
});

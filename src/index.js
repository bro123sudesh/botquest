'use strict';
const crypto = require('node:crypto');
const net = require('node:net');
const { buildTraps, matchTrap, looksLikeAttack, looksLikeProbe, normalize } = require('./traps');
const { createKeys } = require('./keys');
const { createQuest } = require('./quest');
const { createReport } = require('./report');
const { createCrawlerCheck } = require('./crawlers');
const { buildIdRules, idTemplate } = require('./ids');
const { redisStore, safeStore } = require('./store');
const { turnstile, page: checkPage, readForm, localPath, CHECK_PATH } = require('./challenge');
const { webhook, createAlerts } = require('./alerts');
const { fileHistory, prune, restore } = require('./history');
const { audit } = require('./audit');
const { mark } = require('./marks');

const MINUTE = 60_000;
const SUSPICIOUS = 50; // weak score at which rate limiting starts
const PENALTY = SUSPICIOUS + 10; // suspicious for about a minute
const ASSET_WEIGHT = 0.1; // one page can load dozens of images and scripts
const IDLE_GAP = 5 * MINUTE; // longer silences do not count as wasted time
const SCAN_SIZE = 8; // different missing scanner files that count as a scan
const SCAN_WINDOW = 10 * MINUTE;
const MAX_MISSING = 100; // missing paths remembered per visitor
const ID_WINDOW = 10 * MINUTE;
const MAX_DENIED = 3; // other people's records requested before the visitor is caught
const EXPOSED = 5; // different records served without a login before the report warns
const DAY = 1440 * MINUTE;
const HOME_DAYS = 30; // how long a place that logged in before stays known
const BAD_NETWORK = 3; // caught identities on one IP before the whole IP is limited
const STORE_CHECK = 5000; // how often a visitor is looked up in the shared store

/** Map that forgets the least recently used entry, so attackers cannot fill memory. */
class Recent extends Map {
  constructor(max) { super(); this.max = max; }
  touch(key, create) {
    const value = this.get(key) ?? create();
    this.delete(key);
    this.set(key, value);
    if (this.size > this.max) this.delete(this.keys().next().value);
    return value;
  }
}

/** One home or server usually controls a whole IPv6 /64, so treat it as one address. */
function network(ip) {
  const address = ip.replace(/^::ffff:(?=\d+\.)/i, '').replace(/%.*$/, '');
  if (!net.isIPv6(address)) return address;
  const [head, tail] = address.split('::');
  const left = head ? head.split(':') : [];
  const right = tail ? tail.split(':') : [];
  const full = tail === undefined ? left : [...left, ...Array(Math.max(0, 8 - left.length - right.length)).fill('0'), ...right];
  return `${full.slice(0, 4).map((g) => Number.parseInt(g, 16).toString(16)).join(':')}::/64`;
}

/**
 * Could someone else have caused this request? Another website can make a browser load a
 * trap, and a visitor can click a trap link someone posted on this site. Browsers label
 * those requests, so they do not get the visitor flagged.
 */
function deliberate(req, ownLink) {
  const h = req.headers;
  if (h['sec-purpose'] || h.purpose === 'prefetch') return false;
  const site = h['sec-fetch-site'];
  const dest = h['sec-fetch-dest'];
  if (site === 'cross-site' || site === 'same-site') return false;
  if (site === 'same-origin' && dest === 'document') return ownLink;
  return !dest || dest === 'document' || dest === 'empty';
}

function botquest(options = {}) {
  const {
    mode = 'log',
    secret = crypto.randomBytes(32).toString('hex'),
    traps: trapOptions,
    decoys,
    idLimits,
    loginPaths = [],
    loginTries: { visitor: visitorTries = 5, network: networkTries = 10, account: accountTries = 5 } = {},
    sprayLimit = 100,
    store: rawStore,
    challenge,
    passMinutes = 60,
    alerts,
    alertMinutes = 5,
    history,
    keepDays = 30,
    ipDays = 7,
    searchEngines = true,
    resolver,
    allow = () => false,
    ip: clientIp = (req) => req.ip || req.socket.remoteAddress || '',
    key: visitorKey = (req) => `${network(clientIp(req))}|${req.headers['user-agent'] || ''}`,
    open = ['/robots.txt', '/favicon.ico', '/sitemap.xml'],
    linkPath = '/internal-archive',
    formField = 'contact_url',
    flagMinutes = 60,
    suspiciousLimit = 30,
    networkLimit = 120,
    busyLimit = 300,
    delayMs = 500,
    jobSeconds = 120,
    maxDelayed = 50,
    maxVisitors = 10_000,
    onEvent = () => {},
    onError = (err) => console.error('botquest:', err),
  } = options;

  if (mode !== 'log' && mode !== 'protect') throw new Error('botquest: mode must be "log" or "protect"');
  if (typeof secret !== 'string' || secret.length < 16) {
    throw new Error('botquest: secret must be at least 16 characters');
  }
  if (!/^\/[\w/-]+$/.test(linkPath)) throw new Error('botquest: linkPath must be a simple path');
  if (!/^[\w-]+$/.test(formField)) throw new Error('botquest: formField must be a simple name');
  if (rawStore && !options.secret) throw new Error('botquest: a store needs the same secret on every server');

  if (challenge && !(challenge.html && challenge.field && challenge.source && typeof challenge.verify === 'function')) {
    throw new Error('botquest: challenge must be turnstile({ siteKey, secretKey })');
  }

  const traps = buildTraps(trapOptions);
  const idRule = buildIdRules(idLimits);
  const logins = new Set(loginPaths.map(normalize));
  const keys = createKeys(secret);
  const store = rawStore && safeStore(rawStore, onError);
  const crawler = createCrawlerCheck(new Recent(1000), resolver);
  const linkBase = normalize(linkPath);
  const quest = createQuest(keys, { decoys, jobSeconds, linkBase });
  const openPaths = new Set(open.map(normalize));
  const visitors = new Recent(maxVisitors);
  const networks = new Recent(maxVisitors);
  const bots = new Recent(1000);
  const totals = { requests: 0, trapHits: 0, formHits: 0, quested: 0, limited: 0, denied: 0 };
  const trapCounts = {};
  const reasons = {};
  const conflicts = new Set();
  const exposed = new Recent(200);
  const accounts = new Recent(maxVisitors);
  const homes = new Recent(maxVisitors);
  const days = new Map();
  const spray = { until: 0, tries: 0, triesAt: 0 };
  const alert = alerts ? createAlerts(alerts, { minutes: alertMinutes, mode, onError }) : () => {};
  let delayed = 0;
  let changed = false;

  function tally(name) {
    totals[name] += 1;
    const day = new Date().toISOString().slice(0, 10);
    if (!days.has(day)) days.set(day, {});
    const counts = days.get(day);
    counts[name] = (counts[name] || 0) + 1;
    changed = true;
  }

  function emit(event) {
    try { alert(event); } catch (err) { onError(err); }
    try { onEvent(event); } catch (err) { onError(err); }
  }

  const forget = () => prune({ bots, days }, { keepDays, ipDays });
  async function flush() {
    forget();
    if (!history || !changed) return;
    changed = false;
    try {
      await history.save({ version: 1, totals, reasons, traps: trapCounts, days: [...days], bots: [...bots] });
    } catch (err) {
      changed = true;
      onError(err);
    }
  }
  if (history) {
    try { restore(history.load(), { totals, reasons, traps: trapCounts, bots, days }); } catch (err) { onError(err); }
    forget();
  }
  setInterval(flush, MINUTE).unref();

  const newCounter = () => ({ windowAt: Date.now(), count: 0 });
  function count(counter, now, weight) {
    if (now - counter.windowAt >= MINUTE) { counter.windowAt = now; counter.count = 0; counter.busy = false; }
    counter.count += weight;
  }

  const visitorFor = (id) => visitors.touch(id, () => ({
    ...newCounter(), flaggedUntil: 0, weak: 0, weakAt: Date.now(), served: null, missing: null, missingAt: 0, probes: 0, checkedAt: 0,
  }));
  const networkFor = (ip) => networks.touch(network(ip), () => ({ ...newCounter(), caught: 0, caughtAt: 0, weak: 0, weakAt: Date.now() }));

  /** Counts a login attempt up front, so many at once cannot slip through. Success gives it back. */
  function mayLogin(readers, res, now, onSuccess = () => {}) {
    for (const [reader] of readers) {
      if (!reader.tries || now - reader.triesAt > ID_WINDOW) { reader.tries = 0; reader.triesAt = now; }
    }
    if (readers.some(([reader, limit]) => reader.tries >= limit)) return false;
    for (const [reader] of readers) reader.tries += 1;
    res.once('finish', () => {
      if (res.statusCode >= 400) return;
      for (const [reader] of readers) reader.tries = Math.max(0, reader.tries - 1);
      onSuccess();
    });
    return true;
  }

  /** Failed logins on the whole site. Too many at once means someone is trying passwords on many accounts. */
  async function loginFailed() {
    const now = Date.now();
    if (now - spray.triesAt > ID_WINDOW) { spray.tries = 0; spray.triesAt = now; }
    spray.tries += 1;
    const over = (store && await store.spent('failed-logins', sprayLimit, ID_WINDOW / 1000)) || spray.tries > sprayLimit;
    if (!over) return;
    const isNew = spray.until <= now;
    spray.until = now + ID_WINDOW;
    if (isNew) emit({ type: 'spray', mode });
  }

  /** A visitor who passed the human check carries a signed cookie, tied to its own IP and browser. */
  const passTag = (id, until) => keys.tag('pass', `${until}|${id}`);
  function hasPass(req, id, now) {
    const [, until, tag] = /(?:^|;\s*)bq_pass=(\d+)\.([0-9a-f]+)/.exec(req.headers.cookie || '') || [];
    return Boolean(until) && Number(until) > now && tag === passTag(id, until);
  }

  /** Remembers which ids were read. Returns false when a new id would go over the limit. */
  function mayRead(reader, rule, path, limit, now) {
    if (!reader.ids || now - reader.idsAt > ID_WINDOW) { reader.ids = new Map(); reader.idsAt = now; }
    const seen = reader.ids.get(rule.pattern) || new Set();
    reader.ids.set(rule.pattern, seen);
    if (seen.has(path)) return true;
    if (seen.size >= limit) return false;
    seen.add(path);
    return true;
  }

  function weakScore(visitor, now, points = 0) {
    const minutes = (now - visitor.weakAt) / MINUTE;
    visitor.weak = Math.max(0, visitor.weak - minutes * 10) + points;
    visitor.weakAt = now;
    return visitor.weak;
  }

  function flag(req, id, visitor, reason, now) {
    const isNew = visitor.flaggedUntil <= now;
    visitor.flaggedUntil = now + flagMinutes * MINUTE;
    if (!isNew) return;
    const ip = clientIp(req);
    const origin = networkFor(ip);
    if (now - origin.caughtAt > flagMinutes * MINUTE) origin.caught = 0;
    origin.caught += 1;
    origin.caughtAt = now;
    const kind = reason.split(' /')[0];
    reasons[kind] = (reasons[kind] || 0) + 1;
    if (store) store.set(keys.tag('visitor', id), visitor.flaggedUntil, Math.ceil(flagMinutes * 60));
    emit({ type: 'caught', bot: keys.world(id), reason, mode, ip });
  }

  function track(req, world, level, now) {
    const bot = bots.touch(world, () => ({
      level: 0, requests: 0, wastedMs: 0, last: now,
      userAgent: String(req.headers['user-agent'] || '').slice(0, 200),
    }));
    if (now - bot.last < IDLE_GAP) bot.wastedMs += now - bot.last;
    bot.last = now;
    bot.ip = clientIp(req);
    bot.requests += 1;
    if (level > bot.level) {
      bot.level = level;
      emit({ type: 'level', bot: world, level, ip: bot.ip });
    }
  }

  function reply(req, res, answer) {
    if (res.destroyed || res.headersSent) return;
    res.statusCode = answer.status;
    res.setHeader('Content-Type', `${answer.type}; charset=utf-8`);
    res.setHeader('Cache-Control', 'no-store');
    for (const [name, value] of Object.entries(answer.headers || {})) res.setHeader(name, value);
    res.setHeader('Content-Length', Buffer.byteLength(answer.body));
    res.end(req.method === 'HEAD' ? undefined : answer.body);
  }

  function send(req, res, answer) {
    const finish = () => reply(req, res, answer);
    // Only a limited number of slow replies, so the quest cannot tie up the server.
    if (delayMs <= 0 || delayed >= maxDelayed) return finish();
    delayed += 1;
    let open = true;
    const release = () => { if (open) { open = false; delayed -= 1; } };
    const timer = setTimeout(() => { release(); finish(); }, delayMs);
    res.once('close', () => { clearTimeout(timer); release(); });
  }

  const linkTag = (id) => keys.tag('link', id);

  function findTrap(path, id) {
    if (path === linkBase || path.startsWith(`${linkBase}/`)) {
      return { name: linkBase, ownLink: path === `${linkBase}/${linkTag(id)}` };
    }
    return matchTrap(traps, path);
  }

  /** Records the request and decides: undefined (pass), "limit", "check", "verify" or a quest reply. */
  function inspect(req, res, id, { engine: crawlerIs, tooManyIds, sharedIdsUsed, tooManyLogins: loginsUsed }) {
    if (crawlerIs === true) return undefined;
    const now = Date.now();
    const url = req.originalUrl || req.url;
    const [path, search = ''] = url.split(/\?(.*)/s);
    const clean = normalize(path);
    tally('requests');

    const visitor = visitorFor(id);
    const origin = networkFor(clientIp(req));
    const dest = req.headers['sec-fetch-dest'];
    const weight = dest && dest !== 'document' && dest !== 'empty' ? ASSET_WEIGHT : 1;
    count(visitor, now, weight);
    count(origin, now, weight);

    // Strong evidence: a trap, or a key that only exists in the fake world.
    const trap = findTrap(clean, id);
    const fakeKey = keys.find(`${req.headers['x-api-key'] || ''} ${req.headers.authorization || ''} ${search}`);
    if (trap) {
      tally('trapHits');
      trapCounts[trap.name] = (trapCounts[trap.name] || 0) + 1;
    }
    const meant = deliberate(req, Boolean(trap?.ownLink));
    if ((trap || fakeKey) && meant) {
      flag(req, id, visitor, trap ? `trap ${trap.name}` : 'fake key', now);
    }

    // Weak evidence: only ever leads to rate limiting.
    if (looksLikeAttack(url)) weakScore(visitor, now, 25);
    if (crawlerIs === false) weakScore(visitor, now, PENALTY); // pretends to be a search engine
    if (visitor.count > busyLimit && !visitor.busy) {
      visitor.busy = true;
      weakScore(visitor, now, PENALTY);
    }

    // Private records: reading many different ids is how data is stolen without touching a trap.
    const rule = trap || fakeKey ? undefined : idRule(clean);
    let overLimit = false;
    if (rule && visitor.flaggedUntil <= now) {
      const tooMany = tooManyIds || !mayRead(visitor, rule, clean, rule.visitor, now);
      if (tooMany && meant) flag(req, id, visitor, `ids ${rule.pattern}`, now);
      // Others may share this IP or route, so going over these limits is not proof about one visitor.
      overLimit = tooMany || sharedIdsUsed || !mayRead(origin, rule, clean, rule.network, now) ||
        (rule.total !== Infinity && !mayRead(rule.everyone, rule, clean, rule.total, now));
    }

    const flagged = visitor.flaggedUntil > now;
    // Records this visitor already received stay the same, so nothing seems to change.
    const received = rule && ['GET', 'HEAD'].includes(req.method) && visitor.served?.has(clean);
    if (received && !trap && !fakeKey) return undefined;
    if (overLimit && !flagged) {
      tally('limited');
      return mode === 'protect' ? 'limit' : undefined;
    }
    if (flagged || trap) {
      tally('quested');
      if (mode === 'log') {
        if (trap) res.once('finish', () => { if (res.statusCode < 400) conflicts.add(trap.name); });
        return undefined;
      }
      const world = fakeKey ? fakeKey.world : keys.world(id);
      // Harmless public pages stay real, so the bot does not notice a sudden change.
      if (!trap && openPaths.has(clean) && ['GET', 'HEAD'].includes(req.method)) return undefined;
      if (flagged) track(req, world, fakeKey ? fakeKey.level : 0, now);
      const query = new URLSearchParams(search);
      const sentKey = Boolean(req.headers['x-api-key'] || req.headers.authorization) ||
        [...query.keys()].some((k) => /key|token/i.test(k));
      if (!trap && !fakeKey && visitor.missing?.has(clean)) {
        return { status: 404, type: 'application/json', body: '{"error":"Not found"}' };
      }
      return quest({ method: req.method, path, query, world, key: fakeKey, sentKey, trapped: Boolean(trap) });
    }

    // Several caught identities on one IP: probably one bot changing its user agent.
    const badNetwork = origin.caught >= BAD_NETWORK && now - origin.caughtAt < flagMinutes * MINUTE;
    // Many failures on one IP under different names: the same, but people may share the IP.
    const noisyNetwork = weakScore(origin, now) >= SUSPICIOUS * 3;
    const soft = (weakScore(visitor, now) >= SUSPICIOUS && visitor.count > suspiciousLimit) ||
      ((badNetwork || noisyNetwork) && origin.count > networkLimit);
    const isLogin = req.method === 'POST' && logins.has(clean);
    if (challenge && mode === 'protect') {
      if (clean === CHECK_PATH) {
        if (visitor.count > busyLimit || origin.count > busyLimit) return 'limit'; // each answer costs a call to the provider
        return req.method === 'POST' ? 'verify' : 'check';
      }
      // People who proved they are human skip the shared and weak limits, but no other limit.
      const passed = visitor.count <= busyLimit && hasPass(req, id, now);
      if ((soft || (isLogin && spray.until > now)) && !passed) {
        tally('limited');
        return 'check';
      }
    } else if (soft) {
      tally('limited');
      if (mode === 'protect') return 'limit';
    }
    if (isLogin) {
      if (loginsUsed || !mayLogin([[visitor, visitorTries], [origin, networkTries]], res, now)) {
        tally('limited');
        if (mode === 'protect') return 'limit';
      }
      res.once('finish', () => {
        if (res.statusCode >= 400 && res.statusCode < 500) loginFailed().catch(onError);
      });
    }

    // Many failed logins or missing pages look like scanning.
    res.once('finish', () => {
      const status = res.statusCode;
      if (status === 200) {
        if (rule) (visitor.served ??= new Set()).add(clean);
        const template = req.headers.authorization || req.headers.cookie ? undefined : idTemplate(clean);
        if (template) {
          const records = exposed.touch(template, () => new Set());
          if (records.size < 100) records.add(clean);
        }
      }
      if (status === 401 || status === 403) {
        weakScore(visitor, Date.now(), 5);
        weakScore(origin, Date.now(), 5);
      }
      // A broken image on a page is not the visitor's doing, and repeats prove nothing.
      if (status !== 404 || !meant) return;
      if (!visitor.missing || now - visitor.missingAt > SCAN_WINDOW) {
        visitor.missing = new Set();
        visitor.missingAt = now;
        visitor.probes = 0;
      }
      const name = clean.slice(0, 200);
      if (visitor.missing.has(name) || visitor.missing.size >= MAX_MISSING) return;
      visitor.missing.add(name);
      weakScore(visitor, Date.now(), 2);
      weakScore(origin, Date.now(), 2);
      if (looksLikeProbe(clean)) visitor.probes += 1;
      if (visitor.probes >= SCAN_SIZE) {
        visitor.probes = 0;
        flag(req, id, visitor, 'scan', now);
      }
    });
    return undefined;
  }

  /** Limits shared by all servers. This server's own counts apply as well, also when the store is down. */
  async function sharedLimits(req, id, visitor) {
    const now = Date.now();
    if (visitor.flaggedUntil <= now && now - visitor.checkedAt > STORE_CHECK) {
      visitor.checkedAt = now;
      const until = Number(await store.get(keys.tag('visitor', id)));
      if (until > Date.now()) visitor.flaggedUntil = until;
    }
    if (visitor.flaggedUntil > Date.now()) return {};
    const clean = normalize((req.originalUrl || req.url).split('?')[0]);
    if (findTrap(clean, id)) return {};
    const seconds = ID_WINDOW / 1000;
    const address = network(clientIp(req));

    const rule = idRule(clean);
    if (rule) {
      const full = (who, limit) => store.full(`ids:${keys.tag('ids', `${rule.pattern}|${who}`)}`, keys.tag('id', clean), limit, seconds);
      if (await full(`visitor|${id}`, rule.visitor)) return { tooManyIds: true };
      if (await full(`network|${address}`, rule.network)) return { sharedIdsUsed: true };
      if (rule.total !== Infinity && await full('everyone', rule.total)) return { sharedIdsUsed: true };
    }
    if (req.method === 'POST' && logins.has(clean)) {
      const taken = [];
      const giveBack = () => { for (const key of taken) store.giveBack(key); };
      for (const [who, limit] of [[`visitor|${id}`, visitorTries], [`network|${address}`, networkTries]]) {
        const key = `login:${keys.tag('login', who)}`;
        if (await store.spent(key, limit, seconds)) {
          giveBack();
          return { tooManyLogins: true };
        }
        taken.push(key);
      }
      return { giveBack };
    }
    return {};
  }

  /** Slow checks (DNS and the shared store). Gives a promise only when there is something to wait for. */
  function prepare(req, id) {
    const engine = searchEngines
      ? crawler(clientIp(req).replace(/^::ffff:/i, ''), req.headers['user-agent'] || '')
      : undefined;
    if (!store) return engine instanceof Promise ? engine.then((result) => ({ engine: result })) : { engine };
    return Promise.all([engine, sharedLimits(req, id, visitorFor(id))]).then(([result, limits]) => ({ engine: result, ...limits }));
  }

  function tooMany(req, res, seconds = 60) {
    res.statusCode = 429;
    res.setHeader('Retry-After', String(seconds));
    return res.end('Too Many Requests');
  }

  /** Shows the human check, or tells a script where to find it. */
  function askHuman(req, res) {
    const url = req.originalUrl || req.url;
    const isPage = ['GET', 'HEAD'].includes(req.method) && /text\/html/.test(req.headers.accept || '');
    if (normalize(url.split('?')[0]) === CHECK_PATH) {
      return reply(req, res, checkPage(challenge, new URLSearchParams(url.split(/\?(.*)/s)[1]).get('to')));
    }
    if (isPage) return reply(req, res, checkPage(challenge, url));
    res.setHeader('Retry-After', '60');
    return reply(req, res, { status: 429, type: 'application/json', body: JSON.stringify({ error: 'check_required', check: CHECK_PATH }) });
  }

  async function verifyHuman(req, res, id) {
    let to = '/';
    let passed = false;
    try {
      const form = await readForm(req);
      to = localPath(form.to);
      const token = form[challenge.field];
      passed = typeof token === 'string' && token !== '' && token.length <= 4096 &&
        (await challenge.verify(token, clientIp(req))) === true;
    } catch (err) {
      onError(err);
    }
    if (!passed) return reply(req, res, checkPage(challenge, to, true));
    const until = Date.now() + passMinutes * MINUTE;
    const secure = req.secure || req.socket.encrypted ? '; Secure' : '';
    res.setHeader('Set-Cookie', `bq_pass=${until}.${passTag(id, until)}; Path=/; Max-Age=${passMinutes * 60}; HttpOnly; SameSite=Lax${secure}`);
    res.setHeader('Location', to);
    return reply(req, res, { status: 303, type: 'text/plain', body: '' });
  }

  function middleware(req, res, next) {
    let id;
    const decide = (ready) => {
      const checks = ready || {};
      let action;
      try {
        action = inspect(req, res, id, checks);
        if (checks.giveBack) {
          if (action) checks.giveBack(); // the login was never tried
          else res.once('finish', () => { if (res.statusCode < 400) checks.giveBack(); });
        }
      } catch (err) {
        onError(err); // never break the host app
        return next();
      }
      if (!action) return next();
      if (action === 'limit') return tooMany(req, res);
      if (action === 'check') return askHuman(req, res);
      if (action === 'verify') return verifyHuman(req, res, id).catch((err) => { onError(err); res.destroy(); });
      return send(req, res, action);
    };

    let ready;
    let allowed = false;
    try {
      allowed = allow(req);
      id = String(visitorKey(req));
      if (!allowed) ready = prepare(req, id);
    } catch (err) {
      onError(err);
      return next();
    }
    if (allowed) return next();
    if (!(ready instanceof Promise)) return decide(ready);
    ready.catch((err) => { onError(err); }).then(decide);
  }
  mark(middleware, 'main', { idLimits: Object.keys(idLimits || {}), loginPaths });

  middleware.stats = () => ({
    mode,
    ...totals,
    reasons: { ...reasons },
    traps: { ...trapCounts },
    underAttack: spray.until > Date.now(),
    days: [...days].map(([day, counts]) => ({ day, ...counts })),
    conflicts: [...conflicts],
    exposed: [...exposed].filter(([, ids]) => ids.size >= EXPOSED).map(([route, ids]) => ({ route, records: ids.size })),
    scoreboard: [...bots]
      .map(([id, { level, wastedMs, requests, ip, userAgent }]) => ({ id, level, wastedMs, requests, ip, userAgent }))
      .sort((a, b) => b.level - a.level || b.wastedMs - a.wastedMs)
      .slice(0, 50),
  });
  middleware.report = (opts) => mark(createReport(middleware.stats, opts), 'report');

  /** Saves the report now. Call it before your app stops. */
  middleware.flush = flush;

  /** Lists risky routes, see src/audit.js. */
  middleware.audit = (app, opts) => audit(app, opts);

  /** Lines to add to robots.txt so well-behaved crawlers stay out of the traps. */
  middleware.robots = () =>
    `User-agent: *\n${[linkBase, ...traps.map((t) => t.name)].map((p) => `Disallow: ${p}`).join('\n')}\n`;

  /** A link people cannot see. Signed for this visitor, so copying it cannot get others caught. */
  middleware.link = (req) =>
    `<a href="${linkBase}/${linkTag(String(visitorKey(req)))}" rel="nofollow" aria-hidden="true" tabindex="-1" hidden>Archive</a>`;

  /** A form field people cannot see. Bots that fill in everything give themselves away. */
  middleware.field = () =>
    '<div aria-hidden="true" style="position:absolute;left:-9999px"><label>Leave this empty ' +
    `<input name="${formField}" tabindex="-1" autocomplete="off"></label></div>`;

  /** Put after your body parser on form routes. In protect mode the bot gets a fake success. */
  middleware.checkForm = () => function botquestForm(req, res, next) {
    try {
      const value = req.body?.[formField];
      if (!value || allow(req)) return next();
      tally('formHits');
      weakScore(visitorFor(String(visitorKey(req))), Date.now(), PENALTY);
      emit({ type: 'form', bot: keys.world(String(visitorKey(req))), mode, ip: clientIp(req) });
    } catch (err) {
      onError(err);
      return next();
    }
    if (mode === 'log') return next();
    return send(req, res, { status: 200, type: 'application/json', body: '{"ok":true}' });
  };

  /** The same answer whether the record exists or not. */
  function refuse(req, res, suspicious = true) {
    try {
      tally('denied');
      const now = Date.now();
      const id = String(visitorKey(req));
      const visitor = visitorFor(id);
      if (!visitor.denied || now - visitor.deniedAt > ID_WINDOW) { visitor.denied = new Set(); visitor.deniedAt = now; }
      if (suspicious && visitor.denied.size < MAX_DENIED) {
        visitor.denied.add(normalize((req.originalUrl || req.url).split('?')[0]));
      }
      if (suspicious && visitor.denied.size >= MAX_DENIED && deliberate(req, false)) flag(req, id, visitor, 'denied records', now);
    } catch (err) {
      onError(err);
    }
    res.statusCode = 404;
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.setHeader('Cache-Control', 'no-store');
    return res.end('{"error":"Not found"}');
  }

  const signature = (path, expires) => keys.tag('signed-url', `${expires}|${path}`);
  function needSecret() {
    if (!options.secret) throw new Error('botquest: signed links need your own secret, or they break on restart');
  }

  /** Makes a link that opens one private page without a login. */
  middleware.sign = (path, { days = 30 } = {}) => {
    needSecret();
    if (!/^\/[^?#\s]*$/.test(path) || !(days > 0)) throw new Error('botquest: sign() needs a path without "?" and a positive number of days');
    const expires = Math.floor((Date.now() + days * DAY) / 1000);
    return `${path}?expires=${expires}&sig=${signature(path, expires)}`;
  };

  /** Access control: only links made by sign() get in. Enforced in log mode too. */
  middleware.signed = () => {
    needSecret();
    return mark(function botquestSigned(req, res, next) {
      const [path, search = ''] = (req.originalUrl || req.url).split(/\?(.*)/s);
      const query = new URLSearchParams(search);
      const expires = query.get('expires') || '';
      const given = Buffer.from(query.get('sig') || '');
      const wanted = Buffer.from(signature(path, expires));
      const genuine = given.length === wanted.length && crypto.timingSafeEqual(given, wanted);
      if (genuine && Number(expires) * 1000 > Date.now() && ['GET', 'HEAD'].includes(req.method)) return next();
      return refuse(req, res, !genuine); // an old but genuine link is not an attack
    }, 'signed');
  };

  /**
   * Limits failed logins for each account, from any number of IPs. Put it after the body parser.
   * An IP that logged in to the account before has its own count, so attackers cannot lock the owner out.
   */
  middleware.login = (account) => {
    if (typeof account !== 'function') throw new Error('botquest: login() needs a function that returns the account name');
    return mark(async function botquestLogin(req, res, next) {
      let allowed = true;
      try {
        const name = account(req);
        if (typeof name === 'string' && name) {
          const who = keys.tag('account', name.trim().toLowerCase());
          const home = keys.tag('home', `${who}|${network(clientIp(req))}`);
          const known = homes.has(home) || Boolean(store && Number(await store.get(`home:${home}`)));
          const counter = known ? homes.touch(home, () => ({})) : accounts.touch(who, () => ({}));
          const key = `account:${known ? home : who}`;
          const remember = () => {
            homes.touch(home, () => ({}));
            if (store) {
              store.giveBack(key);
              store.set(`home:${home}`, 1, HOME_DAYS * DAY / 1000);
            }
          };
          allowed = !(store && await store.spent(key, accountTries, ID_WINDOW / 1000)) &&
            mayLogin([[counter, accountTries]], res, Date.now(), remember);
          if (!allowed) tally('limited');
        }
      } catch (err) {
        onError(err);
      }
      if (allowed || mode === 'log') return next();
      return tooMany(req, res, 600);
    }, 'login');
  };

  /**
   * Access control for one route: `check(req)` must return true for the record's owner.
   * Unlike the rest of BotQuest this is enforced in log mode too, and an error means "no".
   */
  middleware.owner = (check) => {
    if (typeof check !== 'function') throw new Error('botquest: owner() needs a function');
    return mark(async function botquestOwner(req, res, next) {
      let allowed = false;
      try {
        allowed = (await check(req)) === true;
      } catch (err) {
        onError(err);
      }
      return allowed ? next() : refuse(req, res);
    }, 'owner');
  };

  return middleware;
}

module.exports = { botquest, redisStore, turnstile, webhook, fileHistory, audit };

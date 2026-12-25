'use strict';
const crypto = require('node:crypto');
const { buildTraps, matchTrap, looksLikeAttack } = require('./traps');
const { createKeys } = require('./keys');
const { createQuest } = require('./quest');
const { createReport } = require('./report');

const MINUTE = 60_000;
const SUSPICIOUS = 50; // weak score at which rate limiting starts
const IDLE_GAP = 5 * MINUTE; // longer silences do not count as wasted time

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

/**
 * Another website can make a visitor's browser request a trap (for example with an <img>).
 * Browsers label those requests, and prefetches, so they do not get the visitor flagged.
 */
function deliberate(req) {
  const h = req.headers;
  if (h['sec-purpose'] || h.purpose === 'prefetch') return false;
  if (['cross-site', 'same-site'].includes(h['sec-fetch-site'])) return false;
  const dest = h['sec-fetch-dest'];
  return !dest || dest === 'document' || dest === 'empty';
}

function botquest(options = {}) {
  const {
    mode = 'log',
    secret = crypto.randomBytes(32).toString('hex'),
    traps: trapOptions,
    allow = () => false,
    key: visitorKey = (req) => `${req.ip || req.socket.remoteAddress}|${req.headers['user-agent'] || ''}`,
    flagMinutes = 60,
    suspiciousLimit = 30,
    busyLimit = 300,
    delayMs = 500,
    maxDelayed = 50,
    maxVisitors = 10_000,
    onEvent = () => {},
    onError = (err) => console.error('botquest:', err),
  } = options;

  if (mode !== 'log' && mode !== 'protect') throw new Error('botquest: mode must be "log" or "protect"');
  if (typeof secret !== 'string' || secret.length < 16) {
    throw new Error('botquest: secret must be at least 16 characters');
  }

  const traps = buildTraps(trapOptions);
  const keys = createKeys(secret);
  const quest = createQuest(keys);
  const visitors = new Recent(maxVisitors);
  const bots = new Recent(1000);
  const totals = { requests: 0, trapHits: 0, quested: 0, limited: 0 };
  const trapCounts = {};
  const conflicts = new Set();
  let delayed = 0;

  function emit(event) {
    try { onEvent(event); } catch (err) { onError(err); }
  }

  function addWeak(visitor, points, now) {
    const minutes = (now - visitor.weakAt) / MINUTE;
    visitor.weak = Math.max(0, visitor.weak - minutes * 10) + points;
    visitor.weakAt = now;
  }

  function track(world, level, req, now) {
    const bot = bots.touch(world, () => ({
      level: 0, requests: 0, wastedMs: 0, last: now,
      userAgent: String(req.headers['user-agent'] || '').slice(0, 200),
    }));
    if (now - bot.last < IDLE_GAP) bot.wastedMs += now - bot.last;
    bot.last = now;
    bot.requests += 1;
    if (level > bot.level) {
      bot.level = level;
      emit({ type: 'level', bot: world, level });
    }
  }

  function send(req, res, reply) {
    const finish = () => {
      if (res.destroyed || res.headersSent) return;
      res.statusCode = reply.status;
      res.setHeader('Content-Type', `${reply.type}; charset=utf-8`);
      res.setHeader('Cache-Control', 'no-store');
      res.setHeader('Content-Length', Buffer.byteLength(reply.body));
      res.end(req.method === 'HEAD' ? undefined : reply.body);
    };
    // Only a limited number of slow replies, so the quest cannot tie up the server.
    if (delayMs <= 0 || delayed >= maxDelayed) return finish();
    delayed += 1;
    let open = true;
    const release = () => { if (open) { open = false; delayed -= 1; } };
    const timer = setTimeout(() => { release(); finish(); }, delayMs);
    res.once('close', () => { clearTimeout(timer); release(); });
  }

  /** Records the request and decides: undefined (pass), "limit" or a quest reply. */
  function inspect(req, res) {
    if (allow(req)) return undefined;
    const now = Date.now();
    const url = req.originalUrl || req.url;
    const [path, search = ''] = url.split(/\?(.*)/s);
    totals.requests += 1;

    const id = String(visitorKey(req));
    const visitor = visitors.touch(id, () => ({
      flaggedUntil: 0, weak: 0, weakAt: now, windowAt: now, count: 0,
    }));
    if (now - visitor.windowAt >= MINUTE) { visitor.windowAt = now; visitor.count = 0; }
    visitor.count += 1;

    // Strong evidence: a trap, or a key that only exists in the fake world.
    const trap = matchTrap(traps, path);
    const fakeKey = keys.find(`${req.headers['x-api-key'] || ''} ${req.headers.authorization || ''} ${search}`);
    if (trap) {
      totals.trapHits += 1;
      trapCounts[trap.path] = (trapCounts[trap.path] || 0) + 1;
    }
    if ((trap || fakeKey) && deliberate(req)) {
      if (visitor.flaggedUntil <= now) {
        emit({ type: 'caught', bot: keys.world(id), reason: trap ? `trap ${trap.path}` : 'fake key', mode });
      }
      visitor.flaggedUntil = now + flagMinutes * MINUTE;
    }

    // Weak evidence: only ever leads to rate limiting.
    if (looksLikeAttack(url)) addWeak(visitor, 25, now);
    if (visitor.count === busyLimit + 1) addWeak(visitor, SUSPICIOUS, now);

    const flagged = visitor.flaggedUntil > now;
    if (flagged || trap) {
      totals.quested += 1;
      if (mode === 'log') {
        if (trap) res.once('finish', () => { if (res.statusCode < 400) conflicts.add(trap.path); });
        return undefined;
      }
      const world = fakeKey ? fakeKey.world : keys.world(id);
      if (flagged) track(world, fakeKey ? fakeKey.level : 0, req, now);
      return quest({ path, query: new URLSearchParams(search), world, key: fakeKey });
    }

    addWeak(visitor, 0, now);
    if (visitor.weak >= SUSPICIOUS && visitor.count > suspiciousLimit) {
      totals.limited += 1;
      if (mode === 'protect') return 'limit';
    }
    // Many failed logins or missing pages look like scanning.
    res.once('finish', () => {
      if ([401, 403, 404].includes(res.statusCode)) addWeak(visitor, 5, Date.now());
    });
    return undefined;
  }

  function middleware(req, res, next) {
    let action;
    try {
      action = inspect(req, res);
    } catch (err) {
      onError(err); // never break the host app
      return next();
    }
    if (!action) return next();
    if (action === 'limit') {
      res.statusCode = 429;
      res.setHeader('Retry-After', '60');
      return res.end('Too Many Requests');
    }
    return send(req, res, action);
  }

  middleware.stats = () => ({
    mode,
    ...totals,
    traps: { ...trapCounts },
    conflicts: [...conflicts],
    scoreboard: [...bots]
      .map(([id, b]) => ({ id, level: b.level, wastedMs: b.wastedMs, requests: b.requests, userAgent: b.userAgent }))
      .sort((a, b) => b.level - a.level || b.wastedMs - a.wastedMs)
      .slice(0, 50),
  });
  middleware.report = (opts) => createReport(middleware.stats, opts);
  /** Lines to add to robots.txt so well-behaved crawlers stay out of the traps. */
  middleware.robots = () => `User-agent: *\n${traps.map((t) => `Disallow: ${t.path}`).join('\n')}\n`;

  return middleware;
}

module.exports = { botquest };

'use strict';

// Paths a normal visitor has no reason to request.
// `prefix: true` also matches anything that continues the path with "/" or ".".
const DEFAULT_TRAPS = [
  { path: '/.env', prefix: true },
  { path: '/.git', prefix: true },
  { path: '/.aws', prefix: true },
  { path: '/wp-admin', prefix: true },
  { path: '/wp-login.php' },
  { path: '/xmlrpc.php' },
  { path: '/phpmyadmin', prefix: true },
  { path: '/actuator/env' },
  { path: '/backup.sql' },
  { path: '/api/v1/internal/users' },
];

// Weak evidence only: these can appear in honest input, so they never trigger the quest.
const ATTACK_PATTERN = /\.\.[/\\]|\bunion\s+(all\s+)?select\b|<script\b|\/etc\/passwd|\$\{jndi:/i;

function normalize(path) {
  let p = path;
  try { p = decodeURIComponent(p); } catch { /* keep the raw path */ }
  p = p.toLowerCase().replace(/\/{2,}/g, '/');
  return p.length > 1 ? p.replace(/\/$/, '') : p;
}

function buildTraps({ disable = [], add = [] } = {}) {
  const off = new Set(disable.map(normalize));
  const known = new Set(DEFAULT_TRAPS.map((t) => t.path));
  for (const p of off) {
    if (!known.has(p)) throw new Error(`botquest: cannot disable unknown trap "${p}"`);
  }
  for (const p of add) {
    if (typeof p !== 'string' || !p.startsWith('/') || normalize(p) === '/') {
      throw new Error('botquest: added traps must be paths such as "/old-admin"');
    }
  }
  return DEFAULT_TRAPS.filter((t) => !off.has(t.path))
    .concat(add.map((p) => ({ path: normalize(p) })));
}

function matchTrap(traps, path) {
  const p = normalize(path);
  return traps.find((t) => p === t.path ||
    (t.prefix && (p.startsWith(`${t.path}/`) || p.startsWith(`${t.path}.`))));
}

function looksLikeAttack(url) {
  let u = url;
  try { u = decodeURIComponent(url.replace(/\+/g, ' ')); } catch { /* keep the raw url */ }
  return ATTACK_PATTERN.test(u);
}

module.exports = { buildTraps, matchTrap, looksLikeAttack, normalize };

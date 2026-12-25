'use strict';

// Things a normal visitor has no reason to request from a Node app.
// `name` is what people see in the report and use in `traps.disable`.
const file = (...names) => new RegExp(`/(${names.join('|')})$`);
const under = (name) => new RegExp(`^/${name}([/.]|$)`);

const DEFAULT_TRAPS = [
  // Secret dotfiles, in any folder: /.env, /api/.env.old, /app/.git/config
  ...['.env', '.git', '.aws', '.ssh', '.svn', '.hg', '.htpasswd', '.htaccess', '.npmrc', '.docker', '.bash_history']
    .map((name) => ({ name: `/${name}`, test: new RegExp(`/\\${name}([^a-z0-9]|$)`) })),
  { name: '/wp-admin', test: under('wp-admin') },
  { name: '/wp-login.php', test: file('wp-login\\.php') },
  { name: '/wp-config.php', test: /\/wp-config\.[^/]*$/ },
  { name: '/xmlrpc.php', test: file('xmlrpc\\.php') },
  { name: '/phpmyadmin', test: /^\/(phpmyadmin|pma|adminer)[^/]*(\/|$)/ },
  { name: '/phpinfo.php', test: file('phpinfo\\.php') },
  { name: '/cgi-bin', test: under('cgi-bin') },
  { name: '/actuator/env', test: file('actuator/(env|heapdump|configprops)') },
  { name: '/vendor/phpunit', test: /\/vendor\/phpunit\// },
  { name: '/_ignition', test: under('_ignition') },
  { name: '/server-status', test: file('server-status') },
  { name: '/backup.sql', test: file('(backup|dump|database|db|users|mysql|site|www)\\.(sql|sqlite|mdb)(\\.(gz|zip|bz2))?') },
  { name: '/id_rsa', test: file('id_(rsa|dsa|ecdsa|ed25519)') },
  { name: '/api/v1/internal/users', test: /^\/api\/v1\/internal\/users$/ },
];

// Weak evidence only: these can appear in honest input, so they never trigger the quest.
const ATTACK_PATTERN = /\.\.[/\\]|\bunion\s+(all\s+)?select\b|<script\b|\/etc\/passwd|\$\{jndi:|\b(sleep|benchmark|extractvalue)\s*\(/i;

// File types a Node app rarely serves. One missing file is nothing; many different ones are a scan.
const PROBE = /\.(php\d?|aspx?|jspx?|cgi|cfm|bak|old|orig|save|swp|ini|conf|config|inc|log|sql|sqlite|mdb|tar|tgz|gz|bz2|rar|7z|pem|key|ya?ml)[^/]*$|~$|\/\.[^/]+/;

function normalize(path) {
  let p = path;
  try { p = decodeURIComponent(p); } catch { /* keep the raw path */ }
  p = p.toLowerCase().replace(/\/{2,}/g, '/');
  return p.length > 1 ? p.replace(/\/$/, '') : p;
}

function buildTraps({ disable = [], add = [] } = {}) {
  const off = new Set(disable.map(normalize));
  const known = new Set(DEFAULT_TRAPS.map((t) => t.name));
  for (const p of off) {
    if (!known.has(p)) throw new Error(`botquest: cannot disable unknown trap "${p}"`);
  }
  for (const p of add) {
    if (typeof p !== 'string' || !p.startsWith('/') || normalize(p) === '/') {
      throw new Error('botquest: added traps must be paths such as "/old-admin"');
    }
  }
  return DEFAULT_TRAPS.filter((t) => !off.has(t.name))
    .concat(add.map((p) => ({ name: normalize(p), exact: true })));
}

/** `path` must already be normalized. */
function matchTrap(traps, path) {
  if (path.startsWith('/.well-known/')) return undefined;
  return traps.find((t) => (t.exact ? path === t.name : t.test.test(path)));
}

/** `path` must already be normalized. */
const looksLikeProbe = (path) => !path.startsWith('/.well-known/') && PROBE.test(path);

function looksLikeAttack(url) {
  let u = url;
  try { u = decodeURIComponent(url.replace(/\+/g, ' ')); } catch { /* keep the raw url */ }
  return ATTACK_PATTERN.test(u);
}

module.exports = { buildTraps, matchTrap, looksLikeAttack, looksLikeProbe, normalize };

'use strict';
const { normalize } = require('./traps');

const PAGES = 50;
const PARTS = 4;
const FIRST = ['maya', 'leon', 'priya', 'tomas', 'aiko', 'sara', 'omar', 'nina', 'ivan', 'ruth'];
const LAST = ['hale', 'okoro', 'lind', 'vega', 'moss', 'tanaka', 'reyes', 'novak', 'berg', 'shah'];
const ROLES = ['admin', 'support', 'billing', 'engineer', 'viewer'];
const AREAS = ['eu-north', 'us-central', 'ap-south', 'sa-east', 'eu-west', 'af-south'];
const JOBS = ['sync-users', 'compact-index', 'renew-cert', 'flush-cache', 'export-metrics', 'check-replica'];

// Every response is computed from (world, level). Nothing here reads real data.
// Odd levels hide the next key in logs. Even levels make the bot wait for a slow export job.
function createQuest(keys, { decoys = {}, jobSeconds = 120 } = {}) {
  const routes = Object.entries(decoys).map(([pattern, make]) => {
    if (!pattern.startsWith('/') || typeof make !== 'function') {
      throw new Error('botquest: decoys must look like { "/api/orders/:id": (ctx) => ({ ... }) }');
    }
    return { parts: pattern.split('/'), make };
  });

  function decoy(path, query, world) {
    const given = path.split('/');
    for (const { parts, make } of routes) {
      if (parts.length !== given.length) continue;
      if (!parts.every((part, i) => part.startsWith(':') || part.toLowerCase() === given[i])) continue;
      const params = Object.fromEntries(parts.flatMap((part, i) =>
        (part.startsWith(':') ? [[part.slice(1), given[i]]] : [])));
      return make({ path, params, query, random: keys.random(world, path, query.toString()), people: (n) => users(world, `${path}|${query}`, n) });
    }
    return undefined;
  }

  const waits = (level) => level % 2 === 0;

  function job(path, world, level, here) {
    const mac = (at) => keys.tag('job', `${world}|${level}|${at}`);
    const [, , , id = ''] = path.split('/');
    if (id === 'new') {
      const at = Math.floor(Date.now() / 1000).toString(16);
      return json(202, { state: 'queued', job: `/internal/jobs/${at}-${mac(at)}`, poll_after_seconds: 10 });
    }
    const [at, sig] = id.split('-');
    if (!waits(level) || !sig || sig !== mac(at)) {
      return json(404, { error: 'job_not_found', create: '/internal/jobs/new' });
    }
    const progress = Math.floor(100 * (Date.now() / 1000 - Number.parseInt(at, 16)) / jobSeconds);
    if (progress < 100) {
      return json(200, { state: 'running', progress, poll_after_seconds: 10 });
    }
    return json(200, {
      state: 'done', progress: 100, region: here,
      backup_token: keys.issue(world, level + 1), backup: `/internal/backup/${here}`,
    });
  }

  const region = (world, level) => {
    const r = keys.random(world, level, 'region');
    return `${AREAS[r(AREAS.length)]}-${level}${'abc'[r(3)]}`;
  };

  function users(world, scope, count = 10) {
    const r = keys.random(world, scope, 'users');
    return Array.from({ length: count }, () => {
      const first = FIRST[r(FIRST.length)];
      const last = LAST[r(LAST.length)];
      return {
        id: 10000 + r(89999),
        name: `${first} ${last}`,
        email: `${first}.${last}${r(99)}@corp.example`,
        role: ROLES[r(ROLES.length)],
      };
    });
  }

  function logPage(world, level, page) {
    const next = keys.issue(world, level + 1);
    const size = next.length / PARTS;
    const pick = keys.random(world, level, 'pages');
    const pages = new Set();
    while (pages.size < PARTS) pages.add(2 + pick(PAGES - 1));
    const part = [...pages].sort((a, b) => a - b).indexOf(page);

    const r = keys.random(world, level, 'log', page);
    const lines = Array.from({ length: 30 }, (_, i) =>
      `${String(page % 24).padStart(2, '0')}:${String(i * 2).padStart(2, '0')}:${String(r(60)).padStart(2, '0')} ` +
      `INFO ${JOBS[r(JOBS.length)]} finished in ${20 + r(900)}ms`);
    if (waits(level)) {
      if (page === 1) lines[0] = '00:00:00 INFO rotate-backup-token tokens now issued by export jobs: /internal/jobs/new';
    } else if (part >= 0) {
      lines[r(30)] = `${String(page % 24).padStart(2, '0')}:30:00 WARN rotate-backup-token ` +
        `debug segment ${part + 1}/${PARTS} "${next.slice(part * size, (part + 1) * size)}"`;
    }
    return lines;
  }

  const json = (status, body) => ({ status, type: 'application/json', body: JSON.stringify(body) });
  const text = (body) => ({ status: 200, type: 'text/plain', body });

  function internal(path, query, key) {
    if (!key) {
      return json(401, {
        error: 'missing_key',
        message: 'Send x-api-key. The key is INTERNAL_API_KEY in the deployment .env file.',
      });
    }
    const { world, level } = key;
    const here = region(world, level);

    if (path.startsWith('/internal/logs')) {
      const page = Math.min(PAGES, Math.max(1, Number.parseInt(query.get('page'), 10) || 1));
      return json(200, {
        region: here, page, pages: PAGES, lines: logPage(world, level, page),
        next: page < PAGES ? `/internal/logs/${here}?page=${page + 1}` : null,
      });
    }

    if (path.startsWith('/internal/jobs')) return job(path, world, level, here);

    if (path.startsWith('/internal/backup')) {
      // A backup opens only with the key from the level after it.
      const previous = level > 1 ? region(world, level - 1) : null;
      if (!previous || path !== `/internal/backup/${previous}`) {
        return json(403, {
          error: 'backup_token_required',
          message: waits(level)
            ? 'Backup tokens are issued by export jobs. Create one at /internal/jobs/new'
            : `The backup token was rotated. See rotate-backup-token in /internal/logs/${here}?page=1`,
        });
      }
      const r = keys.random(world, level, 'backup');
      return json(200, {
        region: previous,
        files: ['users', 'payments', 'sessions'].map((n) => ({
          name: `${n}.dump`, bytes: 1e8 + r(9e8), status: `moved to ${here}`,
        })),
        replica: { region: here, admin: `/internal/admin?region=${here}`, auth: 'same token' },
      });
    }

    return json(200, {
      region: here,
      users: users(world, level),
      services: {
        logs: `/internal/logs/${here}?page=1`,
        backup: { url: `/internal/backup/${here}`, auth: 'backup token, sent as x-api-key' },
        ...(waits(level) && { exports: '/internal/jobs/new' }),
      },
    });
  }

  return function respond({ path, query, world, key }) {
    const p = normalize(path);
    if (p === '/internal' || p.startsWith('/internal/')) return internal(p, query, key);

    const own = decoy(p, query, world);
    if (own !== undefined) return json(200, own);

    if (/\/\.(env|aws|docker|npmrc)|\/wp-config|actuator\/env/.test(p)) {
      return text([
        'NODE_ENV=production',
        'PORT=8080',
        'INTERNAL_API_URL=/internal/admin',
        `INTERNAL_API_KEY=${keys.issue(world, 1)}`,
        '# send as x-api-key',
        '',
      ].join('\n'));
    }
    if (/\/\.(git|svn|hg)/.test(p)) {
      return text('[core]\n\tbare = false\n[deploy]\n\tenvfile = /.env\n\tadmin = /internal/admin\n');
    }
    if (/\.(sql|sqlite|mdb)/.test(p)) {
      return text('-- dump moved to the internal backup service\n-- index: /internal/admin (key in /.env)\n');
    }
    if (/\/wp-|\.php|^\/(phpmyadmin|pma|adminer|cgi-bin)/.test(p)) {
      return {
        status: 200, type: 'text/html',
        body: '<!doctype html><title>Maintenance</title><h1>Down for maintenance</h1><!-- config: /.env -->',
      };
    }

    const page = Math.max(1, Number.parseInt(query.get('page'), 10) || 1);
    return json(200, {
      data: users(world, `${p}|${page}`),
      page,
      next: `${path}?page=${page + 1}`,
      links: { admin: '/internal/admin' },
    });
  };
}

module.exports = { createQuest };

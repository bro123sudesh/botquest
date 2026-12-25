'use strict';
const { normalize } = require('./traps');

const PAGES = 50;
const PARTS = 4;
const FIRST = ['maya', 'leon', 'priya', 'tomas', 'aiko', 'sara', 'omar', 'nina', 'ivan', 'ruth'];
const LAST = ['hale', 'okoro', 'lind', 'vega', 'moss', 'tanaka', 'reyes', 'novak', 'berg', 'shah'];
const ROLES = ['admin', 'support', 'billing', 'engineer', 'viewer'];
const AREAS = ['eu-north', 'us-central', 'ap-south', 'sa-east', 'eu-west', 'af-south'];
// Address parts that sound like a list of things. Anything else gets a normal 404.
const PEOPLE = /^(users?|customers?|accounts?|members?|employees?|admins?|people|profiles?|contacts?)$/;
const THINGS = /^(orders?|invoices?|payments?|transactions?|subscriptions?|carts?|tickets?|messages?|sessions?|files?|documents?|reports?)$/;
const JOBS = ['sync-users', 'compact-index', 'renew-cert', 'flush-cache', 'export-metrics', 'check-replica'];

// Every response is computed from (world, level). Nothing here reads real data.
// Odd levels hide the next key in logs. Even levels make the bot wait for a slow export job.
function createQuest(keys, { decoys = {}, jobSeconds = 120, linkBase = '/internal-archive' } = {}) {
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
    if (!waits(level)) {
      return json(403, { error: 'exports_disabled', message: `This key is for region ${here}, which has no export jobs` });
    }
    if (id === 'new') {
      const at = Math.floor(Date.now() / 1000).toString(16);
      return json(202, { state: 'queued', job: `/internal/jobs/${at}-${mac(at)}`, poll_after_seconds: 10 });
    }
    const [at, sig] = id.split('-');
    if (!sig || sig !== mac(at)) {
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
  const page404 = (method, path) => ({ // looks like Express's own 404
    status: 404, type: 'text/html',
    headers: { 'Content-Security-Policy': "default-src 'none'", 'X-Content-Type-Options': 'nosniff' },
    body: '<!DOCTYPE html>\n<html lang="en">\n<head>\n<meta charset="utf-8">\n<title>Error</title>\n</head>\n<body>\n' +
      `<pre>Cannot ${method} ${path.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`)}</pre>\n</body>\n</html>\n`,
  });

  /** Thousands of linked pages for crawlers, laid out by month, with notes that lead agents on. */
  function archive(path, world) {
    if (path.endsWith('/deploy-notes.txt')) {
      return text('Deploy notes\n\n- staging config is still copied to /.env on release, remove before launch\n' +
        '- admin API lives at /internal/admin, needs INTERNAL_API_KEY\n- nightly backups: see services in the admin API\n');
    }
    const folder = path.startsWith(`${linkBase}/`) ? path.split('/').slice(0, 3).join('/') : linkBase;
    const page = (title, links) => ({
      status: 200, type: 'text/html',
      body: `<!doctype html><title>${title}</title><h1>${title}</h1><ul>${links
        .map(([href, name]) => `<li><a href="${folder}/${href}">${name}</a></li>`).join('')}</ul>`,
    });
    const [, year, month, file] = /\/(20\d\d)-(0[1-9]|1[0-2])(\/[^/]*)?$/.exec(path) || [];
    if (!year) {
      const years = Array.from({ length: 6 }, (_, i) => `${2025 - i}-12`);
      return page('Archive', [['deploy-notes.txt', 'deploy-notes.txt'], ...years.map((y) => [y, `${y}/`])]);
    }
    const here = `${year}-${month}`;
    if (file) {
      return { status: 200, type: 'text/csv', body: ['id,name,email', ...users(world, path, 20).map((u) => `${u.id},${u.name},${u.email}`), ''].join('\n') };
    }
    const r = keys.random(world, here, 'archive');
    const before = month === '01' ? `${year - 1}-12` : `${year}-${String(month - 1).padStart(2, '0')}`;
    return page(here, [
      ...Array.from({ length: 4 + r(5) }, () => `contacts-${1000 + r(9000)}.csv`).map((n) => [`${here}/${n}`, n]),
      ...(year > 2005 ? [[before, 'Previous month']] : []),
    ]);
  }

  /** Lists and records that behave like a small, ordinary API. */
  function collection(path, query, world) {
    const parts = path.split('/');
    const last = parts.at(-1);
    const isKind = (part) => PEOPLE.test(part) || THINGS.test(part);
    const pagesOf = (kind) => 40 + keys.random(world, kind, 'size')(400);
    const record = (kind, id) => {
      const [person] = users(world, `${kind}|${id}`, 1);
      if (PEOPLE.test(kind)) return { ...person, id };
      const r = keys.random(world, kind, id, 'record');
      return {
        id, status: ['open', 'paid', 'closed'][r(3)], total: 5 + r(400),
        created_at: new Date(Date.UTC(2025, r(12), 1 + r(28), r(24), r(60))).toISOString(),
        customer: { id: person.id, name: person.name, email: person.email },
      };
    };

    if (isKind(last)) {
      const pages = pagesOf(last);
      const page = Math.max(1, Number.parseInt(query.get('page'), 10) || 1);
      const first = (page - 1) * 10;
      return json(200, {
        data: page > pages ? [] : Array.from({ length: 10 }, (_, i) => record(last, first + i + 1)),
        page, pages, next: page < pages ? `${path}?page=${page + 1}` : null,
      });
    }
    const kind = parts.at(-2) || '';
    if (!isKind(kind)) return undefined;
    if (!/^\d{1,9}$/.test(last)) return json(400, { error: 'Invalid id' });
    const id = Number(last);
    if (id < 1 || id > pagesOf(kind) * 10) return json(404, { error: 'Not found' });
    return json(200, record(kind, id));
  }

  function internal(path, query, key, sentKey) {
    if (!key && sentKey) {
      return json(401, { error: 'invalid_key', message: 'Key not recognised. Keys start with itk_ and have 28 characters.' });
    }
    if (!key) {
      return json(401, {
        error: 'missing_key',
        message: 'x-api-key header required (INTERNAL_API_KEY)',
      });
    }
    const { world, level } = key;
    const here = region(world, level);
    const asked = query.get('region');
    if (asked && asked !== here) return json(403, { error: 'wrong_region', message: `This key is for region ${here}` });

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

  return function respond({ method = 'GET', path, query, world, key, sentKey = false, trapped = false }) {
    const p = normalize(path);
    if (p === '/internal' || p.startsWith('/internal/')) return internal(p, query, key, sentKey);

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

    if (p === linkBase || p.startsWith(`${linkBase}/`)) return archive(p, world);
    if (!['GET', 'HEAD'].includes(method)) {
      return /log-?in|sign-?in|auth|session|token/.test(p)
        ? json(401, { error: 'Invalid email or password' })
        : json(403, { error: 'Forbidden' });
    }
    return collection(p, query, world) || (trapped ? archive(p, world) : page404(method, path));
  };
}

module.exports = { createQuest };

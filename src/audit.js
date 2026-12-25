'use strict';
const { MARK } = require('./marks');

const MOUNT = Symbol.for('botquest.mount');
const LOGIN = /log-?in|sign-?in|authenticate|(?:\/token$)/i;
const SENSITIVE = /(^|\/)(admin|debug|internal|metrics|private|backup|config)(\/|$)/i;
const shape = (path) => path.replace(/:\w+/g, ':id').replace(/\/$/, '').toLowerCase();

/** Express 4 keeps a mount path only as a pattern. Express 5 does not keep it, see rememberMounts(). */
function mountOf(layer) {
  if (layer[MOUNT] !== undefined) return layer[MOUNT];
  if (!layer.regexp) return layer.slash ? '' : '/(unknown)';
  if (layer.regexp.fast_slash) return '';
  let i = 0;
  return layer.regexp.source
    .replace('\\/?(?=\\/|$)', '')
    .replace(/^\^/, '')
    .replace(/\(\?:(?:\\\/)?\(\[\^\\?\/\]\+\?\)\)|\(\?:\(\[\^\\?\/\]\+\?\)\)/g, () => `/:${layer.keys?.[i++]?.name || 'id'}`)
    .replace(/\\(.)/g, '$1');
}

/** Must run before the app is loaded. */
function rememberMounts(express) {
  const proto = typeof express.Router.prototype?.use === 'function' ? express.Router.prototype : express.Router;
  const use = proto.use;
  proto.use = function rememberingUse(...args) {
    const before = this.stack.length;
    const result = use.apply(this, args);
    const first = args[0];
    let mount = '';
    if (typeof first === 'string') mount = first.replace(/\/$/, '');
    else if (first instanceof RegExp || (Array.isArray(first) && typeof first[0] === 'string')) mount = `/(${first})`;
    for (const layer of this.stack.slice(before)) layer[MOUNT] = mount;
    return result;
  };
}

/** Lists risky routes of an Express app. It reads the route table and sends no requests. */
function audit(app, { public: open = [] } = {}) {
  const stack = (app?._router || (app?.stack ? app : app?.router))?.stack;
  if (!stack) throw new Error('botquest: audit() needs an Express app with routes');
  const reviewed = new Set(open.map(shape));
  const findings = [];
  let routes = 0;
  let main = null;
  const add = (level, method, path, problem) => findings.push({ level, method, path, problem });

  function checkRoute(route, prefix) {
    for (const own of [route.path].flat()) {
      const path = `${prefix}${own === '/' && prefix ? '' : own}`;
      const methods = [...new Set(route.stack.map((l) => (l.method || 'all').toUpperCase()))];
      for (const method of methods) {
        routes += 1;
        const handlers = route.stack.filter((l) => !l.method || l.method.toUpperCase() === method).map((l) => l.handle);
        // Only a guard in front of the last handler protects it.
        const kinds = handlers.map((h, i) => (i < handlers.length - 1 || h[MARK]?.kind === 'report') && h[MARK]?.kind);
        if (kinds.includes('report')) continue;
        if (!main) add('medium', method, path, 'runs before BotQuest, so traps and limits do not cover it');
        if (reviewed.has(shape(path))) continue;
        if (/[:*]|\(/.test(path.replace('/(unknown)', '')) && !kinds.includes('owner') && !kinds.includes('signed')) {
          if (main?.idLimits.some((p) => shape(p) === shape(path))) {
            add('medium', method, path, 'has only an ID limit; add guard.owner() or guard.signed()');
          } else {
            add('high', method, path, 'no ownership check found; add guard.owner() or guard.signed(), or list it as public');
          }
        }
        if (['POST', 'ALL'].includes(method) && LOGIN.test(path)) {
          if (!kinds.includes('login')) add('medium', method, path, 'looks like a login; add guard.login()');
          if (main && !main.loginPaths.some((p) => shape(p) === shape(path))) add('medium', method, path, 'looks like a login; add it to loginPaths');
        }
        if (SENSITIVE.test(path)) add('review', method, path, 'sounds internal; make sure only the right people can open it');
      }
    }
  }

  function walk(layers, prefix) {
    for (const layer of layers) {
      const info = layer.handle?.[MARK];
      if (layer.route) checkRoute(layer.route, prefix);
      else if (info?.kind === 'main') main = info;
      else if (layer.handle?.stack) walk(layer.handle.stack, prefix + mountOf(layer));
      else if (layer.name === 'mounted_app') add('review', '-', `${prefix}${mountOf(layer)}`, 'separate app; audit it on its own');
    }
  }
  walk(stack, '');
  if (!main) {
    findings.splice(0, Infinity, { level: 'medium', method: '-', path: '-', problem: 'app.use(botquest(...)) was not found' },
      ...findings.filter((f) => !f.problem.startsWith('runs before')));
  }
  const order = ['high', 'medium', 'review'];
  findings.sort((a, b) => order.indexOf(a.level) - order.indexOf(b.level));
  return { routes, findings };
}

module.exports = { audit, rememberMounts };

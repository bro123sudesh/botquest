'use strict';

const ID = /^(\d+|[0-9a-f]{24}|[0-9a-f]{8}-[0-9a-f-]{27})$/;

/** Turns { '/api/orders/:id': 5 } into a lookup from a normalized path to its rule. */
function buildIdRules(limits = {}) {
  const rules = Object.entries(limits).map(([pattern, value]) => {
    const { visitor, network = visitor, total = Infinity } = typeof value === 'number' ? { visitor: value } : value || {};
    const parts = pattern.replace(/\/$/, '').split('/').map((p) => (p.startsWith(':') ? p : p.toLowerCase()));
    if (!pattern.startsWith('/') || !parts.some((p) => p.startsWith(':')) || 
        ![visitor, network, total].every((n) => n >= 1)) {
      throw new Error('botquest: idLimits must look like { "/api/orders/:id": 5 } or { "/api/orders/:id": { visitor: 5, network: 10, total: 100 } }');
    }
    return { pattern, parts, visitor, network, total, everyone: {} };
  });
  return (path) => {
    const given = path.split('/');
    return rules.find(({ parts }) => parts.length === given.length &&
      parts.every((part, i) => (part.startsWith(':') ? given[i] !== '' : part === given[i])));
  };
}

/** '/api/orders/1007' becomes '/api/orders/:id'. Returns undefined when there is no id. */
function idTemplate(path) {
  let found = false;
  const template = path.split('/').map((part) => (ID.test(part) ? (found = true, ':id') : part)).join('/');
  return found ? template : undefined;
}

module.exports = { buildIdRules, idTemplate };

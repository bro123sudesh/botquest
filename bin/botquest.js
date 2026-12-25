#!/usr/bin/env node
'use strict';
const path = require('node:path');
const { createRequire } = require('node:module');
const { pathToFileURL } = require('node:url');
const { parseArgs } = require('node:util');
const { audit, rememberMounts } = require('../src/audit');

const HELP = `Usage: botquest audit <file> [--public <route>]... [--json]

Lists risky routes of an Express app. The file must export the app
(module.exports = app, or export default app). It is loaded, so its
startup code runs; use test settings, not production ones.

  --public <route>  a route that is meant to be public, e.g. /products/:id
  --json            print the result as JSON

Exits with 1 when there is a high finding, so it can run in CI.`;

async function run() {
  const { values, positionals } = parseArgs({
    allowPositionals: true,
    options: {
      public: { type: 'string', multiple: true, default: [] },
      json: { type: 'boolean' },
      help: { type: 'boolean', short: 'h' },
    },
  });
  const [command, name] = positionals;
  if (values.help || command !== 'audit' || !name) {
    console.log(HELP);
    return values.help ? 0 : 2;
  }
  const file = path.resolve(name);
  rememberMounts(createRequire(file)('express'));
  const loaded = await import(pathToFileURL(file));
  const app = [loaded.default, loaded.app, loaded.default?.app, loaded.default?.default]
    .find((a) => typeof a === 'function' && typeof a.use === 'function');
  if (!app) throw new Error(`${name} does not export an Express app`);

  const result = audit(app, { public: values.public });
  if (values.json) {
    console.log(JSON.stringify(result, null, 2));
  } else {
    for (const f of result.findings) console.log(`${f.level.toUpperCase().padEnd(7)} ${f.method.padEnd(6)} ${f.path}\n        ${f.problem}`);
    const count = (level) => result.findings.filter((f) => f.level === level).length;
    console.log(`${result.findings.length ? '\n' : ''}${result.routes} routes checked: ${count('high')} high, ${count('medium')} medium, ${count('review')} to review.`);
    console.log('This finds missing checks. It cannot tell whether a check you wrote is correct.');
  }
  return result.findings.some((f) => f.level === 'high') ? 1 : 0;
}

run().then((code) => process.exit(code), (err) => {
  console.error(`botquest: ${err.message}`);
  process.exit(2);
});

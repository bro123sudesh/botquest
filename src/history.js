'use strict';
const fs = require('node:fs');
const path = require('node:path');

const DAY = 86_400_000;

/** Keeps the report in one JSON file, readable only by the user that runs the app. */
function fileHistory(file) {
  if (typeof file !== 'string' || !file) throw new Error('botquest: fileHistory() needs a file name');
  let last = Promise.resolve();
  return {
    load() {
      try {
        return JSON.parse(fs.readFileSync(file, 'utf8'));
      } catch (err) {
        if (err.code === 'ENOENT') return null;
        throw err;
      }
    },
    save(data) {
      const text = JSON.stringify(data);
      last = last.catch(() => {}).then(async () => {
        await fs.promises.mkdir(path.dirname(file), { recursive: true });
        const temporary = `${file}.${process.pid}.tmp`;
        await fs.promises.writeFile(temporary, text, { mode: 0o600 });
        await fs.promises.rename(temporary, file); // never leaves half a file behind
      });
      return last;
    },
  };
}

/** Forgets old bots and days, and removes IP addresses sooner than the rest. */
function prune({ bots, days }, { keepDays, ipDays }, now = Date.now()) {
  for (const [id, bot] of bots) {
    if (now - bot.last > keepDays * DAY) bots.delete(id);
    else if (now - bot.last > ipDays * DAY) delete bot.ip;
  }
  const oldest = new Date(now - keepDays * DAY).toISOString().slice(0, 10);
  for (const day of days.keys()) if (day < oldest) days.delete(day);
}

const numbers = (from) => Object.entries(from || {}).filter(([, n]) => Number.isFinite(n) && n >= 0);

function restore(saved, { totals, reasons, traps, bots, days }) {
  if (!saved || saved.version !== 1) return;
  for (const [name, n] of numbers(saved.totals)) if (Object.hasOwn(totals, name)) totals[name] = n;
  for (const [name, n] of numbers(saved.reasons)) reasons[name] = n;
  for (const [name, n] of numbers(saved.traps)) traps[name] = n;
  for (const [day, counts] of saved.days || []) if (/^\d{4}-\d\d-\d\d$/.test(day)) days.set(day, Object.fromEntries(numbers(counts)));
  for (const [id, bot] of saved.bots || []) {
    if (Number.isFinite(bot?.last)) bots.touch(String(id), () => ({ level: 0, requests: 0, wastedMs: 0, ...bot }));
  }
}

module.exports = { fileHistory, prune, restore };

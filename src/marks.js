'use strict';

// Lets `botquest audit` recognise BotQuest's own handlers inside an app.
const MARK = Symbol.for('botquest.handler');
const mark = (handler, kind, info = {}) => Object.defineProperty(handler, MARK, { value: { kind, ...info } });

module.exports = { MARK, mark };

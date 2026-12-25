'use strict';
const express = require('express');
const { botquest } = require('../src');

const app = express();
const guard = botquest({
  mode: process.env.BOTQUEST_MODE || 'log',
  onEvent: (e) => console.log('[botquest]', e),
});

// The report comes first, so you can still open it if you trigger a trap yourself.
if (process.env.BOTQUEST_PASSWORD) {
  app.get('/botquest', guard.report({ password: process.env.BOTQUEST_PASSWORD }));
}
app.use(guard);
app.get('/robots.txt', (req, res) => res.type('text').send(guard.robots()));
app.get('/', (req, res) => res.send('Hello, human!'));
app.get('/api/users', (req, res) => res.json([{ id: 1, name: 'Real user' }]));

if (require.main === module) app.listen(3000, () => console.log('http://localhost:3000'));
module.exports = app;

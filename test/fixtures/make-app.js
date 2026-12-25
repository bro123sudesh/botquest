'use strict';
// A small app with good and bad routes, used by the audit tests.
module.exports = (express) => {
  const { botquest } = require('../../src');
  const guard = botquest({ idLimits: { '/api/invoices/:id': 5 }, loginPaths: ['/api/login'], secret: 'a-secret-for-this-test' });
  const ok = (req, res) => res.json({});
  const app = express();
  app.get('/early/:id', ok);
  app.get('/botquest', guard.report({ password: 'correct-horse-battery' }));
  app.use(guard);
  app.get('/', ok);
  app.get('/products/:id', ok);
  app.post('/api/login', guard.login((req) => req.body.email), ok);
  app.post('/signin', ok);
  app.get('/admin', ok);
  const api = express.Router();
  api.get('/orders/:id', guard.owner(() => true), ok);
  api.get('/invoices/:id', ok);
  api.route('/users/:id').get(guard.owner(() => true), ok).delete(ok);
  api.get('/late/:id', ok, guard.owner(() => true));
  api.get('/files/:id', guard.signed(), ok);
  app.use('/api', api);
  app.use('/shops/:shop', express.Router().get('/staff', ok));
  app.use('/other', express());
  return app;
};

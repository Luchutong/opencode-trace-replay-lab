'use strict';

const querystring = require('querystring');

function queryMiddleware() {
  return function parseQuery(req, _res, next) {
    if (!req.query) {
      const rawUrl = req.url || '';
      const qIndex = rawUrl.indexOf('?');
      if (qIndex === -1) {
        req.query = Object.create(null);
      } else {
        const parsed = querystring.parse(rawUrl.slice(qIndex + 1));
        req.query = Object.assign(Object.create(null), parsed);
      }
    }
    next();
  };
}

module.exports = queryMiddleware;

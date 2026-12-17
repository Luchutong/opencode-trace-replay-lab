'use strict';

const http = require('node:http');
const { readJsonBody, sendJson } = require('./httpUtil');
const { handleWebTransfer } = require('./web/transfer');
const { handleApiTransfer } = require('./api/transfer');

function createGatewayServer(store, authenticator) {
  return http.createServer(async (req, res) => {
    const actorId = authenticator.verify(req.headers.authorization || '');
    if (!actorId) {
      sendJson(res, 401, { error: 'Authentication required' });
      return;
    }

    const urlPath = (req.url || '/').split('?')[0];
    if (req.method === 'GET' && urlPath === '/health') {
      sendJson(res, 200, { ok: true, actorId });
      return;
    }

    if (req.method === 'POST' && (urlPath === '/web/projects/transfer' || urlPath === '/api/v1/projects/transfer')) {
      let body;
      try {
        body = await readJsonBody(req);
      } catch (err) {
        sendJson(res, 400, { error: err.message });
        return;
      }
      if (urlPath === '/web/projects/transfer') {
        handleWebTransfer(store, actorId, body, res);
      } else {
        handleApiTransfer(store, actorId, body, res);
      }
      return;
    }

    sendJson(res, 404, { error: 'Route not found' });
  });
}

module.exports = { createGatewayServer };

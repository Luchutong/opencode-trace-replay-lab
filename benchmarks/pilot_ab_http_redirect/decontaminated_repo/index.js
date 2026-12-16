'use strict';

const EventEmitter = require('events');
const serviceProto = require('./src/app');
const Router = require('./src/router');
const Route = require('./src/route');
const incomingProto = require('./src/incoming');
const replyProto = require('./src/reply');
const queryMiddleware = require('./src/middleware/query');

function createService() {
  const service = function dispatch(req, res, next) {
    service.handle(req, res, next);
  };

  Object.assign(service, EventEmitter.prototype, serviceProto);

  service.request = Object.create(incomingProto, {
    service: { configurable: true, enumerable: true, writable: true, value: service },
  });
  service.reply = Object.create(replyProto, {
    service: { configurable: true, enumerable: true, writable: true, value: service },
  });

  service.init();
  return service;
}

createService.Router = Router;
createService.Route = Route;
createService.service = serviceProto;
createService.request = incomingProto;
createService.reply = replyProto;
createService.query = queryMiddleware;

module.exports = createService;

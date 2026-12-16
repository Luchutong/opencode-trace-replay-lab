'use strict';

function contextMiddleware(service) {
  return function initContext(req, res, next) {
    req.reply = res;
    res.req = req;
    req.next = next;

    Object.setPrototypeOf(req, service.request);
    Object.setPrototypeOf(res, service.reply);

    res.locals = res.locals || Object.create(null);
    next();
  };
}

module.exports = contextMiddleware;

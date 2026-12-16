'use strict';

const Layer = require('./layer');
const Route = require('./route');

class Router {
  constructor(options) {
    const opts = options || {};
    this.caseSensitive = Boolean(opts.caseSensitive);
    this.strict = Boolean(opts.strict);
    this.stack = [];
  }

  use(pathOrFn, fn) {
    let mountPath = '/';
    let handler = pathOrFn;
    if (typeof pathOrFn === 'string') {
      mountPath = pathOrFn;
      handler = fn;
    }
    const layer = new Layer(mountPath, {
      sensitive: this.caseSensitive,
      strict: false,
      end: false,
    }, handler);
    layer.route = undefined;
    this.stack.push(layer);
    return this;
  }

  route(pathPattern) {
    const route = new Route(pathPattern);
    const layer = new Layer(pathPattern, {
      sensitive: this.caseSensitive,
      strict: this.strict,
      end: true,
    }, route.dispatch.bind(route));
    layer.route = route;
    this.stack.push(layer);
    return route;
  }

  handle(req, res, done) {
    const stack = this.stack;
    let idx = 0;

    const reqPath = (req.url || '/').split('?')[0];

    const next = (err) => {
      if (idx >= stack.length) {
        done(err);
        return;
      }
      const layer = stack[idx];
      idx += 1;

      if (!layer.match(reqPath)) {
        next(err);
        return;
      }

      if (layer.route && !layer.route.handlesMethod(req.method)) {
        next(err);
        return;
      }

      req.params = Object.assign({}, layer.params);
      res.next = next;

      if (err) {
        layer.handleError(err, req, res, next);
      } else {
        layer.handleRequest(req, res, next);
      }
    };

    next();
  }
}

module.exports = Router;

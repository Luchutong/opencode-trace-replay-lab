'use strict';

const Layer = require('./layer');

const SUPPORTED_METHODS = ['get', 'post', 'put', 'patch', 'delete', 'head', 'options'];

class Route {
  constructor(pathPattern) {
    this.path = pathPattern;
    this.stack = [];
    this.methods = Object.create(null);
  }

  handlesMethod(method) {
    const normalized = String(method || 'get').toLowerCase();
    if (normalized === 'head' && !this.methods.head && this.methods.get) {
      return true;
    }
    return Boolean(this.methods[normalized] || this.methods._all);
  }

  dispatch(req, res, done) {
    let idx = 0;
    const stack = this.stack;
    const method = String(req.method || 'GET').toLowerCase();

    const next = (err) => {
      if (idx >= stack.length) {
        done(err);
        return;
      }
      const layer = stack[idx];
      idx += 1;

      if (
        layer.method &&
        layer.method !== method &&
        !(method === 'head' && !this.methods.head && layer.method === 'get')
      ) {
        next(err);
        return;
      }
      if (err) {
        layer.handleError(err, req, res, next);
      } else {
        layer.handleRequest(req, res, next);
      }
    };

    next();
  }
}

for (const method of SUPPORTED_METHODS) {
  Route.prototype[method] = function registerMethod() {
    for (const handler of arguments) {
      if (typeof handler !== 'function') {
        throw new TypeError('Route handler must be a function');
      }
      const layer = new Layer('/', {}, handler);
      layer.method = method;
      this.methods[method] = true;
      this.stack.push(layer);
    }
    return this;
  };
}

module.exports = Route;

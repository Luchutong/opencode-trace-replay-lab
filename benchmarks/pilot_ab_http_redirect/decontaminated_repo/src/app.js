'use strict';

const http = require('http');
const Router = require('./router');
const TemplateRegistry = require('./views');
const contextMiddleware = require('./middleware/context');
const queryMiddleware = require('./middleware/query');
const { compileEtagStrategy, compileProxyTrust } = require('./helpers');

const serviceProto = {};

serviceProto.init = function init() {
  this.settings = Object.create(null);
  this.locals = Object.create(null);
  this.engines = Object.create(null);
  this.mountpath = '/';
  this._router = null;

  this.set('env', process.env.NODE_ENV || 'development');
  this.set('etag', 'weak');
  this.set('trust proxy', false);
  this.set('views', process.cwd() + '/views');
};

serviceProto.lazyRouter = function lazyRouter() {
  if (!this._router) {
    this._router = new Router({
      caseSensitive: this.enabled('case sensitive routing'),
      strict: this.enabled('strict routing'),
    });
    this._router.use(queryMiddleware());
    this._router.use(contextMiddleware(this));
  }
};

serviceProto.set = function set(key, value) {
  if (arguments.length === 1) {
    return this.settings[key];
  }
  this.settings[key] = value;

  if (key === 'etag') {
    this.settings['etag fn'] = compileEtagStrategy(value);
  } else if (key === 'trust proxy') {
    this.settings['trust proxy fn'] = compileProxyTrust(value);
  }
  return this;
};

serviceProto.get = function get(key) {
  if (arguments.length === 1) {
    return this.settings[key];
  }
  this.lazyRouter();
  const route = this._router.route(key);
  route.get(...Array.from(arguments).slice(1));
  return this;
};

serviceProto.post = function post(routePath) {
  this.lazyRouter();
  const route = this._router.route(routePath);
  route.post(...Array.from(arguments).slice(1));
  return this;
};

serviceProto.enabled = function enabled(key) {
  return Boolean(this.settings[key]);
};

serviceProto.enable = function enable(key) {
  return this.set(key, true);
};

serviceProto.disable = function disable(key) {
  return this.set(key, false);
};

serviceProto.use = function use(pathOrFn) {
  this.lazyRouter();
  let mountPath = '/';
  let handlers = Array.from(arguments);

  if (typeof pathOrFn === 'string') {
    mountPath = pathOrFn;
    handlers = handlers.slice(1);
  }

  for (const fn of handlers) {
    this._router.use(mountPath, fn);
  }
  return this;
};

serviceProto.engine = function engine(ext, renderFn) {
  const key = ext.startsWith('.') ? ext : '.' + ext;
  this.engines[key] = renderFn;
  return this;
};

serviceProto.render = function render(name, options, callback) {
  const registry = new TemplateRegistry({
    root: this.get('views'),
    engines: this.engines,
    defaultEngine: this.get('view engine'),
  });
  registry.render(name, options, callback);
};

serviceProto.handle = function handle(req, res, out) {
  const done = out || ((err) => {
    if (err) {
      res.statusCode = err.statusCode || 500;
      res.setHeader('Content-Type', 'text/plain; charset=utf-8');
      res.end(err.message || 'Internal Server Error');
    } else if (!res.writableEnded) {
      res.statusCode = 404;
      res.setHeader('Content-Type', 'text/plain; charset=utf-8');
      res.end('Not Found');
    }
  });

  if (!this._router) {
    done();
    return;
  }
  this._router.handle(req, res, done);
};

serviceProto.listen = function listen() {
  const server = http.createServer(this);
  return server.listen(...arguments);
};

module.exports = serviceProto;

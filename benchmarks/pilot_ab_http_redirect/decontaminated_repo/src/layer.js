'use strict';

class Layer {
  constructor(pattern, options, handler) {
    this.handle = handler;
    this.name = handler.name || '<anonymous>';
    this.params = undefined;
    this.path = undefined;
    this.pattern = pattern;
    this.options = options || {};
    this.keys = [];
    this.regexp = compilePattern(pattern, this.options, this.keys);
  }

  match(reqPath) {
    if (!reqPath) {
      this.params = undefined;
      this.path = undefined;
      return false;
    }
    if (this.pattern === '/' && this.options.end === false) {
      this.params = {};
      this.path = '';
      return true;
    }
    const result = this.regexp.exec(reqPath);
    if (!result) {
      this.params = undefined;
      this.path = undefined;
      return false;
    }
    this.path = result[0];
    this.params = {};
    for (let i = 1; i < result.length; i += 1) {
      const key = this.keys[i - 1];
      if (key && result[i] !== undefined) {
        try {
          this.params[key] = decodeURIComponent(result[i]);
        } catch (_err) {
          this.params[key] = result[i];
        }
      }
    }
    return true;
  }

  handleRequest(req, res, next) {
    if (this.handle.length > 3) {
      next();
      return;
    }
    try {
      this.handle(req, res, next);
    } catch (err) {
      next(err);
    }
  }

  handleError(err, req, res, next) {
    if (this.handle.length !== 4) {
      next(err);
      return;
    }
    try {
      this.handle(err, req, res, next);
    } catch (nextErr) {
      next(nextErr);
    }
  }
}

function compilePattern(pattern, options, keys) {
  const escaped = String(pattern || '/')
    .replace(/[.+*?^${}()|[\]\\]/g, '\\$&')
    .replace(/:([A-Za-z0-9_]+)/g, (_m, name) => {
      keys.push(name);
      return '([^/]+)';
    });
  const suffix = options.end === false ? '(?:/|$)' : (options.strict ? '$' : '/?$');
  const flags = options.sensitive ? '' : 'i';
  return new RegExp('^' + escaped + suffix, flags);
}

module.exports = Layer;

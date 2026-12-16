'use strict';

const fs = require('fs');
const path = require('path');

class TemplateRegistry {
  constructor(options) {
    const opts = options || {};
    this.root = path.resolve(opts.root || process.cwd());
    this.engines = opts.engines || Object.create(null);
    this.defaultEngine = opts.defaultEngine || '';
  }

  resolveTemplate(name) {
    let fileName = String(name || '');
    let ext = path.extname(fileName);
    if (!ext && this.defaultEngine) {
      ext = this.defaultEngine.startsWith('.') ? this.defaultEngine : '.' + this.defaultEngine;
      fileName += ext;
    }
    const candidate = path.resolve(this.root, fileName);
    if (candidate !== this.root && !candidate.startsWith(this.root + path.sep)) {
      throw new Error('Template path escapes configured views root');
    }
    if (!fs.existsSync(candidate)) {
      throw new Error('Template not found: ' + fileName);
    }
    return { fullPath: candidate, ext };
  }

  render(name, context, callback) {
    let resolved;
    try {
      resolved = this.resolveTemplate(name);
    } catch (err) {
      callback(err);
      return;
    }
    const engineFn = this.engines[resolved.ext];
    if (typeof engineFn !== 'function') {
      callback(new Error('No template engine registered for extension: ' + resolved.ext));
      return;
    }
    engineFn(resolved.fullPath, context, callback);
  }
}

module.exports = TemplateRegistry;

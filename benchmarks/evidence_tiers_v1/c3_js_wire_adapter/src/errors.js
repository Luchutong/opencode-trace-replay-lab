'use strict';

class WireClientError extends Error {
  constructor(message, code, options, response) {
    super(message);
    this.name = 'WireClientError';
    this.code = code || 'WIRE_REQUEST_ERROR';
    this.options = options || null;
    this.response = response || null;
  }
}

module.exports = { WireClientError };

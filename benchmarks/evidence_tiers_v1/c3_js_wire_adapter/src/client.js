'use strict';

const { mergeOptions } = require('./config');
const { HookPipeline } = require('./hooks');
const { executeWebRequest } = require('./adapters/webAdapter');

class WireClient {
  constructor(initialOptions) {
    this.baseOptions = mergeOptions({}, initialOptions);
    this.beforeRequest = new HookPipeline();
    this.afterResponse = new HookPipeline();
  }

  async send(requestOptions) {
    const merged = mergeOptions(this.baseOptions, requestOptions);
    const prepared = await this.beforeRequest.run(merged);
    const response = await executeWebRequest(prepared);
    return this.afterResponse.run(response);
  }

  get(url, options) {
    return this.send({ ...(options || {}), method: 'GET', url });
  }

  post(url, body, options) {
    return this.send({ ...(options || {}), method: 'POST', url, body });
  }
}

module.exports = { WireClient };

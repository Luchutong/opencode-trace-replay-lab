'use strict';

class HookPipeline {
  constructor() {
    this.steps = [];
  }

  register(fn) {
    if (typeof fn !== 'function') {
      throw new TypeError('Hook must be a function');
    }
    const id = this.steps.length;
    this.steps.push(fn);
    return id;
  }

  unregister(id) {
    if (id >= 0 && id < this.steps.length) {
      this.steps[id] = null;
    }
  }

  async run(initialValue) {
    let current = initialValue;
    for (const step of this.steps) {
      if (typeof step !== 'function') {
        continue;
      }
      current = await step(current);
    }
    return current;
  }
}

module.exports = { HookPipeline };

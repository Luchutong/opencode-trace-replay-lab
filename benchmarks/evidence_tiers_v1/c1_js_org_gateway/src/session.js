'use strict';

const crypto = require('node:crypto');

class TokenAuthenticator {
  constructor(secretKey) {
    if (!secretKey || typeof secretKey !== 'string') {
      throw new Error('Signing key is required');
    }
    this.secretKey = secretKey;
  }

  issue(userId, ttlSeconds) {
    const exp = Math.floor(Date.now() / 1000) + (ttlSeconds || 3600);
    const payload = Buffer.from(JSON.stringify({ sub: userId, exp }), 'utf8').toString('base64url');
    const sig = this._sign(payload);
    return payload + '.' + sig;
  }

  verify(authHeader) {
    if (typeof authHeader !== 'string' || !authHeader.startsWith('Bearer ')) {
      return null;
    }
    const raw = authHeader.slice('Bearer '.length).trim();
    const parts = raw.split('.');
    if (parts.length !== 2) {
      return null;
    }
    const [payload, sig] = parts;
    const expected = this._sign(payload);
    const sigBuf = Buffer.from(sig, 'utf8');
    const expBuf = Buffer.from(expected, 'utf8');
    if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
      return null;
    }
    try {
      const parsed = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
      if (!parsed || typeof parsed.sub !== 'string' || typeof parsed.exp !== 'number') {
        return null;
      }
      if (parsed.exp < Math.floor(Date.now() / 1000)) {
        return null;
      }
      return parsed.sub;
    } catch {
      return null;
    }
  }

  _sign(payload) {
    return crypto.createHmac('sha256', this.secretKey).update(payload).digest('base64url');
  }
}

module.exports = { TokenAuthenticator };

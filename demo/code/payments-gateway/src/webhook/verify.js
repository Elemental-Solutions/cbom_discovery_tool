// Checks the signature on webhooks from the payment provider.
const crypto = require('crypto');

function verify(body, signature, secret) {
  const expected = crypto.createHmac('sha1', secret).update(body).digest('hex');
  return crypto.timingSafeEqual(Buffer.from(expected), Buffer.from(signature));
}

function cacheKey(body) {
  return crypto.createHash('md5').update(body).digest('hex');
}

module.exports = { verify, cacheKey };

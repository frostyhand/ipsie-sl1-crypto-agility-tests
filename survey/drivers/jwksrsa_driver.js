const fc = require('./fakeclock.cjs');
const loop = require('./loop.cjs');
const jwksClient = require('jwks-rsa');
const jwt = require('jsonwebtoken');
const version = require('jwks-rsa/package.json').version;
const client = jwksClient({ jwksUri: process.env.JWKS_URL }); // library defaults
loop(async (msg) => {
  if (msg.op === 'ping') return { ok: true, fake: true, version };
  if (msg.op === 'advance') { fc.advance(msg.ms); return { ok: true }; }
  try {
    const { kid } = jwt.decode(msg.token, { complete: true }).header;
    const key = await client.getSigningKey(kid);
    jwt.verify(msg.token, key.getPublicKey(), { audience: process.env.AUD, algorithms: ['RS256'] });
    return { ok: true };
  } catch (e) { return { ok: false, error: `${e.name}: ${e.message}`.slice(0, 200) }; }
});

const fc = require('./fakeclock.cjs');
const loop = require('./loop.cjs');
const { JwtVerifier } = require('aws-jwt-verify');
const version = JSON.parse(require("fs").readFileSync(require("path").join(__dirname, "..", "node_modules", "aws-jwt-verify", "package.json"))).version;
const verifier = JwtVerifier.create({ issuer: process.env.ISSUER, audience: process.env.AUD, jwksUri: process.env.JWKS_URL }); // defaults
loop(async (msg) => {
  if (msg.op === 'ping') return { ok: true, fake: true, version };
  if (msg.op === 'advance') { fc.advance(msg.ms); return { ok: true }; }
  try { await verifier.verify(msg.token); return { ok: true }; }
  catch (e) { return { ok: false, error: `${e.name}: ${e.message}`.slice(0, 200) }; }
});

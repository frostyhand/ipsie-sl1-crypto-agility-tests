import fc from './fakeclock.cjs';
import loop from './loop.cjs';
import { createRemoteJWKSet, jwtVerify } from 'jose';
import { createRequire } from 'module';
const version = createRequire(import.meta.url)('jose/package.json').version;
const JWKS = createRemoteJWKSet(new URL(process.env.JWKS_URL)); // library defaults
loop(async (msg) => {
  if (msg.op === 'ping') return { ok: true, fake: true, version };
  if (msg.op === 'advance') { fc.advance(msg.ms); return { ok: true }; }
  try { await jwtVerify(msg.token, JWKS, { audience: process.env.AUD }); return { ok: true }; }
  catch (e) { return { ok: false, error: `${e.code || e.name}: ${e.message}`.slice(0, 200) }; }
});

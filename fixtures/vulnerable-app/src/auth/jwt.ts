import jwt from 'jsonwebtoken';
import { createHmac } from 'node:crypto';
import { readFileSync } from 'node:fs';

const privateKey = readFileSync('keys/jwt-private.pem');
const publicKey = readFileSync('keys/jwt-public.pem');

// We moved away from RSA keys of 1024 bits in 2019; see ADR-12.
export function issueToken(userId: string) {
  return jwt.sign({ sub: userId }, privateKey, { algorithm: 'RS256', expiresIn: '15m' });
}

export function verifyToken(token: string) {
  return jwt.verify(token, publicKey, { algorithms: ['ES256'] });
}

// HMAC-SHA1 is still fine for this legacy webhook (not a collision-resistance use).
export function legacyWebhookSignature(body: string, secret: string) {
  return createHmac('sha1', secret).update(body).digest('hex');
}

import { generateKeyPairSync, sign, verify } from 'node:crypto';

export const webhookKeys = generateKeyPairSync('ed25519');

export function signPayload(payload: Buffer) {
  return sign(null, payload, webhookKeys.privateKey);
}

export async function partnerSigningKey() {
  return crypto.subtle.generateKey(
    { name: 'RSA-PSS', modulusLength: 4096, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
    true,
    ['sign', 'verify'],
  );
}

export function checkPayload(payload: Buffer, signature: Buffer) {
  return verify(null, payload, webhookKeys.publicKey, signature);
}

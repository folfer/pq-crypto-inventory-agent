const crypto = require('node:crypto');

function makeServiceKeys() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
  return { publicKey, privateKey };
}

function makeDeviceKeys() {
  return crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
}

function sessionKeyAgreement(peerPublicKey) {
  const ecdh = crypto.createECDH('prime256v1');
  ecdh.generateKeys();
  return ecdh.computeSecret(peerPublicKey);
}

function legacyDh() {
  const dh = crypto.createDiffieHellman(2048);
  return dh.generateKeys();
}

function wrapDataKey(recipientPublicKey, dataKey) {
  return crypto.publicEncrypt({ key: recipientPublicKey, oaepHash: 'sha256' }, dataKey);
}

function cacheKey(input) {
  return crypto.createHash('md5').update(input).digest('hex');
}

function contentHash(input) {
  return crypto.createHash('sha256').update(input).digest('hex');
}

function encryptLegacy(key, iv, data) {
  const cipher = crypto.createCipheriv('des-ede3-cbc', key, iv);
  return Buffer.concat([cipher.update(data), cipher.final()]);
}

function encryptModern(key, iv, data) {
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  return Buffer.concat([cipher.update(data), cipher.final()]);
}

async function browserCompatibleKeys() {
  return crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-384' }, true, ['deriveBits']);
}

function configurableKeys(settings) {
  const alg = settings.keyType; // 'rsa' in production config
  return crypto.generateKeyPairSync(alg, { modulusLength: 3072 });
}

module.exports = { makeServiceKeys, makeDeviceKeys, sessionKeyAgreement, legacyDh, wrapDataKey, cacheKey, contentHash, encryptLegacy, encryptModern, browserCompatibleKeys, configurableKeys };

// Detection rules: one regex per API pattern, run line by line on comment-stripped source.
// `pick` maps the first capture group (lower-cased) to an algorithm family and usage.

export type Lang = 'js' | 'ts' | 'py' | 'php' | 'java' | 'go';
export type Family = 'RSA' | 'EC' | 'ECDSA' | 'ECDH' | 'EdDSA' | 'DSA' | 'DH' | 'MD5' | 'SHA-1' | 'DES' | '3DES' | 'AES-128';
export type Use = 'keygen' | 'key-exchange' | 'encryption' | 'signature' | 'hash' | 'cipher';
export type Hit = { family: Family; use: Use; variant?: string };

export type Rule = {
  id: string;
  langs: Lang[];
  re: RegExp; // must be global (matchAll)
  hit: Hit | Record<string, Hit>; // fixed, or keyed by capture group 1 (lower-cased)
  size?: RegExp; // key size, searched within +-3 lines; group 1
  curve?: RegExp; // curve name, same window; group 1
  skipIf?: RegExp; // same-line opt-out, e.g. usedforsecurity=False
};

const JS: Lang[] = ['js', 'ts'];
const ALL: Lang[] = ['js', 'ts', 'py', 'php', 'java', 'go'];
const h = (family: Family, use: Use, variant?: string): Hit => ({ family, use, variant });
const HASH = { md5: h('MD5', 'hash'), sha1: h('SHA-1', 'hash'), 'sha-1': h('SHA-1', 'hash'), sha: h('SHA-1', 'hash') };
const RSA_SIZE = /(?:modulusLength|key_size|private_key_bits['"]?\s*=>|\.initialize\(|GenerateKey\([^,]+,|RSA\.generate\()\s*[:=]?\s*(\d{3,5})/;
const CURVE = /(?:namedCurve:\s*['"]|ec\.|ECGenParameterSpec\(")([\w-]*(?:256|384|521|25519|448)\w*)/;

export const RULES: Rule[] = [
  // --- JavaScript / TypeScript: node:crypto, Web Crypto, JWT libraries, node-forge
  {
    id: 'js-keypair', langs: JS, re: /generateKeyPair(?:Sync)?\(\s*['"`]([\w-]+)['"`]/g, size: RSA_SIZE, curve: CURVE,
    hit: { rsa: h('RSA', 'keygen'), 'rsa-pss': h('RSA', 'signature', 'RSA-PSS'), ec: h('EC', 'keygen'), ed25519: h('EdDSA', 'signature', 'Ed25519'), ed448: h('EdDSA', 'signature', 'Ed448'), x25519: h('ECDH', 'key-exchange', 'X25519'), x448: h('ECDH', 'key-exchange', 'X448'), dsa: h('DSA', 'signature'), dh: h('DH', 'key-exchange') },
  },
  { id: 'js-ecdh', langs: JS, re: /\bcreateECDH\(/g, hit: h('ECDH', 'key-exchange') },
  { id: 'js-dh', langs: JS, re: /\b(?:createDiffieHellman|getDiffieHellman|createDiffieHellmanGroup)\(/g, hit: h('DH', 'key-exchange'), size: /createDiffieHellman\(\s*(\d{3,5})/ },
  { id: 'js-rsa-encrypt', langs: JS, re: /\b(?:publicEncrypt|privateDecrypt)\(/g, hit: h('RSA', 'encryption') },
  { id: 'js-hash', langs: JS, re: /\bcreateHash\(\s*['"`](md5|sha1|sha-1)['"`]/gi, hit: HASH },
  {
    id: 'js-cipher', langs: JS, re: /\bcreateCipheriv\(\s*['"`](des-ede3|des-ede|des|aes-?128)[\w-]*['"`]/gi,
    hit: { 'des-ede3': h('3DES', 'cipher'), 'des-ede': h('3DES', 'cipher'), des: h('DES', 'cipher'), 'aes-128': h('AES-128', 'cipher'), aes128: h('AES-128', 'cipher') },
  },
  {
    id: 'js-webcrypto', langs: JS, re: /\bname:\s*['"`](RSA-OAEP|RSA-PSS|RSASSA-PKCS1-v1_5|ECDSA|ECDH|Ed25519|X25519)['"`]/g, size: RSA_SIZE, curve: CURVE,
    hit: { 'rsa-oaep': h('RSA', 'encryption', 'RSA-OAEP'), 'rsa-pss': h('RSA', 'signature', 'RSA-PSS'), 'rsassa-pkcs1-v1_5': h('RSA', 'signature'), ecdsa: h('ECDSA', 'signature'), ecdh: h('ECDH', 'key-exchange'), ed25519: h('EdDSA', 'signature', 'Ed25519'), x25519: h('ECDH', 'key-exchange', 'X25519') },
  },
  { id: 'js-forge-rsa', langs: JS, re: /\bpki\.rsa\.generateKeyPair\(/g, hit: h('RSA', 'keygen'), size: /bits:\s*(\d{3,5})/ },

  // --- JWT algorithm names (any language)
  { id: 'jwt-alg', langs: ALL, re: /['"]((?:RS|PS|ES)(?:256|384|512))['"]/g, hit: Object.fromEntries(['256', '384', '512'].flatMap((n) => [[`rs${n}`, h('RSA', 'signature', `RS${n}`)], [`ps${n}`, h('RSA', 'signature', `PS${n}`)], [`es${n}`, h('ECDSA', 'signature', `ES${n}`)]])) },

  // --- Python: cryptography, PyCryptodome, hashlib
  { id: 'py-rsa', langs: ['py'], re: /\brsa\.generate_private_key\(/g, hit: h('RSA', 'keygen'), size: RSA_SIZE },
  { id: 'py-ec', langs: ['py'], re: /\bec\.generate_private_key\(/g, hit: h('EC', 'keygen'), curve: CURVE },
  { id: 'py-ecdh', langs: ['py'], re: /\bec\.ECDH\(\)/g, hit: h('ECDH', 'key-exchange') },
  { id: 'py-ecdsa', langs: ['py'], re: /\bec\.ECDSA\(/g, hit: h('ECDSA', 'signature') },
  { id: 'py-x25519', langs: ['py'], re: /\b(X25519|X448)PrivateKey\.generate\(/g, hit: { x25519: h('ECDH', 'key-exchange', 'X25519'), x448: h('ECDH', 'key-exchange', 'X448') } },
  { id: 'py-ed25519', langs: ['py'], re: /\b(Ed25519|Ed448)PrivateKey\.generate\(/g, hit: { ed25519: h('EdDSA', 'signature', 'Ed25519'), ed448: h('EdDSA', 'signature', 'Ed448') } },
  { id: 'py-dsa', langs: ['py'], re: /\bdsa\.generate_private_key\(/g, hit: h('DSA', 'signature') },
  { id: 'py-dh', langs: ['py'], re: /\bdh\.generate_parameters\(/g, hit: h('DH', 'key-exchange') },
  { id: 'py-oaep', langs: ['py'], re: /\b(?:padding\.OAEP|PKCS1_OAEP\.new)\(/g, hit: h('RSA', 'encryption', 'RSA-OAEP') },
  { id: 'py-pss', langs: ['py'], re: /\bpadding\.PSS\(/g, hit: h('RSA', 'signature', 'RSA-PSS') },
  { id: 'pycryptodome-rsa', langs: ['py'], re: /\bRSA\.generate\(/g, hit: h('RSA', 'keygen'), size: RSA_SIZE },
  { id: 'pycryptodome-dsa', langs: ['py'], re: /\bDSA\.generate\(/g, hit: h('DSA', 'signature') },
  { id: 'pycryptodome-ecc', langs: ['py'], re: /\bECC\.generate\(/g, hit: h('EC', 'keygen') },
  { id: 'pycryptodome-des', langs: ['py'], re: /\b(DES3|DES)\.new\(/g, hit: { des3: h('3DES', 'cipher'), des: h('DES', 'cipher') } },
  { id: 'py-3des', langs: ['py'], re: /\balgorithms\.TripleDES\(/g, hit: h('3DES', 'cipher') },
  { id: 'py-hashlib', langs: ['py'], re: /\bhashlib\.(?:new\(\s*['"])?(md5|sha1)\b/g, hit: HASH, skipIf: /usedforsecurity\s*=\s*False/ },

  // --- PHP: ext-openssl, hash functions, phpseclib
  {
    id: 'php-keytype', langs: ['php'], re: /\bOPENSSL_KEYTYPE_(RSA|EC|DSA|DH)\b/g, size: RSA_SIZE,
    hit: { rsa: h('RSA', 'keygen'), ec: h('EC', 'keygen'), dsa: h('DSA', 'signature'), dh: h('DH', 'key-exchange') },
  },
  { id: 'php-sign-hash', langs: ['php'], re: /\bOPENSSL_ALGO_(SHA1|MD5)\b/g, hit: HASH },
  { id: 'php-rsa-encrypt', langs: ['php'], re: /\bopenssl_(?:public|private)_encrypt\(/g, hit: h('RSA', 'encryption') },
  { id: 'php-hash-fn', langs: ['php'], re: /(?<![\w$>:\\])(md5|sha1)(?:_file)?\s*\(/gi, hit: HASH },
  { id: 'php-hash', langs: ['php'], re: /\bhash\(\s*['"](md5|sha1)['"]/gi, hit: HASH },
  {
    id: 'php-cipher', langs: ['php'], re: /\bopenssl_encrypt\([^;]*?['"](des-ede3|des-ede|des|aes-128)[\w-]*['"]/gi,
    hit: { 'des-ede3': h('3DES', 'cipher'), 'des-ede': h('3DES', 'cipher'), des: h('DES', 'cipher'), 'aes-128': h('AES-128', 'cipher') },
  },
  { id: 'phpseclib', langs: ['php'], re: /\b(RSA|EC|DSA)::createKey\(/g, hit: { rsa: h('RSA', 'keygen'), ec: h('EC', 'keygen'), dsa: h('DSA', 'signature') } },

  // --- Java: JCA
  {
    id: 'java-kpg', langs: ['java'], re: /\bKeyPairGenerator\.getInstance\(\s*"(RSA|EC|DSA|DH|DiffieHellman|Ed25519|Ed448|EdDSA|X25519|X448|XDH)"/g, size: RSA_SIZE, curve: CURVE,
    hit: { rsa: h('RSA', 'keygen'), ec: h('EC', 'keygen'), dsa: h('DSA', 'signature'), dh: h('DH', 'key-exchange'), diffiehellman: h('DH', 'key-exchange'), ed25519: h('EdDSA', 'signature', 'Ed25519'), ed448: h('EdDSA', 'signature', 'Ed448'), eddsa: h('EdDSA', 'signature'), x25519: h('ECDH', 'key-exchange', 'X25519'), x448: h('ECDH', 'key-exchange', 'X448'), xdh: h('ECDH', 'key-exchange', 'XDH') },
  },
  {
    id: 'java-ka', langs: ['java'], re: /\bKeyAgreement\.getInstance\(\s*"(ECDH|DH|DiffieHellman|X25519|X448|XDH)"/g,
    hit: { ecdh: h('ECDH', 'key-exchange'), dh: h('DH', 'key-exchange'), diffiehellman: h('DH', 'key-exchange'), x25519: h('ECDH', 'key-exchange', 'X25519'), x448: h('ECDH', 'key-exchange', 'X448'), xdh: h('ECDH', 'key-exchange', 'XDH') },
  },
  { id: 'java-sig', langs: ['java'], re: /\bSignature\.getInstance\(\s*"\w*?with(RSA|ECDSA|DSA)\w*"/gi, hit: { rsa: h('RSA', 'signature'), ecdsa: h('ECDSA', 'signature'), dsa: h('DSA', 'signature') } },
  { id: 'java-sig-eddsa', langs: ['java'], re: /\bSignature\.getInstance\(\s*"(Ed25519|Ed448|EdDSA)"/g, hit: h('EdDSA', 'signature') },
  { id: 'java-sig-hash', langs: ['java'], re: /"(SHA1|MD5)with/gi, hit: HASH },
  { id: 'java-cipher', langs: ['java'], re: /\bCipher\.getInstance\(\s*"(RSA|DESede|TripleDES|DES)[/"]/g, hit: { rsa: h('RSA', 'encryption'), desede: h('3DES', 'cipher'), tripledes: h('3DES', 'cipher'), des: h('DES', 'cipher') } },
  { id: 'java-digest', langs: ['java'], re: /\bMessageDigest\.getInstance\(\s*"(MD5|SHA-1|SHA1|SHA)"/g, hit: HASH },

  // --- Go: standard library
  { id: 'go-tls-curve', langs: ['go'], re: /\btls\.(X25519|CurveP256|CurveP384|CurveP521)\b/g, hit: { x25519: h('ECDH', 'key-exchange', 'X25519'), curvep256: h('ECDH', 'key-exchange', 'P-256'), curvep384: h('ECDH', 'key-exchange', 'P-384'), curvep521: h('ECDH', 'key-exchange', 'P-521') } },
  { id: 'go-rsa-keygen', langs: ['go'], re: /\brsa\.GenerateKey\(/g, hit: h('RSA', 'keygen'), size: RSA_SIZE },
  { id: 'go-rsa-encrypt', langs: ['go'], re: /\brsa\.(?:EncryptOAEP|EncryptPKCS1v15|DecryptOAEP|DecryptPKCS1v15)\(/g, hit: h('RSA', 'encryption') },
  { id: 'go-rsa-sign', langs: ['go'], re: /\brsa\.(?:SignPKCS1v15|SignPSS)\(/g, hit: h('RSA', 'signature') },
  { id: 'go-ecdsa', langs: ['go'], re: /\becdsa\.(?:GenerateKey|Sign|SignASN1)\(/g, hit: h('ECDSA', 'signature'), curve: /elliptic\.(P\d{3})\(/ },
  { id: 'go-ed25519', langs: ['go'], re: /\bed25519\.(?:GenerateKey|Sign|NewKeyFromSeed)\(/g, hit: h('EdDSA', 'signature', 'Ed25519') },
  { id: 'go-ecdh', langs: ['go'], re: /\becdh\.(X25519|P256|P384|P521)\(\)/g, hit: { x25519: h('ECDH', 'key-exchange', 'X25519'), p256: h('ECDH', 'key-exchange', 'P-256'), p384: h('ECDH', 'key-exchange', 'P-384'), p521: h('ECDH', 'key-exchange', 'P-521') } },
  { id: 'go-dsa', langs: ['go'], re: /\bdsa\.(?:GenerateKey|GenerateParameters)\(/g, hit: h('DSA', 'signature') },
  { id: 'go-hash', langs: ['go'], re: /\b(md5|sha1)\.(?:New|Sum)\(/g, hit: HASH },
  { id: 'go-des', langs: ['go'], re: /\bdes\.(NewTripleDESCipher|NewCipher)\(/g, hit: { newtripledescipher: h('3DES', 'cipher'), newcipher: h('DES', 'cipher') } },
];

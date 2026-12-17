import { randomUUID } from 'node:crypto';
import { basename } from 'node:path';
import type { Use } from './rules.ts';
import type { Finding, ScanResult } from './scanner.ts';

// CycloneDX 1.6 CBOM: one `cryptographic-asset` component per algorithm variant, with every
// place it occurs in `evidence.occurrences`. Validated against the official schema in the tests.

const PRIMITIVE: Record<Use, string> = { keygen: 'unknown', 'key-exchange': 'key-agree', encryption: 'pke', signature: 'signature', hash: 'hash', cipher: 'block-cipher' };
const FUNCTIONS: Record<Use, string[]> = { keygen: ['keygen'], 'key-exchange': ['keyderive'], encryption: ['encrypt'], signature: ['sign'], hash: ['digest'], cipher: ['encrypt'] };
// Classical security strength in bits (NIST SP 800-57 Part 1); only what we can tell from the code.
const CLASSICAL: Record<string, number> = { 'RSA-1024': 80, 'RSA-2048': 112, 'RSA-3072': 128, 'DH-2048': 112, 'P-256': 128, P256: 128, 'prime256v1': 128, SECP256R1: 128, 'P-384': 192, P384: 192, SECP384R1: 192, 'P-521': 256, X25519: 128, Ed25519: 128, DES: 56, '3DES': 112, 'AES-128': 128 };

export const assetName = (f: Pick<Finding, 'family' | 'variant' | 'keySize' | 'curve'>) =>
  [f.variant ?? f.family, f.keySize, f.variant ? undefined : f.curve].filter(Boolean).join('-');

export function toCbom(scan: ScanResult) {
  const groups = new Map<string, Finding[]>();
  for (const f of scan.findings) {
    const key = `${assetName(f)}|${PRIMITIVE[f.family === 'RSA' && f.use === 'keygen' ? 'encryption' : f.use]}`;
    groups.set(key, [...(groups.get(key) ?? []), f]);
  }
  const components = [...groups.entries()].map(([key, fs]) => {
    const f = fs[0]!;
    const name = assetName(f);
    const primitive = key.split('|')[1]!;
    const classical = CLASSICAL[name] ?? CLASSICAL[f.variant ?? ''] ?? CLASSICAL[f.curve ?? ''];
    return {
      type: 'cryptographic-asset',
      'bom-ref': `crypto/algorithm/${name.toLowerCase()}@${primitive}`,
      name,
      cryptoProperties: {
        assetType: 'algorithm',
        algorithmProperties: {
          primitive,
          ...(f.keySize ? { parameterSetIdentifier: String(f.keySize) } : {}),
          ...(f.curve ? { curve: f.curve } : {}),
          cryptoFunctions: [...new Set(fs.flatMap((x) => FUNCTIONS[x.use]))],
          ...(classical ? { classicalSecurityLevel: classical } : {}),
          nistQuantumSecurityLevel: f.family === 'AES-128' ? 1 : 0,
        },
      },
      evidence: { occurrences: fs.map((x) => ({ location: x.file, line: x.line, offset: x.column, additionalContext: x.snippet })) },
      properties: [
        { name: 'pqc:quantum-vulnerable', value: String(f.quantumVulnerable) },
        { name: 'pqc:severity', value: f.severity },
        { name: 'pqc:family', value: f.family },
      ],
    };
  });
  return {
    $schema: 'http://cyclonedx.org/schema/bom-1.6.schema.json',
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    serialNumber: `urn:uuid:${randomUUID()}`,
    version: 1,
    metadata: {
      timestamp: new Date().toISOString(),
      tools: { components: [{ type: 'application', name: 'pq-crypto-inventory-agent', version: '0.1.0' }] },
      component: { type: 'application', 'bom-ref': 'scanned-app', name: basename(scan.root) },
    },
    components,
  };
}

type AnyComponent = {
  type?: string;
  name?: string;
  cryptoProperties?: { assetType?: string; algorithmProperties?: { primitive?: string; nistQuantumSecurityLevel?: number } };
  evidence?: { occurrences?: { location?: string; line?: number }[] };
};
// Fallback for CBOMs (e.g. CBOMkit's) that omit nistQuantumSecurityLevel.
const QV_NAME = /\b(RSA|DSA|DH|ECDH|ECDSA|EdDSA|Ed25519|Ed448|X25519|X448|EC|secp\d+\w*|P-?(256|384|521)|prime256v1|brainpool\w*|RS\d{3}|PS\d{3}|ES\d{3})\b/i;

/** Summary of any CycloneDX CBOM: ours, or one produced by CBOMkit or another tool. */
export function summarizeCbom(bom: { specVersion?: string; components?: AnyComponent[] }) {
  const assets = (bom.components ?? []).filter((c) => c.type === 'cryptographic-asset');
  const rows = assets.map((c) => {
    const alg = c.cryptoProperties?.algorithmProperties;
    const occurrences = c.evidence?.occurrences ?? [];
    const qv = QV_NAME.test(c.name ?? '') && (alg?.nistQuantumSecurityLevel ?? 0) === 0;
    return { name: c.name ?? '?', assetType: c.cryptoProperties?.assetType ?? '?', primitive: alg?.primitive ?? '?', quantumVulnerable: qv, occurrences: occurrences.length, files: [...new Set(occurrences.map((o) => o.location))] };
  });
  const count = (key: (r: (typeof rows)[number]) => string) =>
    rows.reduce<Record<string, number>>((acc, r) => ({ ...acc, [key(r)]: (acc[key(r)] ?? 0) + r.occurrences }), {});
  return {
    specVersion: bom.specVersion,
    assets: rows.length,
    occurrences: rows.reduce((a, r) => a + r.occurrences, 0),
    quantumVulnerableOccurrences: rows.filter((r) => r.quantumVulnerable).reduce((a, r) => a + r.occurrences, 0),
    byPrimitive: count((r) => r.primitive),
    assetsByOccurrence: rows.sort((a, b) => b.occurrences - a.occurrences),
  };
}

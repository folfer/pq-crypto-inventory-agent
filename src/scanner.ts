import { readdir, readFile, stat } from 'node:fs/promises';
import { extname, join, relative } from 'node:path';
import { RULES, type Family, type Hit, type Lang, type Use } from './rules.ts';

export type Severity = 'critical' | 'high' | 'medium' | 'low';
export type Finding = {
  id: string;
  file: string; // relative to the scanned root
  line: number;
  column: number;
  lang: Lang;
  rule: string;
  family: Family;
  variant?: string;
  use: Use;
  keySize?: number;
  curve?: string;
  quantumVulnerable: boolean; // broken by Shor's algorithm on a large quantum computer
  severity: Severity;
  note?: string;
  snippet: string;
};
export type ScanResult = { root: string; filesScanned: number; findings: Finding[] };

const EXT: Record<string, Lang> = { '.js': 'js', '.mjs': 'js', '.cjs': 'js', '.jsx': 'js', '.ts': 'ts', '.tsx': 'ts', '.mts': 'ts', '.cts': 'ts', '.py': 'py', '.php': 'php', '.java': 'java', '.go': 'go' };
const SKIP_DIRS = new Set(['node_modules', '.git', 'vendor', 'dist', 'build', 'target', '__pycache__', '.venv', 'venv', '.next', 'coverage']);
const SHOR: Family[] = ['RSA', 'EC', 'ECDSA', 'ECDH', 'EdDSA', 'DSA', 'DH'];

/**
 * Blanks comments (and Python triple-quoted strings) while keeping string literals and
 * line numbers. A small state machine, not a parser: regex literals or heredocs can confuse it.
 */
export function stripComments(src: string, lang: Lang): string {
  const hash = lang === 'py' || lang === 'php';
  const slash = lang !== 'py';
  const blank = (s: string) => s.replace(/[^\n]/g, ' ');
  let out = '';
  let quote = '';
  for (let i = 0; i < src.length; ) {
    const c = src[i]!;
    if (quote) {
      if (c === '\\') {
        out += src.slice(i, i + 2);
        i += 2;
      } else {
        if (c === quote) quote = '';
        out += c;
        i++;
      }
      continue;
    }
    const three = src.slice(i, i + 3);
    let end = -1;
    if (lang === 'py' && (three === '"""' || three === "'''")) end = (src.indexOf(three, i + 3) + 1 || src.length - 2) + 2;
    else if ((slash && src.startsWith('//', i)) || (hash && c === '#')) end = src.indexOf('\n', i) >>> 0;
    else if (slash && src.startsWith('/*', i)) end = (src.indexOf('*/', i + 2) + 1 || src.length - 1) + 1;
    if (end >= 0) {
      end = Math.min(end, src.length);
      out += blank(src.slice(i, end));
      i = end;
      continue;
    }
    if (c === '"' || c === "'" || c === '`') quote = c;
    out += c;
    i++;
  }
  return out;
}

function severity(family: Family, use: Use, keySize?: number): { severity: Severity; note?: string } {
  if ((family === 'RSA' || family === 'DH' || family === 'DSA') && keySize && keySize < 2048)
    return { severity: 'critical', note: `${family}-${keySize} is already breakable classically` };
  if (SHOR.includes(family))
    return use === 'key-exchange' || use === 'encryption'
      ? { severity: 'critical', note: 'harvest-now-decrypt-later: recorded traffic/ciphertext can be decrypted later' }
      : { severity: 'high' };
  if (family === 'AES-128') return { severity: 'low', note: 'fine classically; CNSA 2.0 requires AES-256' };
  return { severity: 'medium', note: 'classically weak' };
}

export function scanSource(src: string, file: string, lang: Lang): Omit<Finding, 'id'>[] {
  const original = src.split('\n');
  const lines = stripComments(src, lang).split('\n');
  const window = (i: number, re?: RegExp) => (re ? lines.slice(Math.max(0, i - 3), i + 4).join('\n').match(re)?.[1] : undefined);
  const out: Omit<Finding, 'id'>[] = [];
  const seen = new Set<string>();
  lines.forEach((text, i) => {
    for (const rule of RULES) {
      if (!rule.langs.includes(lang) || rule.skipIf?.test(text)) continue;
      for (const m of text.matchAll(rule.re)) {
        const hit = (typeof rule.hit.family === 'string' ? rule.hit : (rule.hit as Record<string, Hit>)[(m[1] ?? '').toLowerCase()]) as Hit | undefined;
        if (!hit || seen.has(`${i}:${hit.family}`)) continue;
        seen.add(`${i}:${hit.family}`);
        const size = Number(window(i, hit.family === 'RSA' || hit.family === 'DH' ? rule.size : undefined)) || undefined;
        const curve = window(i, rule.curve);
        out.push({
          file, line: i + 1, column: (m.index ?? 0) + 1, lang, rule: rule.id, family: hit.family, variant: hit.variant, use: hit.use,
          keySize: size, curve, quantumVulnerable: SHOR.includes(hit.family), ...severity(hit.family, hit.use, size),
          snippet: original[i]!.trim().slice(0, 160),
        });
      }
    }
  });
  return out;
}

async function* walk(dir: string): AsyncGenerator<string> {
  for (const e of await readdir(dir, { withFileTypes: true })) {
    if (e.isDirectory() && !SKIP_DIRS.has(e.name)) yield* walk(join(dir, e.name));
    else if (e.isFile() && EXT[extname(e.name)]) yield join(dir, e.name);
  }
}

export async function scanRepo(root: string): Promise<ScanResult> {
  const findings: Omit<Finding, 'id'>[] = [];
  let filesScanned = 0;
  for await (const path of walk(root)) {
    if ((await stat(path)).size > 1_000_000) continue; // generated/minified bundles
    filesScanned++;
    findings.push(...scanSource(await readFile(path, 'utf8'), relative(root, path), EXT[extname(path)]!));
  }
  findings.sort((a, b) => a.file.localeCompare(b.file) || a.line - b.line);
  return { root, filesScanned, findings: findings.map((f, i) => ({ id: `F${String(i + 1).padStart(3, '0')}`, ...f })) };
}

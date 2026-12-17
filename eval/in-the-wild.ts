import { readdir, readFile, stat } from 'node:fs/promises';
import { extname, join } from 'node:path';
import { scanSource } from '../src/scanner.ts';

// Out-of-sample check: scan the third-party JS/TS already installed in node_modules (pinned by the
// lockfile) and print what was flagged per package. There is no ground truth here: label by hand.
const root = new URL('../node_modules/.pnpm/', import.meta.url).pathname;
const LANG = { '.js': 'js', '.mjs': 'js', '.cjs': 'js', '.ts': 'ts' } as const;
let files = 0;
const perPackage: Record<string, string[]> = {};
async function walk(dir: string): Promise<void> {
  for (const e of await readdir(dir, { withFileTypes: true })) {
    const p = join(dir, e.name);
    const lang = LANG[extname(e.name) as keyof typeof LANG];
    if (e.isDirectory()) await walk(p);
    else if (e.isFile() && lang && !e.name.endsWith('.d.ts') && (await stat(p)).size < 1_000_000) {
      files++;
      const rel = p.slice(root.length).replace(/^[^/]+\/node_modules\//, '');
      for (const f of scanSource(await readFile(p, 'utf8'), rel, lang)) (perPackage[rel.split('/').slice(0, rel.startsWith('@') ? 2 : 1).join('/')] ??= []).push(`${f.family.padEnd(6)} ${rel}:${f.line}  ${f.snippet.slice(0, 90)}`);
    }
  }
}
await walk(root);
console.log(`${files} files, ${Object.values(perPackage).flat().length} findings\n`);
for (const [pkg, rows] of Object.entries(perPackage)) console.log(`${pkg} (${rows.length})\n  ${rows.slice(0, 12).join('\n  ')}${rows.length > 12 ? '\n  ...' : ''}\n`);

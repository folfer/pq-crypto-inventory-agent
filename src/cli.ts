import { writeFile } from 'node:fs/promises';
import { parseArgs } from 'node:util';
import { toCbom } from './cbom.ts';
import { scanRepo } from './scanner.ts';

// pnpm scan <path> [--out cbom.json]   (deterministic, no LLM)
const { values, positionals } = parseArgs({ allowPositionals: true, options: { out: { type: 'string', default: 'cbom.json' } } });
const root = positionals[0];
if (!root) {
  console.error('usage: pnpm scan <path> [--out cbom.json]');
  process.exit(2);
}
const scan = await scanRepo(root);
await writeFile(values.out, JSON.stringify(toCbom(scan), null, 2));
for (const f of scan.findings)
  console.log(`${f.id}  ${f.severity.padEnd(8)} ${(f.variant ?? f.family).padEnd(10)} ${f.use.padEnd(12)} ${f.file}:${f.line}`);
const qv = scan.findings.filter((f) => f.quantumVulnerable).length;
console.log(`\n${scan.findings.length} findings in ${scan.filesScanned} files (${qv} quantum-vulnerable). CBOM written to ${values.out}`);

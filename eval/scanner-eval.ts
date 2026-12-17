import { scanRepo } from '../src/scanner.ts';
import { FIXTURE, TRUTH, key } from './ground-truth.ts';

// Deterministic: precision/recall of the scanner against the hand-written ground truth.
// A hit must match file, line and algorithm family.
export async function scannerEval() {
  const scan = await scanRepo(FIXTURE);
  const truth = new Set(TRUTH.map(key));
  const found = new Set(scan.findings.map(key));
  const tp = [...found].filter((k) => truth.has(k));
  const fp = [...found].filter((k) => !truth.has(k));
  const fn = [...truth].filter((k) => !found.has(k));
  const byLang = Object.entries(Object.groupBy(TRUTH, (t) => t.file.split('.').pop()!)).map(([lang, ts]) => {
    const hit = ts!.filter((t) => found.has(key(t))).length;
    return { lang, truth: ts!.length, found: hit };
  });
  return { tp: tp.length, fp, fn, precision: tp.length / found.size, recall: tp.length / truth.size, byLang };
}

if (process.argv[1]?.endsWith('scanner-eval.ts')) {
  const r = await scannerEval();
  console.log(`| Metric | Value |\n|---|---|\n| Ground-truth usages | ${TRUTH.length} |\n| True positives | ${r.tp} |\n| False positives | ${r.fp.length} |\n| False negatives | ${r.fn.length} |\n| Precision | ${(r.precision * 100).toFixed(1)}% |\n| Recall | ${(r.recall * 100).toFixed(1)}% |\n`);
  console.log('| Language (ext) | Planted | Found |\n|---|---|---|');
  for (const l of r.byLang) console.log(`| ${l.lang} | ${l.truth} | ${l.found} |`);
  if (r.fp.length) console.log('\nFalse positives:', r.fp);
  if (r.fn.length) console.log('\nFalse negatives:', r.fn);
}

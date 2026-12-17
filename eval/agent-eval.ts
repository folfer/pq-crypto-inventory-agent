import { mkdir, writeFile } from 'node:fs/promises';
import { parseArgs } from 'node:util';
import { renderReport, runAgent, type AgentResult, type Recommendation } from '../src/agent.ts';
import type { Finding } from '../src/scanner.ts';
import { FIXTURE, TRUTH, key } from './ground-truth.ts';

const RANK = { P0: 0, P1: 1, P2: 2, P3: 3 } as const;

/** Lookup-table recommender: what you get from family + usage alone, with no model and no context. */
export function baseline(findings: Finding[]): Recommendation[] {
  return findings.map((f) => {
    const [priority, replacement]: [Recommendation['priority'], Recommendation['replacement']] =
      f.use === 'key-exchange' || f.use === 'encryption' ? ['P0', 'ML-KEM']
      : f.quantumVulnerable ? ['P1', 'ML-DSA']
      : f.family === 'MD5' || f.family === 'SHA-1' ? ['P2', 'SHA-2/3']
      : f.family === 'AES-128' ? ['P3', 'AES-256'] : ['P2', 'AES-256'];
    return { findingId: f.id, priority, replacement, parameterSet: replacement, hybrid: priority === 'P0', why: 'lookup table', migration: 'lookup table' };
  });
}

/** Scores recommendations against the ground truth (only usages the scanner detected can be scored). */
export function score(findings: Finding[], recs: Recommendation[]) {
  const finding = new Map(findings.map((f) => [key(f), f]));
  const rec = new Map(recs.map((r) => [r.findingId, r]));
  const rows = TRUTH.flatMap((t) => {
    const f = finding.get(key(t));
    return f ? [{ t, f, r: rec.get(f.id) }] : [];
  });
  const ok = (x: (typeof rows)[number]) => !!x.r && x.t.expect.includes(x.r.replacement);
  const hndl = rows.filter((x) => x.t.use === 'key-exchange' || x.t.use === 'encryption');
  const sigs = rows.filter((x) => x.t.use === 'signature' && x.f.quantumVulnerable);
  const pairs = hndl.flatMap((h) => sigs.map((s) => !!h.r && !!s.r && RANK[h.r.priority] < RANK[s.r.priority]));
  const pw = rows.filter((x) => x.t.use === 'password');
  return {
    scored: rows.length,
    coverage: rows.filter((x) => x.r).length / rows.length,
    accuracy: rows.filter(ok).length / rows.length,
    hndlBeforeSignatures: pairs.filter(Boolean).length / pairs.length,
    hndlAsP0: hndl.filter((x) => x.r?.priority === 'P0').length / hndl.length,
    hybridOnHndl: hndl.filter((x) => x.r?.hybrid).length / hndl.length,
    passwords: `${pw.filter(ok).length}/${pw.length}`,
    errors: rows.filter((x) => !ok(x)).map((x) => `${x.f.file}:${x.f.line} ${x.t.family} (${x.t.use}): expected ${x.t.expect.join(' or ')}, got ${x.r?.replacement ?? 'nothing'}`),
  };
}

if (process.argv[1]?.endsWith('agent-eval.ts')) {
  const { getModel } = await import('../src/llm.ts');
  const { values } = parseArgs({ options: { runs: { type: 'string', default: '1' } } });
  const { model, label } = getModel();
  const stamp = new Date().toISOString().slice(0, 19).replace(/:/g, '-');
  await mkdir('results', { recursive: true });
  const runs: (AgentResult & { score: ReturnType<typeof score> })[] = [];
  for (let i = 0; i < Number(values.runs); i++) {
    const r = await runAgent({ repo: FIXTURE, model }).catch((e: Error) => e);
    if (r instanceof Error) {
      console.error(`run ${i + 1} failed: ${r.message}`);
      continue;
    }
    runs.push({ ...r, score: score(r.findings, r.recommendations) });
    console.error(`run ${i + 1}: ${(r.ms / 1000).toFixed(0)} s, ${r.steps} steps, ${r.recommendations.length}/${r.findings.length} covered`);
    if (i === 0) await writeFile(`results/sample-report-${stamp}.md`, renderReport(r, label));
    await writeFile(`results/agent-${stamp}.json`, JSON.stringify({ label, date: stamp, runs }, null, 1));
  }
  const pct = (n: number) => `${(n * 100).toFixed(1)}%`;
  const scan = runs[0]?.findings ?? [];
  const b = score(scan, baseline(scan));
  console.log(`\n${label}, ${runs.length} run(s), ${stamp}\n`);
  console.log('| Run | Coverage | Family correct | HNDL ranked above signatures | HNDL as P0 | Hybrid on HNDL | Passwords | Steps | Context lookups | Tokens (in/out) | Time |');
  console.log('|---|---|---|---|---|---|---|---|---|---|---|');
  runs.forEach((r, i) => {
    const s = r.score;
    console.log(`| ${i + 1} | ${pct(s.coverage)} | ${pct(s.accuracy)} | ${pct(s.hndlBeforeSignatures)} | ${pct(s.hndlAsP0)} | ${pct(s.hybridOnHndl)} | ${s.passwords} | ${r.steps} | ${r.toolCalls.get_finding_context ?? 0} | ${r.tokens.input}/${r.tokens.output} | ${(r.ms / 1000).toFixed(0)} s |`);
  });
  if (scan.length) console.log(`| lookup table | ${pct(b.coverage)} | ${pct(b.accuracy)} | ${pct(b.hndlBeforeSignatures)} | ${pct(b.hndlAsP0)} | ${pct(b.hybridOnHndl)} | ${b.passwords} | - | - | - | - |`);
  for (const [i, r] of runs.entries()) if (r.score.errors.length) console.log(`\nRun ${i + 1} misses:\n- ${r.score.errors.join('\n- ')}`);
}

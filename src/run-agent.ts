import { parseArgs } from 'node:util';
import { runAgent, writeReport } from './agent.ts';
import { getModel } from './llm.ts';

// pnpm agent <repo> [--out out/agent]   (needs an LLM API key; see .env.example)
const { values, positionals } = parseArgs({ allowPositionals: true, options: { out: { type: 'string', default: 'out/agent' } } });
const repo = positionals[0];
if (!repo) {
  console.error('usage: pnpm agent <repo> [--out out/agent]');
  process.exit(2);
}
const { model, label } = getModel();
const r = await runAgent({ repo, model });
const path = await writeReport(r, repo, values.out, label);
const done = r.recommendations.length;
console.log(`${label}: ${done}/${r.findings.length} findings covered in ${r.steps} steps, ${(r.ms / 1000).toFixed(0)} s, ${r.tokens.input + r.tokens.output} tokens`);
console.log(`Report: ${path}`);

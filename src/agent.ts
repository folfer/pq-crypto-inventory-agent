import { mkdir, writeFile } from 'node:fs/promises';
import { join, relative, resolve } from 'node:path';
import { createMCPClient, type MCPTransport } from '@ai-sdk/mcp';
import { StdioMCPTransport } from '@ai-sdk/mcp/mcp-stdio';
import { isStepCount, tool, ToolLoopAgent, type LanguageModel } from 'ai';
import { z } from 'zod';
import type { Finding } from './scanner.ts';

export const REPLACEMENTS = ['ML-KEM', 'ML-DSA', 'SLH-DSA', 'SHA-2/3', 'AES-256', 'password-hash', 'other'] as const;
export const PRIORITIES = ['P0', 'P1', 'P2', 'P3'] as const;
const Recommendation = z.object({
  findingId: z.string(),
  priority: z.enum(PRIORITIES),
  replacement: z.enum(REPLACEMENTS),
  parameterSet: z.string().describe('e.g. ML-KEM-768, X25519MLKEM768, ML-DSA-65, SHA-256, AES-256-GCM, Argon2id'),
  hybrid: z.boolean().describe('recommend a hybrid classical+PQ construction during the transition'),
  why: z.string().describe('one or two sentences: what is at risk at this call site and why this priority'),
  migration: z.string().describe('concrete next step for this code, naming the library/API to use'),
  patch: z.string().optional().describe('replacement code for the flagged line(s); only when the change is mechanical'),
});
export type Recommendation = z.infer<typeof Recommendation>;

export const INSTRUCTIONS = `You are a cryptography reviewer preparing a post-quantum (PQC) migration plan for a codebase.

Workflow: call scan_repo once, then list_findings (page until you have seen them all). Call get_finding_context whenever the
source line alone does not tell you how a key or hash is used (key generation helpers, hashes that may protect passwords,
TLS settings). Then call record_recommendations in batches of up to 15 until every finding has exactly one recommendation,
and finally call finish.

Priorities:
- P0, harvest-now-decrypt-later: quantum-vulnerable key exchange/agreement (ECDH, X25519, DH, TLS curve preferences) and
  public-key encryption or key transport (RSA-OAEP, RSA PKCS#1 encryption). Traffic or ciphertext recorded today can be
  decrypted once a cryptographically relevant quantum computer exists.
- P1: quantum-vulnerable signatures and keys used for signing or authentication (RSA, ECDSA, EdDSA, DSA, JWT RS*/PS*/ES*).
  Forgery needs the quantum computer to exist at attack time, so this follows P0, but roots of trust need lead time.
  Key generation whose use you cannot determine is P1; say so.
- P2: classically weak today (MD5, SHA-1, DES, 3DES): fix regardless of quantum.
- P3: hardening (e.g. AES-128 to AES-256 for CNSA 2.0 alignment).

Replacement families:
- key exchange, key transport, public-key encryption: ML-KEM (FIPS 203), ML-KEM-768 by default; recommend hybrid during
  the transition (X25519MLKEM768 in TLS 1.3, or a KEM combined with the existing ECDH).
- signatures: ML-DSA (FIPS 204), ML-DSA-65 by default; SLH-DSA (FIPS 205) for long-lived roots or firmware signing.
- hashes used for integrity or fingerprints: SHA-2/3 (SHA-256, SHA3-256).
- password storage: password-hash (Argon2id, scrypt or bcrypt), never a fast hash.
- block ciphers: AES-256 (GCM).
If a usage is not security relevant (cache key, ETag), still give the family but say it is low risk.
Be specific to the code: name the language's library and API. Only include a patch when the change is mechanical.
Do not invent APIs: if you are not sure a library already ships ML-KEM/ML-DSA, say so.`;

export type AgentResult = { summary: string; findings: Finding[]; recommendations: Recommendation[]; steps: number; toolCalls: Record<string, number>; tokens: { input: number; output: number; reasoning: number }; ms: number };

/** Runs the agent against `repo`, using the MCP server for every read of the codebase. */
export async function runAgent(opts: { repo: string; model: LanguageModel; transport?: MCPTransport; maxSteps?: number }): Promise<AgentResult> {
  const started = Date.now();
  const transport = opts.transport ?? new StdioMCPTransport({ command: process.execPath, args: [new URL('./mcp-server.ts', import.meta.url).pathname] });
  const mcp = await createMCPClient({ transport });
  try {
    const mcpTools = await mcp.tools();
    const call = async (name: string, args: object) => {
      const r = (await mcpTools[name]!.execute!(args, { toolCallId: name, messages: [], context: {} })) as { content: { text: string }[] };
      return JSON.parse(r.content[0]!.text);
    };
    // Track the scan the agent starts, so the harness knows which findings still lack a recommendation.
    let findings: Finding[] = [];
    const scanRepo = mcpTools.scan_repo!;
    const recs = new Map<string, Recommendation>();
    let summary = '';
    const missing = () => findings.filter((f) => !recs.has(f.id)).map((f) => f.id);
    const tools = {
      ...mcpTools,
      scan_repo: {
        ...scanRepo,
        execute: async (args: { path: string }, o: Parameters<NonNullable<typeof scanRepo.execute>>[1]) => {
          const r = await scanRepo.execute!(args, o);
          const scanId = JSON.parse((r as { content: { text: string }[] }).content[0]!.text).scanId;
          if (scanId) findings = (await call('list_findings', { scanId, limit: 200 })).findings;
          return r;
        },
      },
      record_recommendations: tool({
        description: 'Record recommendations for findings (up to 15 per call). Returns the ids still missing.',
        inputSchema: z.object({ items: z.array(Recommendation).min(1).max(20) }),
        execute: async ({ items }) => {
          const unknown = items.filter((i) => !findings.some((f) => f.id === i.findingId)).map((i) => i.findingId);
          for (const i of items) if (!unknown.includes(i.findingId)) recs.set(i.findingId, i);
          return { recorded: recs.size, unknownIds: unknown, missing: missing() };
        },
      }),
      finish: tool({
        description: 'Finish with a short executive summary (3-6 sentences). Rejected while findings are missing.',
        inputSchema: z.object({ summary: z.string() }),
        execute: async (input) => {
          if (findings.length === 0) return { error: 'call scan_repo first' };
          if (missing().length) return { error: 'findings without a recommendation', missing: missing() };
          summary = input.summary;
          return { ok: true };
        },
      }),
    };
    const agent = new ToolLoopAgent({ model: opts.model, instructions: INSTRUCTIONS, tools, stopWhen: [isStepCount(opts.maxSteps ?? 40), () => summary !== ''] });
    const result = await agent.generate({ prompt: `Audit the repository at ${resolve(opts.repo)} and produce the migration plan.`, abortSignal: AbortSignal.timeout(900_000) });
    const toolCalls: Record<string, number> = {};
    for (const s of result.steps) for (const c of s.toolCalls) toolCalls[c.toolName] = (toolCalls[c.toolName] ?? 0) + 1;
    const u = result.totalUsage;
    return {
      summary, findings, recommendations: [...recs.values()], steps: result.steps.length, toolCalls,
      tokens: { input: u.inputTokens ?? 0, output: u.outputTokens ?? 0, reasoning: u.outputTokenDetails?.reasoningTokens ?? 0 },
      ms: Date.now() - started,
    };
  } finally {
    await mcp.close();
  }
}

const RANK = { P0: 0, P1: 1, P2: 2, P3: 3 } as const;
const SEV = { critical: 0, high: 1, medium: 2, low: 3 } as const;

export function renderReport(r: AgentResult, label: string): string {
  const byId = new Map(r.recommendations.map((x) => [x.findingId, x]));
  const rows = r.findings
    .map((f) => ({ f, rec: byId.get(f.id) }))
    .sort((a, b) => RANK[a.rec?.priority ?? 'P3'] - RANK[b.rec?.priority ?? 'P3'] || SEV[a.f.severity] - SEV[b.f.severity] || a.f.file.localeCompare(b.f.file) || a.f.line - b.f.line);
  const cell = (s: string) => s.replace(/\|/g, '\\|').replace(/\n/g, ' ');
  const out = [
    '# Post-quantum cryptography migration report',
    '',
    `Generated ${new Date().toISOString().slice(0, 10)} by ${label}. Findings come from a deterministic scanner; priorities and recommendations are model output and need review.`,
    '',
    '## Summary',
    '',
    r.summary || '_The agent did not finish; recommendations below may be partial._',
    '',
    '| Priority | Findings |',
    '|---|---|',
    ...PRIORITIES.map((p) => `| ${p} | ${rows.filter((x) => x.rec?.priority === p).length} |`),
    ...(rows.some((x) => !x.rec) ? [`| (no recommendation) | ${rows.filter((x) => !x.rec).length} |`] : []),
    '',
    '## Findings',
    '',
    '| ID | Priority | Where | Found | Replace with | Hybrid |',
    '|---|---|---|---|---|---|',
    ...rows.map(({ f, rec }) => `| ${f.id} | ${rec?.priority ?? '-'} | \`${f.file}:${f.line}\` | ${f.variant ?? f.family}${f.keySize ? `-${f.keySize}` : ''} (${f.use}) | ${rec ? cell(rec.parameterSet) : '-'} | ${rec?.hybrid ? 'yes' : ''} |`),
    '',
    '## Details',
    '',
  ];
  for (const { f, rec } of rows) {
    out.push(`### ${f.id} · ${rec?.priority ?? '-'} · ${f.variant ?? f.family} in \`${f.file}:${f.line}\``, '', '```', f.snippet, '```', '');
    if (!rec) {
      out.push('_No recommendation recorded._', '');
      continue;
    }
    out.push(`**Why:** ${rec.why}`, '', `**Migration:** ${rec.migration}`, '');
    if (rec.patch) out.push('Suggested change (not applied):', '', '```' + f.lang, rec.patch.trim(), '```', '');
  }
  return out.join('\n');
}

/** Writes report.md and recommendations.json. Refuses to write inside the scanned repository. */
export async function writeReport(r: AgentResult, repo: string, outDir: string, label: string) {
  const rel = relative(resolve(repo), resolve(outDir));
  if (!rel.startsWith('..') && !rel.startsWith('/')) throw new Error(`refusing to write into the scanned repository (${outDir})`);
  await mkdir(outDir, { recursive: true });
  await writeFile(join(outDir, 'report.md'), renderReport(r, label));
  await writeFile(join(outDir, 'recommendations.json'), JSON.stringify(r, null, 1));
  return join(outDir, 'report.md');
}

import { mkdtemp, readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Spec, Validation } from '@cyclonedx/cyclonedx-library';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { MockLanguageModelV4 } from 'ai/test';
import { describe, expect, it } from 'vitest';
import { baseline, score } from '../eval/agent-eval.ts';
import { FIXTURE, TRUTH } from '../eval/ground-truth.ts';
import { scannerEval } from '../eval/scanner-eval.ts';
import { renderReport, runAgent, writeReport } from '../src/agent.ts';
import { summarizeCbom, toCbom } from '../src/cbom.ts';
import { createServer } from '../src/mcp-server.ts';
import { scanRepo, scanSource, stripComments } from '../src/scanner.ts';

describe('scanner', () => {
  it('strips comments and docstrings but keeps strings and line numbers', () => {
    const py = 'x = 1  # md5\n"""\nRSA.generate(1024)\n"""\ns = "# not a comment"\n';
    const out = stripComments(py, 'py');
    expect(out.split('\n')).toHaveLength(py.split('\n').length);
    expect(out).not.toMatch(/md5|RSA/);
    expect(out).toContain('"# not a comment"');
    expect(stripComments("a = '//x'; // md5(\n/* sha1(\n */ b", 'php')).toMatch(/^a = '\/\/x';\s+\n\s+\n\s+b$/);
  });

  it('matches the ground truth: no false positives, only the variable-algorithm case missed', async () => {
    const r = await scannerEval();
    expect(r.fp).toEqual([]);
    expect(r.fn).toEqual(['src/crypto/keys.js:55:RSA']);
    expect(TRUTH.find((t) => t.hard)?.line).toBe(55);
  });

  it('ignores decoys: HMAC-SHA1, usedforsecurity=False, SHA-256, AES-256, ML-KEM, hybrid TLS group', () => {
    const decoys = [
      ["createHmac('sha1', secret)", 'ts'],
      ['hashlib.md5(data, usedforsecurity=False)', 'py'],
      ["createHash('sha256')", 'js'],
      ["createCipheriv('aes-256-gcm', k, iv)", 'js'],
      ['mlkem.GenerateKey768()', 'go'],
      ['[]tls.CurveID{tls.X25519MLKEM768}', 'go'],
      ['$md5 = $row->md5(1);', 'php'],
    ] as const;
    for (const [src, lang] of decoys) expect(scanSource(src, 'x', lang), src).toEqual([]);
  });

  it('extracts key sizes and curves, and flags small keys as critical', async () => {
    const { findings } = await scanRepo(FIXTURE);
    const at = (file: string, line: number) => findings.find((f) => f.file === file && f.line === line)!;
    expect(at('app/payments.py', 15).keySize).toBe(2048);
    expect(at('app/legacy_crypto.py', 6)).toMatchObject({ keySize: 1024, severity: 'critical' });
    expect(at('src/crypto/keys.js', 13).curve).toBe('P-256');
    expect(at('src/crypto/keys.js', 17)).toMatchObject({ use: 'key-exchange', severity: 'critical' });
  });
});

describe('CBOM', () => {
  it('is valid CycloneDX 1.6 and groups occurrences per algorithm', async () => {
    const scan = await scanRepo(FIXTURE);
    const bom = toCbom(scan);
    const error = await new Validation.JsonStrictValidator(Spec.Version.v1dot6).validate(JSON.stringify(bom));
    expect(error).toBeNull();
    const s = summarizeCbom(bom);
    expect(s.occurrences).toBe(scan.findings.length);
    expect(s.quantumVulnerableOccurrences).toBe(scan.findings.filter((f) => f.quantumVulnerable).length);
  });

  it('summarizes a CBOM from another tool that omits quantum levels', () => {
    const other = {
      bomFormat: 'CycloneDX',
      specVersion: '1.6',
      components: [
        { type: 'cryptographic-asset', name: 'RSA-2048', cryptoProperties: { assetType: 'algorithm', algorithmProperties: { primitive: 'pke' } }, evidence: { occurrences: [{ location: 'a.java', line: 1 }, { location: 'b.java', line: 2 }] } },
        { type: 'cryptographic-asset', name: 'AES128-GCM', cryptoProperties: { assetType: 'algorithm', algorithmProperties: { primitive: 'ae' } }, evidence: { occurrences: [{ location: 'a.java', line: 3 }] } },
        { type: 'library', name: 'bouncycastle' },
      ],
    };
    expect(summarizeCbom(other)).toMatchObject({ assets: 2, occurrences: 3, quantumVulnerableOccurrences: 2 });
  });
});

async function mcpPair() {
  const [clientSide, serverSide] = InMemoryTransport.createLinkedPair();
  await createServer().connect(serverSide);
  return clientSide;
}
const text = (r: unknown) => (r as { content: { text: string }[] }).content[0]!.text;

describe('MCP server', () => {
  it('exposes the four tools and only reads scanned files', async () => {
    const client = new Client({ name: 'test', version: '0' });
    await client.connect(await mcpPair());
    expect((await client.listTools()).tools.map((t) => t.name)).toEqual(['scan_repo', 'list_findings', 'get_finding_context', 'summarize_cbom']);
    const { scanId } = JSON.parse(text(await client.callTool({ name: 'scan_repo', arguments: { path: FIXTURE } })));
    const crit = JSON.parse(text(await client.callTool({ name: 'list_findings', arguments: { scanId, severity: 'critical' } })));
    expect(crit.findings.every((f: { severity: string }) => f.severity === 'critical')).toBe(true);
    const ctx = JSON.parse(text(await client.callTool({ name: 'get_finding_context', arguments: { scanId, findingId: 'F004', radius: 2 } })));
    expect(ctx.context).toContain('>     return hashlib.md5(password.encode())');
    expect((await client.callTool({ name: 'get_finding_context', arguments: { scanId, findingId: '../../etc/passwd' } })).isError).toBe(true);
    expect((await client.callTool({ name: 'summarize_cbom', arguments: { cbomPath: join(FIXTURE, 'README.md') } })).isError).toBe(true);
    await client.close();
  });
});

describe('agent harness (scripted model, real MCP server)', () => {
  it('rejects finish until every finding has a recommendation, then renders the report', async () => {
    const findings = (await scanRepo(FIXTURE)).findings;
    const recs = baseline(findings);
    const batches = [recs.slice(0, 20), recs.slice(20, 40), recs.slice(40)];
    const script: [string, object][] = [['scan_repo', { path: FIXTURE }], ['finish', { summary: 'too early' }], ...batches.map((items) => ['record_recommendations', { items }] as [string, object]), ['finish', { summary: 'Start with key exchange.' }]];
    const usage = { inputTokens: { total: 10, noCache: 10, cacheRead: undefined, cacheWrite: undefined }, outputTokens: { total: 5, text: 5, reasoning: undefined } };
    let i = 0;
    const model = new MockLanguageModelV4({
      doGenerate: async () => {
        const [toolName, input] = script[i++] ?? ['finish', { summary: 'x' }];
        return { content: [{ type: 'tool-call', toolCallId: `c${i}`, toolName, input: JSON.stringify(input) }], finishReason: { unified: 'tool-calls', raw: undefined }, usage, warnings: [] };
      },
    });
    const r = await runAgent({ repo: FIXTURE, model, transport: (await mcpPair()) as never });
    expect(r.summary).toBe('Start with key exchange.');
    expect(r.toolCalls).toMatchObject({ scan_repo: 1, finish: 2, record_recommendations: 3 });
    expect(r.recommendations).toHaveLength(findings.length);
    const hndl = findings.filter((f) => f.use === 'key-exchange' || f.use === 'encryption').length;
    expect(renderReport(r, 'mock')).toContain(`| P0 | ${hndl} |`);
    await expect(writeReport(r, FIXTURE, join(FIXTURE, 'out'), 'mock')).rejects.toThrow(/refusing/);
    const dir = await mkdtemp(join(tmpdir(), 'pq-report-'));
    expect(await readFile(await writeReport(r, FIXTURE, dir, 'mock'), 'utf8')).toContain('Start with key exchange.');
  });

  it('scores the lookup-table baseline: right families except password hashing, HNDL always first', async () => {
    const findings = (await scanRepo(FIXTURE)).findings;
    const s = score(findings, baseline(findings));
    expect(s).toMatchObject({ scored: 51, coverage: 1, hndlBeforeSignatures: 1, passwords: '0/2' });
    expect(s.errors).toHaveLength(2);
  });
});

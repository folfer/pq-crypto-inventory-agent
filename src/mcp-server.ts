import { randomUUID } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { z } from 'zod';
import { summarizeCbom, toCbom } from './cbom.ts';
import { scanRepo, type ScanResult } from './scanner.ts';

// Read-only MCP server: it reports what the scanner found and never writes to the scanned repo.
// Recommendations are the agent's job; this server only states detection facts.

const json = (value: unknown) => ({ content: [{ type: 'text' as const, text: JSON.stringify(value, null, 1) }] });
const fail = (message: string) => ({ content: [{ type: 'text' as const, text: message }], isError: true });

export function createServer() {
  const scans = new Map<string, ScanResult>();
  const server = new McpServer({ name: 'pq-crypto-inventory', version: '0.1.0' });

  server.registerTool(
    'scan_repo',
    {
      description: 'Scan a local repository (JS/TS, Python, PHP, Java, Go) for quantum-vulnerable and classically weak cryptography. Returns a scanId for the other tools plus counts.',
      inputSchema: { path: z.string().describe('Absolute or relative path to the repository root') },
    },
    async ({ path }) => {
      const scan = await scanRepo(resolve(path)).catch((e: Error) => e);
      if (scan instanceof Error) return fail(`cannot scan ${path}: ${scan.message}`);
      const scanId = randomUUID().slice(0, 8);
      scans.set(scanId, scan);
      const count = (key: 'severity' | 'family' | 'use') => Object.fromEntries(Object.entries(Object.groupBy(scan.findings, (f) => f[key])).map(([k, v]) => [k, v!.length]));
      return json({ scanId, root: scan.root, filesScanned: scan.filesScanned, findings: scan.findings.length, quantumVulnerable: scan.findings.filter((f) => f.quantumVulnerable).length, bySeverity: count('severity'), byFamily: count('family'), byUse: count('use') });
    },
  );

  server.registerTool(
    'list_findings',
    {
      description: 'List findings of a scan, optionally filtered. Each finding has id, file, line, algorithm family/variant, how the code uses it (use), key size/curve when visible, severity and the source line.',
      inputSchema: {
        scanId: z.string(),
        severity: z.enum(['critical', 'high', 'medium', 'low']).optional(),
        family: z.string().optional().describe('e.g. RSA, ECDH, MD5'),
        quantumVulnerable: z.boolean().optional(),
        offset: z.number().int().min(0).default(0),
        limit: z.number().int().min(1).max(200).default(100),
      },
    },
    async ({ scanId, severity, family, quantumVulnerable, offset, limit }) => {
      const scan = scans.get(scanId);
      if (!scan) return fail(`unknown scanId ${scanId}; call scan_repo first`);
      const rows = scan.findings.filter((f) => (!severity || f.severity === severity) && (!family || f.family.toLowerCase() === family.toLowerCase()) && (quantumVulnerable === undefined || f.quantumVulnerable === quantumVulnerable));
      return json({ total: rows.length, offset, findings: rows.slice(offset, offset + limit).map(({ lang, rule, column, ...f }) => f) });
    },
  );

  server.registerTool(
    'get_finding_context',
    {
      description: 'Source lines around a finding (with line numbers), to see how the key or algorithm is actually used.',
      inputSchema: { scanId: z.string(), findingId: z.string(), radius: z.number().int().min(1).max(40).default(8) },
    },
    async ({ scanId, findingId, radius }) => {
      const scan = scans.get(scanId);
      const f = scan?.findings.find((x) => x.id === findingId);
      if (!scan || !f) return fail(`unknown scanId/findingId ${scanId}/${findingId}`);
      // Only files the scanner itself listed are readable, so this cannot become an arbitrary file read.
      const lines = (await readFile(join(scan.root, f.file), 'utf8')).split('\n');
      const from = Math.max(1, f.line - radius);
      const to = Math.min(lines.length, f.line + radius);
      const code = lines.slice(from - 1, to).map((l, i) => `${String(from + i).padStart(4)}${from + i === f.line ? ' >' : '  '} ${l}`).join('\n');
      return json({ finding: f, context: code });
    },
  );

  server.registerTool(
    'summarize_cbom',
    {
      description: 'Summarize a CycloneDX 1.6 CBOM: assets, primitives, quantum-vulnerable occurrences. Pass scanId for a scan from this server, or cbomPath for a CBOM produced elsewhere (e.g. CBOMkit).',
      inputSchema: { scanId: z.string().optional(), cbomPath: z.string().optional() },
    },
    async ({ scanId, cbomPath }) => {
      if (scanId) {
        const scan = scans.get(scanId);
        return scan ? json(summarizeCbom(toCbom(scan))) : fail(`unknown scanId ${scanId}`);
      }
      if (!cbomPath) return fail('pass scanId or cbomPath');
      const bom = await readFile(resolve(cbomPath), 'utf8').then(JSON.parse).catch((e: Error) => e);
      if (bom instanceof Error || bom?.bomFormat !== 'CycloneDX') return fail(`${cbomPath} is not a CycloneDX JSON document`);
      return json(summarizeCbom(bom));
    },
  );

  return server;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  await createServer().connect(new StdioServerTransport());
}

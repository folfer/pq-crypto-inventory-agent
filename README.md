# pq-crypto-inventory-agent

Find the cryptography that a quantum computer will break, write it down as a standard CycloneDX 1.6 CBOM, and get a
prioritized post-quantum migration plan: harvest-now-decrypt-later exposure first, then signatures, then everything
that is already weak today.

[![CI](https://github.com/folfer/pq-crypto-inventory-agent/actions/workflows/ci.yml/badge.svg)](https://github.com/folfer/pq-crypto-inventory-agent/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![TypeScript](https://img.shields.io/badge/TypeScript-Node%2024-3178c6)

Three parts that are useful on their own:

1. **Scanner** (deterministic, no LLM): regex rules on comment-stripped source for JS/TS, Python, PHP, Java and Go.
   It finds RSA, ECDSA/ECDH/EC keys, EdDSA, X25519, DSA and DH, plus classical weaknesses (MD5, SHA-1, DES, 3DES, AES-128).
   It records how each call site uses the algorithm (key exchange, encryption, signature, keygen, hash, cipher) and the
   key size or curve when the code shows it. Output is a CycloneDX 1.6 CBOM, validated against the official schema in CI.
2. **MCP server** (stdio, read-only): `scan_repo`, `list_findings`, `get_finding_context`, `summarize_cbom`. Any MCP
   client can use it. `summarize_cbom` also reads CBOMs made by other tools, such as CBOMkit.
3. **Agent** (AI SDK, DeepSeek by default): uses the MCP server as its only view of the code. It reads context where the
   line alone is ambiguous, prioritizes, and writes a markdown report with ML-KEM / ML-DSA / hybrid recommendations and
   optional patch suggestions. It never writes to the scanned repository.

## Why now

- **NIST IR 8547**, *Transition to Post-Quantum Cryptography Standards*
  ([final, October 2026](https://csrc.nist.gov/pubs/ir/8547/final); draft November 2024), sets the US federal
  timeline. Quantum-vulnerable public-key algorithms (RSA, ECDSA, ECDH, EdDSA, DH, DSA) are **deprecated after 2030 and
  disallowed after 2035**. The replacements are FIPS 203 (ML-KEM), FIPS 204 (ML-DSA) and FIPS 205 (SLH-DSA).
- **Harvest now, decrypt later.** Key exchange and public-key encryption are urgent *today*: traffic and ciphertext
  recorded now can be decrypted once a cryptographically relevant quantum computer exists. A forged signature, by
  contrast, needs that computer at the time of the attack. That is why this tool ranks key exchange above signatures.
- **Brazil.** [IN ITI nº 35/2026](https://www.gov.br/iti/pt-br/assuntos/noticias/indice-de-noticias/iti-publica-instrucao-normativa-que-incorpora-algoritmos-pos-quanticos-a-icp-brasil)
  (30 Jan 2026, DOU 3 Feb 2026) adds post-quantum algorithms to ICP-Brasil's operational chain. Secondary sources
  describe these as ML-DSA and ML-KEM, alongside RSA/ECC rather than replacing them. In November 2026 Abin published
  [*Estratégia de Transição para a Criptografia Pós-Quântica*](https://www.gov.br/abin/pt-br/centrais-de-conteudo/publicacoes/transicao-para-a-criptografia-pos-quantica)
  plus technical recommendations. As summarized in coverage I read, they ask for hybrid protocols on critical assets by
  the end of 2029 and full migration by 2035, as recommendations rather than binding rules. Check the primary PDFs
  before quoting dates in a compliance document.
- Every one of these plans starts with an **inventory**. A CBOM (CycloneDX 1.6 / ECMA-424) is the machine-readable form
  that auditors and tooling are converging on.

## What this demonstrates

- A deterministic scanner, with precision and recall measured against a hand-written ground truth, kept separate from the LLM.
- A spec-valid CycloneDX 1.6 CBOM (`cryptographic-asset` components, `algorithmProperties`, `evidence.occurrences`).
- An MCP server designed for an agent: stateless handles (`scanId`), filtered listing, bounded context windows, and file
  reads limited to the files the scanner listed.
- An agent harness with structural guarantees that do not depend on the model:
  - it cannot finish until every finding has a recommendation;
  - recommendations come from a fixed set of families;
  - the report can't be written into the scanned repo.
- An eval of the recommendations against expected algorithm mappings and against a lookup-table baseline, so you can see
  what the model adds and what it doesn't.

## Architecture

```mermaid
flowchart LR
  subgraph Agent process
    A[ToolLoopAgent<br/>deepseek-flash] -->|MCP tools| C[MCP client]
    A --> R[record_recommendations / finish<br/>harness-only tools]
    R --> W[report.md + recommendations.json<br/>outside the scanned repo]
  end
  C <-->|stdio JSON-RPC| S[MCP server<br/>read-only]
  S --> SC[scanner<br/>rules per language]
  S --> CB[CBOM summary<br/>ours or CBOMkit]
  SC --> REPO[(scanned repo)]
  CLI[pnpm scan] --> SC --> BOM[cbom.json<br/>CycloneDX 1.6]
```

## Quick start

```bash
pnpm install
pnpm scan fixtures/vulnerable-app --out cbom.json   # deterministic, no API key
pnpm test                                          # offline: scanner, CBOM schema, MCP server, agent harness
pnpm eval:scanner                                  # precision/recall vs ground truth

cp .env.example .env    # set DEEPSEEK_API_KEY (or another provider)
pnpm agent fixtures/vulnerable-app --out out/agent # writes out/agent/report.md
pnpm eval:agent --runs 3                           # scores recommendations against the ground truth
```

`tsx` does not load `.env` by itself: export the variables, or run
`node --env-file=.env --import tsx src/run-agent.ts <repo>`.

Use the MCP server from any MCP client (stdio):

```json
{ "command": "node", "args": ["/path/to/pq-crypto-inventory-agent/src/mcp-server.ts"] }
```

Node 24 runs the TypeScript directly (type stripping), so there is no build step.

### Using a CBOMkit CBOM

[CBOMkit](https://github.com/PQCA/cbomkit) (IBM, now under the Post-Quantum Cryptography Alliance) produces CycloneDX
CBOMs with deeper, AST-based analysis for Java and Python. It is optional. To summarize its output, call
`summarize_cbom` with `cbomPath`. The summarizer reads `cryptographic-asset` components and their
`evidence.occurrences`. When a CBOM leaves `nistQuantumSecurityLevel` out, it falls back to name-based classification.
It is tested with a spec-shaped synthetic CBOM, not with real CBOMkit output.

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `LLM_PROVIDER` | `deepseek` | `deepseek`, `openai`, `anthropic` or `ollama` |
| `LLM_MODEL` | `deepseek-flash` (DeepSeek) | Model id; required for the other providers |
| `LLM_THINKING` | on | `off` disables DeepSeek thinking mode |
| `DEEPSEEK_API_KEY` / `OPENAI_API_KEY` / `ANTHROPIC_API_KEY` | | Key for the chosen provider |
| `OLLAMA_BASE_URL` | `http://localhost:11434/v1` | Ollama's OpenAI-compatible endpoint (the model needs tool calling) |

## How it works

**Scanner.** `stripComments` is a small quote-aware state machine. It blanks `//`, `/* */`, `#` and Python
triple-quoted strings but keeps string literals and line numbers, so `'des-ede3-cbc'` is still visible while a comment
saying `md5(` is not. Each rule in `src/rules.ts` is a regex plus a mapping from the captured name to an
`(algorithm family, usage)` pair, for example `generateKeyPairSync('ec')` → EC keygen, `KeyAgreement.getInstance("ECDH")`
→ key exchange, and `"SHA1withRSA"` → RSA signature *and* SHA-1. Key size and curve are read from a ±3 line window.
Severity comes from the usage:

- quantum-vulnerable key exchange or encryption is critical (harvest-now-decrypt-later);
- quantum-vulnerable signatures and keygen are high;
- MD5, SHA-1, DES and 3DES are medium;
- AES-128 is low;
- RSA/DH/DSA under 2048 bits is critical regardless of usage.

Some things are deliberately not flagged:
- HMAC-SHA1;
- `hashlib.md5(..., usedforsecurity=False)`;
- ML-KEM;
- the hybrid TLS group `X25519MLKEM768`.

**CBOM.** One `cryptographic-asset` component per algorithm variant (`RSA-2048`, `ES256`, `X25519`, `3DES`, …), with
`primitive` (`pke`, `signature`, `key-agree`, `hash`, `block-cipher`) and `cryptoFunctions`. Quantum-vulnerable assets
get `nistQuantumSecurityLevel: 0`. `classicalSecurityLevel` is set when the key size or curve is known. Every call
site is listed in `evidence.occurrences` with its file, line, column and source line. The test suite validates the
output with `@cyclonedx/cyclonedx-library`'s strict JSON validator against the bundled 1.6 schema.

**MCP server.** `scan_repo` returns a short `scanId` handle and counts. The other tools take that handle, so the agent
never resends paths, and a scan is read once and served from memory. `get_finding_context` takes a finding id, not a
path, so it can only read files the scanner itself listed. The server reports detection facts only; deciding what to
do about them is the agent's job.

**Agent.** A `ToolLoopAgent` gets the four MCP tools and two harness tools:
- `record_recommendations` takes a zod-validated batch of up to 20 items. Each item has a priority P0–P3, a replacement
  family from a fixed enum, a parameter set, a hybrid flag, the reason, the migration step and an optional patch. The
  tool replies with the ids still missing.
- `finish` is rejected while any finding lacks a recommendation, and the loop stops only after it succeeds.

The harness renders the report deterministically, sorted by priority and then severity. It refuses any output
directory inside the scanned repository. The agent holds read-only tools plus an output sink. It has no tool that
writes to the repository, runs commands or reaches the network, so a malicious comment in the scanned code can at
worst distort the report.

Priorities given to the model:

| Tier | What | Replacement |
|---|---|---|
| P0 | Quantum-vulnerable key exchange and public-key encryption (HNDL) | ML-KEM-768, hybrid (X25519MLKEM768 in TLS 1.3) |
| P1 | Quantum-vulnerable signatures; keygen of unknown use | ML-DSA-65; SLH-DSA for long-lived roots |
| P2 | Classically weak now: MD5, SHA-1, DES, 3DES | SHA-256/SHA3-256; AES-256-GCM; Argon2id/scrypt/bcrypt for passwords |
| P3 | Hardening: AES-128 | AES-256 |

## Results

### Scanner on the fixture

`fixtures/vulnerable-app` has 8 files in five languages. `ground-truth.json` lists 52 planted usages, each with its
usage and the acceptable replacement families, plus decoys that must not be flagged (comments, a docstring,
HMAC-SHA1, `usedforsecurity=False`, SHA-256, AES-256-GCM, ML-KEM, `X25519MLKEM768`). A hit must match file, line and
family.

| Metric | Value |
|---|---|
| Planted usages | 52 |
| True positives | 51 |
| False positives | 0 |
| False negatives | 1 |
| Precision | 100.0% |
| Recall | 98.1% |

The miss is `generateKeyPairSync(alg, …)`, where the algorithm comes from config. A regex scanner cannot see it, and
that is why it is in the ground truth. **These numbers are in-sample**: I wrote the fixture before the rules, but
both came from the same person, so treat them as a regression baseline, not as a field measurement.

### Scanner on code it was not written for

`pnpm eval:wild` scans the third-party JS/TS already installed in `node_modules`, pinned by the lockfile: 3,904 files.
There is no ground truth, so I labeled all 86 findings by hand:

| | Findings |
|---|---|
| Real cryptographic algorithm use (hono and jose JWT/JWE algorithms, an MCP SDK example defaulting to RS256, SHA-1 cache keys in etag, vitest and tsx) | 71 |
| Not cryptography: zod's `JWTAlgorithm` string-literal type (9) and JWT strings in other packages' test files (6) | 15 |
| **Precision** | **82.6%** |

Recall can't be measured without labels. Of the 71 real ones, 6 are SHA-1 used for non-security cache keys. They
are correctly found but low risk: deciding that takes context, which is the agent's job.

### Agent on the fixture (DeepSeek `deepseek-flash`, 2026-12-17)

Scored on the 51 usages the scanner detected. *Family correct* means the replacement is in the ground truth's
acceptable set; for keygen of unknown use, either ML-KEM or ML-DSA is accepted. *HNDL ranked above signatures* counts
every pair (key-exchange/encryption finding, quantum-vulnerable signature finding) and checks that the first is
strictly higher priority.

| Run | Coverage | Family correct | HNDL ranked above signatures | HNDL as P0 | Hybrid on HNDL | Passwords → Argon2id/bcrypt | Steps | Context lookups | Tokens in / out (reasoning) | Time |
|---|---|---|---|---|---|---|---|---|---|---|
| 1 | 51/51 | 100% | 100% | 100% | 100% | 2/2 | 10 | 12 | 169,090 / 17,140 (6,950) | 70 s |
| 2 | 51/51 | 100% | 100% | 100% | 100% | 2/2 | 11 | 22 | 312,859 / 30,757 (14,205) | 102 s |
| 3 | 51/51 | 100% | 100% | 100% | 100% | 2/2 | 11 | 19 | 236,252 / 22,747 (11,732) | 84 s |
| thinking off | 51/51 | 100% | 100% | 100% | 100% | 2/2 | 12 | 16 | 206,363 / 12,985 (0) | 51 s |
| lookup table (no model) | 51/51 | 96.1% | 100% | 100% | 100% | 0/2 | – | – | – | – |

Raw runs are in `results/agent-*.json`, and the report produced by the first run of each invocation is in
`results/sample-report-*.md`. The four runs used about 0.92M input and 84k output tokens in total.

### What the model added, and where it slipped

- **The scored metrics are saturated.** All four runs got every family, every HNDL-vs-signature ordering and both
  password cases right, with thinking on or off. The lookup table loses only the two password hashes: it maps MD5 to
  SHA-256, while the right answer is Argon2id/bcrypt, and the agent found that by reading `password_digest` and
  `legacyPasswordHash`. The prompt spells out the mapping, so this eval shows that the model follows it and reads context
  when the line is ambiguous. It is a regression guard, not evidence that the model "knows" PQC. A harder fixture is the
  next step: keys used across files, mixed-purpose keys, protocol configuration.
- **What the scores don't capture, and the model did well:**
  - Each run read context for 12 to 22 findings before deciding.
  - Every run noticed that `tls.go` already has a working `X25519MLKEM768` config, which makes that P0 fix nearly free.
  - Two of four runs found a bug I had not planted: `src/auth/jwt.ts` signs with RS256 but verifies with
    `algorithms: ['ES256']`, so issued tokens never verify.
  - Runs 2 and 3 escalated some key generators to P0 when the same module used the key for RSA-OAEP or ECDH. The
    reasoning was plausible but stated as fact ("appears to feed"). In a real codebase it needs checking.
- **Where it was wrong: library support.**
  - All four reports say or imply that `node:crypto` lacks ML-DSA/ML-KEM on current Node. On Node 24.13 with OpenSSL
    3.5, this repo's own runtime, `generateKeyPairSync('ml-dsa-65')` and `crypto.encapsulate` with ML-KEM-768 both work.
    I checked.
  - Run 1 calls ML-DSA in JDK 24 a preview, but JEP 497 shipped it final in JDK 24. Run 2 got this right.
  - The claims were hedged ("verify your release"), which limits the damage. Still, these facts go stale between a
    model's training cutoff and today. A version-pinned support matrix given to the agent would fix this more reliably
    than prompt wording.
- **The model's own summary miscounts.** In three of four runs, the per-tier counts in the executive summary did not
  match what the model had recorded. For example, run 3 says 17 P0 where it recorded 20. The priority table in the
  report is computed by the harness and is authoritative. The obvious fix is to inject the counts instead of letting the
  model write them.

## Where this breaks

- **Regex, not data flow.** The scanner sees one line (plus a ±3 line window for sizes). It misses algorithms chosen
  through variables or config, and wrappers defined in another file. It can't tell whether an RSA key generated in one
  place is later used to encrypt or to sign: it reports `keygen`, and the agent has to read context. For Java and
  Python, CBOMkit's AST-based analysis goes deeper; this project can summarize its CBOMs.
- **Library code vs. your code.** Algorithm registries (`case "RS256":`) and type unions that name algorithms are
  reported like real call sites. That accounts for most of the 15 false positives in the in-the-wild check.
- **Comment stripping is heuristic.** JS regex literals or PHP heredocs that contain quote characters can desynchronize it.
- **Not inventoried:** certificates, TLS configuration outside code (nginx, load balancers), keys in HSM/KMS, protocol
  versions and dependencies' compiled crypto. A real CBOM needs those too.
- **The agent's text is a draft.** Families and priorities were right in these runs. Library-support claims (which
  runtime ships ML-KEM/ML-DSA in which version) change quickly, and the model got some wrong. Patches are suggestions;
  the tool never applies them.
- **Prompt injection.** Scanned code is untrusted input that reaches the model through `get_finding_context`. The agent
  has no write, shell or network tools, so the worst case is a misleading report, not an action.
- **Fixture size.** 52 usages in 8 files is enough to catch regressions, not to estimate real-world accuracy.

## Project structure

```
src/
  rules.ts         detection rules per language (regex → algorithm family + usage)
  scanner.ts       comment stripping, rule engine, severity, repo walk
  cbom.ts          CycloneDX 1.6 CBOM writer + summarizer for any CBOM
  cli.ts           pnpm scan <repo> → cbom.json
  mcp-server.ts    stdio MCP server: scan_repo, list_findings, get_finding_context, summarize_cbom
  agent.ts         ToolLoopAgent over the MCP client, harness tools, report rendering
  run-agent.ts     pnpm agent <repo>
  llm.ts           provider selection from env
eval/
  ground-truth.ts  loads fixtures/vulnerable-app/ground-truth.json
  scanner-eval.ts  precision/recall
  agent-eval.ts    recommendation scoring + lookup-table baseline
  in-the-wild.ts   scan installed node_modules for manual labeling
fixtures/vulnerable-app/   planted usages in TS, JS, Python, PHP, Java, Go + ground-truth.json
results/                   agent eval runs (JSON) and a sample report
test/inventory.test.ts     offline tests (no API key)
```

## 🇧🇷 Resumo em português

Inventário de criptografia para a migração pós-quântica. Um **scanner** determinístico (regex sobre código sem
comentários) encontra RSA, ECDSA/ECDH, EdDSA, X25519, DSA e DH, mais fraquezas clássicas (MD5, SHA-1, DES, 3DES,
AES-128), em JS/TS, Python, PHP, Java e Go. Ele gera um **CBOM CycloneDX 1.6** validado contra o schema oficial. Um
**servidor MCP** somente leitura expõe `scan_repo`, `list_findings`, `get_finding_context` e `summarize_cbom`, e também
lê CBOMs do CBOMkit. Um **agente** (AI SDK, DeepSeek por padrão) usa o servidor MCP para:
- priorizar: troca de chaves vulnerável primeiro, por causa do *harvest now, decrypt later*;
- explicar cada achado;
- recomendar ML-KEM, ML-DSA ou híbrido;
- escrever um relatório em markdown com patches sugeridos, sem nunca alterar o repositório analisado.

No fixture com 52 usos plantados, o scanner tem 100% de precisão e 98,1% de recall. Esses números são in-sample; em
código de terceiros (node_modules), a precisão rotulada à mão foi de 82,6%. Os números do agente com `deepseek-flash`
estão em *Results*, comparados com uma tabela de consulta simples.

Contexto: o NIST IR 8547 (final, out/2026) deprecia algoritmos de chave pública vulneráveis após 2030 e os proíbe
após 2035. No Brasil, a IN ITI nº 35/2026 incorporou algoritmos pós-quânticos à ICP-Brasil. A estratégia de transição
da Abin (nov/2026) recomenda, segundo resumos que li, protocolos híbridos em ativos críticos até o fim de 2029.
Confira os documentos primários antes de citar prazos.

## License

[MIT](LICENSE) © 2026 Victor Calazans

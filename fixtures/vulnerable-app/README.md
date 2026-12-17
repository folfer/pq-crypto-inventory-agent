# vulnerable-app (fixture)

A fake, non-runnable codebase with planted cryptography across JS/TS, Python, PHP, Java and Go.
`ground-truth.json` lists every usage a human auditor would flag (file, line, algorithm family,
expected post-quantum replacement). Some planted usages are deliberately hard for a regex scanner
(algorithm chosen through a variable or config), and some lines are decoys that must NOT be flagged
(comments, docstrings, HMAC-SHA1, `usedforsecurity=False`, SHA-256, AES-256, ML-KEM).

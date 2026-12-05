# Tests & exploitation suite

`exploits.mjs` is a dependency-free Node script (built-in `fetch` + a tiny
cookie jar). It reproduces every Phase 2 finding and doubles as the Phase 3
regression test.

```bash
# against a running instance (dev server on 3001, or compose on 5173)
BASE=http://localhost:3001 node tests/exploits.mjs
```

Each check prints `EXPLOITED` (attack worked) or `BLOCKED` (attack prevented).

- On the **vulnerable** branch: expect **12/12 EXPLOITED**
  (captured in `evidence/vulnerable-exploit-run.txt`).
- On the **hardened** branch: expect **0/12 EXPLOITED** — the same script,
  unchanged, shows every attack now BLOCKED
  (captured in `evidence/hardened-exploit-run.txt`).

See `docs/findings-log.md` for the full write-up of each finding and the chain.

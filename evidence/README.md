# Evidence

Real results from the local, lab-owned target (synthetic data only).

- `vulnerable-exploit-run.txt` — full output of `tests/exploits.mjs` against the
  **vulnerable** branch: 12/12 attacks succeed (V01–V11 + the chain).
- `hardened-exploit-run.txt` — same script against the **hardened** branch:
  every attack BLOCKED (added in Phase 3).

Regenerate on either branch with:

```bash
BASE=http://localhost:3001 node tests/exploits.mjs > evidence/<branch>-exploit-run.txt
```

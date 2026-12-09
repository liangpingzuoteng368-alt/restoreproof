# Verified results

All results below were produced with synthetic data and synthetic keys only. No production n8n instance, database, or credential was used.

## Steps 1–5: fixed verification (2026-12-01, real hardware)

- Verdict model (PASS / FAIL / INCOMPLETE / SKIPPED), capture manifest, and hash-stamped verification log: PASS
- Hash check: a 1-byte modification stops the run with FAIL before restore: PASS
- Isolation: network probe blocked (a strict proof on a dedicated no-egress network remains open)
- Restore, counts, canary freshness: PASS; count mismatch = FAIL, missing canary = FAIL
- Decryption check: PASS (correct key) / FAIL (wrong key) / INCOMPLETE (no key); contamination detection confirmed

## Step 6: migration rehearsal, n8n 1.100.0 → 2.47.4 (2026-12-04)

- Overall verdict: **migration success** (exit code 0, all checks PASS)
- Startup: `/healthz` and `/healthz/readiness` both 200
- Migrations: 89 → 352 (+263)
- Decryption: 1 synthetic credential decrypted successfully by the target n8n
- Counts, canary, disposal: PASS
- Image digest (2.47.4): `sha256:56a3f0d5…f979e9`

Note: the first rehearsal attempt ended "incomplete" because the engine kept all containers until the end and inode usage peaked at 93–95% on the test box. The engine now disposes of containers as soon as their role ends; the re-run above is the fixed version (peak 92%, recovered to 47% after the run).

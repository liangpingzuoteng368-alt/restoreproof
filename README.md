# RestoreProof

**Verified restore for n8n backups — prove a backup can be restored before you need it.**

RestoreProof is a local Python CLI that checks whether an n8n backup (PostgreSQL `pg_dump -Fc`) can actually be restored, and records the result as a verifiable log. It never uploads anything: all checks run locally against synthetic or user-supplied data in throwaway environments.

## What it checks

| Check | What happens |
| --- | --- |
| Capture manifest & hashes | A manifest is recorded at backup time; the archive's SHA-256 is compared against the trusted record. A 1-byte change stops the run with FAIL before any restore. |
| Isolated restore | The archive is restored into a temporary PostgreSQL cluster (Unix socket only, IP sockets blocked with seccomp). The cluster is deleted afterwards. |
| Counts & canary | Workflow / credential counts are compared with the values recorded at backup time; a missing or stale canary fails the run. |
| Credential decryption | Decryption is verified through the target n8n itself, using its own key handling. Wrong key = FAIL, no key = INCOMPLETE. |
| Startup verification | The restored instance must answer `/healthz` and `/healthz/readiness` with 200. |
| Migration rehearsal | Restore an older backup into a newer n8n and verify the upgrade path (tested: **n8n 1.100.0 → 2.47.4, verdict "migration success"** — health 200, migrations 89 → 352, synthetic credential decrypted, all checks PASS). |

Every check is reported in one of four verdicts: **PASS / FAIL / INCOMPLETE / SKIPPED**, and the overall result is written to a hash-stamped verification log (JSON).

## Quick start

Requirements: Linux, Python 3.10+, libseccomp 2, PostgreSQL tools (`initdb`, `postgres`, `psql`, `pg_restore`) on PATH, Docker for the decryption / startup / migration checks. Run as a non-root user in a writable directory (the absolute path must fit the Unix socket path limit).

```bash
./restoreproof.py fixture.dump --workflows 3 --credentials 2 \
  --n8n-version 1.100.0 --sha256 "$RECORDED_SHA256"
```

Output is JSON. Exit codes: PASS = 0, FAIL = 1, INCOMPLETE = 2.

With a capture manifest and a verification log:

```bash
python3 restoreproof.py fixture.dump \
  --manifest manifests/capture.json \
  --manifest-sha256 "$TRUSTED_MANIFEST_SHA256" \
  --verification-log verification.json
```

See [docs/WEEK2_VERIFICATION.md](docs/WEEK2_VERIFICATION.md) for the manifest format and verdict model, and [docs/RESULTS.md](docs/RESULTS.md) for the verified results so far.

## Tests

```bash
python3 -m unittest discover -p "test_*.py"   # 19 unit tests, all passing
python3 test_postgresql.py                    # integration: real local PostgreSQL 16
```

## Status

Week 2 (verification engine, steps 1–6) is complete and verified on real hardware with synthetic data only — no production n8n, database, or credentials were used. Known remaining item: a strict network-isolation proof on a dedicated no-egress network is not yet done.

RestoreProof is currently looking for **3–5 self-hosted n8n users** to try it with synthetic / non-production data and report what the verification report is missing. If that is you, please open an issue.

## License

MIT — see [LICENSE](LICENSE).

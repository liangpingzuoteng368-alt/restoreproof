"""Week 2 synthetic CLI regressions without an installed PostgreSQL server."""
import contextlib
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import restoreproof as cli


class Week2Tests(unittest.TestCase):
    def test_manifest_cli_checks_and_log(self):
        original = b"PGDMP synthetic fixture"
        for label, payload, count, fresh, code, item, reason in (
            ("normal", original, 3, True, 2, "credentials_decryption", "key_missing"),
            ("modified", original[:-1] + b"!", 3, True, 1, "sha256", "sha256_mismatch"),
            ("count", original, 4, True, 1, "workflow_entity", "count_mismatch"),
            ("stale", original, 3, False, 1, "canary", "canary_missing"),
            ("manifest_modified", original, 3, True, 1, "manifest", "manifest_sha256_mismatch"),
        ):
            with self.subTest(label=label), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                dump = root / "backup.dump"
                dump.write_bytes(payload)
                (root / "manifests").mkdir()
                manifest = root / "manifests" / "capture.json"
                manifest.write_text(json.dumps({
                    "schema_version": 1, "backup_sha256": hashlib.sha256(original).hexdigest(),
                    "n8n_version": "1.100.0",
                    "counts": {"workflow_entity": count, "credentials_entity": 2},
                    "canary": {"workflow_id": "synthetic-1", "workflow_name": "fresh's name"},
                }), encoding="utf-8")
                pin = hashlib.sha256(manifest.read_bytes()).hexdigest()
                if label == "manifest_modified":
                    with manifest.open("ab") as output:
                        output.write(b" ")
                log = root / "verify.json"
                argv = ["restoreproof.py", str(dump), "--manifest", str(manifest),
                        "--manifest-sha256", pin, "--verification-log", str(log)]

                def fake_command(command, **options):
                    if command[0] == "pg_restore":
                        self.assertEqual(options["stdin"].read(), original)
                    if command[-2:] == ["-f", "-"]:
                        self.assertIn("workflow_name=fresh's name", command)
                        self.assertIn(b"= :'workflow_name'", options["input"])
                        return subprocess.CompletedProcess(command, 0, b"t\n" if fresh else b"f\n")
                    counts = {"SELECT count(*) FROM public.workflow_entity": b"3\n",
                              "SELECT count(*) FROM public.credentials_entity": b"2\n"}
                    return subprocess.CompletedProcess(command, 0, counts.get(command[-1]))

                stdout = io.StringIO()
                with (patch.object(sys, "argv", argv), contextlib.redirect_stdout(stdout),
                      patch.object(cli.os, "geteuid", return_value=1000),
                      patch.object(cli.shutil, "which", side_effect=lambda name: name),
                      patch.object(cli, "NetworkFilter"),
                      patch.object(cli.subprocess, "run", side_effect=fake_command) as run,
                      patch.object(cli.subprocess, "Popen") as start):
                    start.return_value.poll.return_value = None
                    self.assertEqual(cli.main(), code)
                report = json.loads(stdout.getvalue())
                checks = report["checks"]
                self.assertEqual(checks[item]["reason"], reason)
                self.assertEqual(report["status"], "FAIL" if code == 1 else "INCOMPLETE")
                if label in ("modified", "manifest_modified"):
                    run.assert_not_called()
                    start.assert_not_called()
                    self.assertEqual(checks["restore"]["status"], "SKIPPED")
                else:
                    self.assertEqual(checks["restore"]["status"], "PASS")
                    self.assertEqual(checks["cleanup"]["status"], "PASS")
                if label == "normal":
                    self.assertEqual(checks["canary"]["status"], "PASS")
                if label == "stale":
                    self.assertEqual(checks["workflow_entity"]["status"], "PASS")
                    self.assertEqual(checks["credentials_entity"]["status"], "PASS")
                evidence = json.loads(log.read_text(encoding="utf-8"))
                record = evidence["record"]
                canonical = json.dumps(record, sort_keys=True, separators=(",", ":"))
                self.assertEqual(hashlib.sha256(canonical.encode()).hexdigest(),
                                 evidence["record_sha256"])
                self.assertEqual(record["checks"], checks)
                self.assertLessEqual(record["started_at"], record["finished_at"])

    def test_native_tcp_and_udp_probe(self):
        subprocess.run(
            [sys.executable, str(cli.WORKSPACE / "restoreproof.py"), "--probe-network"],
            env={}, preexec_fn=cli.NetworkFilter(), check=True, timeout=10,
        )

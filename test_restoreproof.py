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


class RestoreProofTests(unittest.TestCase):
    archive = b"PGDMPsynthetic test bytes"

    def run_case(self, payload, workflows, *, expected_status, reason=None):
        with tempfile.TemporaryDirectory(dir=cli.WORKSPACE) as directory:
            path = Path(directory) / "fixture.dump"
            path.write_bytes(payload)
            argv = ["restoreproof.py", str(path), "--workflows", str(workflows),
                    "--credentials", "2", "--n8n-version", "1.100.0",
                    "--sha256", hashlib.sha256(self.archive).hexdigest()]
            output = io.StringIO()

            def postgres_command(command, **options):
                if command[0] == "pg_restore":
                    self.assertEqual(options["stdin"].read(), self.archive)
                query = command[-1]
                counts = {"SELECT count(*) FROM public.workflow_entity": b"3\n",
                          "SELECT count(*) FROM public.credentials_entity": b"2\n"}
                return subprocess.CompletedProcess(command, 0, counts.get(query))

            with (patch.object(sys, "argv", argv), contextlib.redirect_stdout(output),
                  patch.object(cli.os, "geteuid", return_value=1000),
                  patch.object(cli.shutil, "which", side_effect=lambda name: name),
                  patch.object(cli, "NetworkFilter"),
                  patch.object(cli.subprocess, "run", side_effect=postgres_command) as run,
                  patch.object(cli.subprocess, "Popen") as start):
                start.return_value.poll.return_value = None
                code = cli.main()
            result = json.loads(output.getvalue())
            self.assertEqual(result["status"], expected_status)
            self.assertEqual(code, 0 if expected_status == "PASS" else 1)
            checks = result["checks"]
            for name in ("credentials_decryption", "n8n_startup"):
                self.assertEqual(checks[name]["status"], "SKIPPED")
                self.assertFalse(checks[name]["performed"])
            if reason == "sha256_mismatch":
                run.assert_not_called()
                start.assert_not_called()
                self.assertEqual(checks["sha256"]["reason"], reason)
                self.assertEqual(checks["restore"]["status"], "SKIPPED")
            else:
                start.assert_called_once()
                self.assertEqual(checks["sha256"]["status"], "PASS")
                self.assertEqual(checks["restore"]["status"], "PASS")
                self.assertEqual(checks["credentials_entity"]["status"], "PASS")
                self.assertEqual(checks["workflow_entity"]["status"], expected_status)
                self.assertEqual(checks["workflow_entity"]["actual"], 3)
                self.assertEqual(checks["workflow_entity"].get("reason"), reason)
            print(json.dumps(result, ensure_ascii=False))

    def test_normal(self):
        self.run_case(self.archive, 3, expected_status="PASS")

    def test_one_byte_changed(self):
        self.run_case(self.archive[:-1] + b"!", 3, expected_status="FAIL",
                      reason="sha256_mismatch")

    def test_count_mismatch(self):
        self.run_case(self.archive, 4, expected_status="FAIL", reason="count_mismatch")

    def test_network_filter(self):
        # Socket creation itself is tested without connecting to any destination.
        subprocess.run(
            [sys.executable, "-c", """
import errno
import socket
for family in (socket.AF_INET, socket.AF_INET6):
    try:
        socket.socket(family)
    except OSError as error:
        assert error.errno == errno.EPERM
    else:
        raise AssertionError("IP socket unexpectedly available")
with socket.socket(socket.AF_UNIX):
    pass
"""],
            preexec_fn=cli.NetworkFilter(), check=True,
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)

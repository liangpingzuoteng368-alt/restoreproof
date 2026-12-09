"""Run the three CLI cases with a real, locally generated custom archive."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

from restoreproof import NetworkFilter, TOOLS, WORKSPACE


def main():
    missing = [name for name in (*TOOLS, "pg_dump") if shutil.which(name) is None]
    if missing:
        print("INCOMPLETE: missing PostgreSQL tools: " + ", ".join(missing))
        return 2
    if os.geteuid() == 0:
        print("INCOMPLETE: PostgreSQL must run as a non-root user")
        return 2

    with tempfile.TemporaryDirectory(prefix=".it-", dir=WORKSPACE) as directory:
        root = Path(directory)
        socket_dir = root / "s"
        socket_dir.mkdir(mode=0o700)
        archive = root / "fixture.dump"
        stale = root / "stale.dump"
        options = dict(cwd=root, preexec_fn=NetworkFilter(),
                       env={"PATH": os.defpath, "HOME": str(root), "LC_ALL": "C"},
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL)

        def run(name, *args, check=True):
            return subprocess.run([shutil.which(name), *args], **options,
                                  check=check, timeout=30)

        connection = ("-h", str(socket_dir), "-p", "5432", "-U", "fixture", "-d", "postgres")
        run("initdb", "-D", "db", "-U", "fixture", "--auth-local=trust", "--auth-host=reject")
        server = subprocess.Popen(
            [shutil.which("postgres"), "-D", "db", "-c", "listen_addresses=",
             "-c", f"unix_socket_directories={socket_dir}", "-c", "unix_socket_permissions=0700",
             "-p", "5432"], **options,
        )
        try:
            for _ in range(50):
                if server.poll() is not None:
                    raise RuntimeError("fixture PostgreSQL exited")
                if run("psql", "-X", "-w", *connection, "-c", "SELECT 1",
                       check=False).returncode == 0:
                    break
                time.sleep(0.1)
            else:
                raise RuntimeError("fixture PostgreSQL did not start")
            run("psql", "-X", "-w", *connection, "-v", "ON_ERROR_STOP=1", "-c",
                "CREATE TABLE workflow_entity(id int, name text);"
                "CREATE TABLE credentials_entity(id int);"
                "INSERT INTO workflow_entity VALUES (1,'old'),(2,'two'),(3,'three');"
                "INSERT INTO credentials_entity VALUES (1),(2);")
            run("pg_dump", "-w", *connection, "-Fc", "-f", str(stale))
            run("psql", "-X", "-w", *connection, "-v", "ON_ERROR_STOP=1", "-c",
                "UPDATE workflow_entity SET name = 'fresh-canary' WHERE id = 1;")
            run("pg_dump", "-w", *connection, "-Fc", "-f", str(archive))
        finally:
            server.terminate()
            try:
                server.wait(timeout=5)
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait()

        original = archive.read_bytes()
        digest = hashlib.sha256(original).hexdigest()
        modified = root / "modified.dump"
        modified.write_bytes(original[:-1] + bytes([original[-1] ^ 1]))
        for label, file, workflows, code, status, item, reason in (
            ("normal", archive, 3, 0, "PASS", "workflow_entity", None),
            ("one_byte_changed", modified, 3, 1, "FAIL", "sha256", "sha256_mismatch"),
            ("count_mismatch", archive, 4, 1, "FAIL", "workflow_entity", "count_mismatch"),
        ):
            result = subprocess.run(
                [sys.executable, str(WORKSPACE / "restoreproof.py"), str(file),
                 "--workflows", str(workflows), "--credentials", "2",
                 "--n8n-version", "1.100.0", "--sha256", digest],
                capture_output=True, text=True, timeout=300,
            )
            print(label, result.stdout, flush=True)
            report = json.loads(result.stdout)
            assert (result.returncode, report["status"]) == (code, status)
            assert report["checks"][item].get("reason") == reason
        manifests = root / "manifests"
        manifests.mkdir()
        manifest = manifests / "capture.json"
        for label, file, count, name, code, item, status, reason in (
            ("normal", archive, 3, "fresh-canary", 2, "canary", "PASS", None),
            ("one_byte_changed", modified, 3, "fresh-canary", 1, "sha256", "FAIL",
             "sha256_mismatch"),
            ("count_mismatch", archive, 4, "fresh-canary", 1, "workflow_entity", "FAIL",
             "count_mismatch"),
            ("stale_canary", stale, 3, "fresh-canary", 1, "canary", "FAIL", "canary_missing"),
        ):
            manifest.write_text(json.dumps({
                "schema_version": 1, "n8n_version": "1.100.0",
                "backup_sha256": hashlib.sha256(stale.read_bytes()).hexdigest()
                if file == stale else digest,
                "counts": {"workflow_entity": count, "credentials_entity": 2},
                "canary": {"workflow_id": "1", "workflow_name": name},
            }), encoding="utf-8")
            log = root / f"{label}.json"
            result = subprocess.run(
                [sys.executable, str(WORKSPACE / "restoreproof.py"), str(file),
                 "--manifest", str(manifest),
                 "--manifest-sha256", hashlib.sha256(manifest.read_bytes()).hexdigest(),
                 "--verification-log", str(log)],
                capture_output=True, text=True, timeout=300,
            )
            print("week2", label, result.stdout, flush=True)
            assert result.returncode == code, result.stderr
            report = json.loads(result.stdout)
            checks = report["checks"]
            assert checks[item]["status"] == status
            assert checks[item].get("reason") == reason
            if label == "one_byte_changed":
                assert checks["restore"]["status"] == "SKIPPED"
            else:
                assert checks["restore"]["status"] == "PASS"
                assert checks["native_network_probe"]["status"] == "PASS"
                assert checks["cleanup"]["status"] == "PASS"
                assert checks["credentials_decryption"]["reason"] == "key_missing"
            if label == "stale_canary":
                assert all(checks[table]["status"] == "PASS"
                           for table in ("workflow_entity", "credentials_entity"))
            evidence = json.loads(log.read_text(encoding="utf-8"))
            record = evidence["record"]
            canonical = json.dumps(record, sort_keys=True, separators=(",", ":"))
            assert hashlib.sha256(canonical.encode()).hexdigest() == evidence["record_sha256"]
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

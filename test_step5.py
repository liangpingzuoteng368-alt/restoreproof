"""Synthetic Step 5 tests through the manifest CLI."""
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


class Step5Tests(unittest.TestCase):
    def run_drill(self, *, key="synthetic-key", contaminated=None, docker=True,
                  image_available=True, invalid_dump=False, migration=False,
                  startup_exit=None, target_version=cli.MIGRATION_VERSION,
                  removal_failures=0, decrypt_timeout=False):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            dump = root / "backup.dump"
            payload = b"PGDMP synthetic"
            dump.write_bytes(payload + (b"modified" if invalid_dump else b""))
            metadata = root / "metadata"
            metadata.mkdir()
            manifest = metadata / "manifest.json"
            manifest.write_text(json.dumps({
                "schema_version": 1,
                "backup_sha256": hashlib.sha256(payload).hexdigest(),
                "n8n_version": cli.N8N_VERSION,
                "counts": {"workflow_entity": 1, "credentials_entity": 1},
                "canary": {"workflow_id": "workflow-id", "workflow_name": "synthetic-canary"},
            }))
            log = root / "verify.json"
            argv = ["restoreproof.py", str(dump), "--docker", "--manifest", str(manifest),
                    "--manifest-sha256", hashlib.sha256(manifest.read_bytes()).hexdigest(),
                    "--verification-log", str(log)]
            image = cli.N8N_IMAGE
            if migration:
                digest = "a" * 64
                image = f"{cli.MIGRATION_IMAGE_REPO}@sha256:{digest}"
                argv.extend(["--migration-rehearsal", digest])
            if key is not None:
                key_file = metadata / "key"
                key_file.write_text(key + "\n")
                argv.extend(["--key-file", str(key_file)])

            events = []
            startup_snapshot_count = 0
            created = set()
            remaining = set()
            checked = set()

            def record_container(flags):
                name = flags[flags.index("--name") + 1]
                created.add(name)
                remaining.add(name)

            def docker_run(command, **options):
                nonlocal startup_snapshot_count, removal_failures
                self.assertEqual(command[:3], ["docker", "--host", cli.DOCKER_SOCKET])
                if key is not None:
                    self.assertTrue(all(key not in value for value in command))
                action, *flags = command[3:]
                result, output = 0, b""
                if action == "run":
                    record_container(flags)
                if action == "rm":
                    name = flags[-1]
                    role = name.rsplit("-", 1)[-1]
                    events.append(f"rm:{role}")
                    if role == "version" and removal_failures:
                        removal_failures -= 1
                        result = 1
                    else:
                        self.assertIn(name, remaining)
                        remaining.remove(name)
                elif action == "ps":
                    self.assertEqual(flags[:2], ["-aq", "--filter"])
                    name = flags[-1].removeprefix("name=^/").removesuffix("$")
                    checked.add(name)
                    output = b"container-id\n" if name in remaining else b""
                elif action == "image":
                    self.assertIn(flags[-1], (cli.POSTGRES_IMAGE, image))
                    result = int(not image_available)
                elif action == "run" and flags[-1] == "--version":
                    self.assertIn(image, flags)
                    self.assertIn("--pull=never", flags)
                    events.append("version")
                    output = target_version.encode() + b"\n"
                elif action == "stop":
                    events.append("stop")
                elif action == "run" and flags[-1] == "decrypt":
                    events.append("decrypt")
                    self.assertTrue(flags[flags.index("--network") + 1].endswith("-pg"))
                    self.assertIn(image, flags)
                    self.assertIn("DB_POSTGRESDB_DATABASE=" +
                                  (cli.STARTUP_DB if migration else cli.BASE_DB), flags)
                    self.assertEqual(json.loads(options["input"])["key"], key)
                    evidence = ({"outcome": "decryption_failed", "success_count": 0,
                                 "failed_credential_ids": ["credential-id"]}
                                if key == "wrong-key" else {"outcome": "ok", "success_count": 1})
                    if decrypt_timeout:
                        raise subprocess.TimeoutExpired(command, options["timeout"])
                    output = json.dumps(evidence).encode()
                elif action == "exec" and "ls" in flags:
                    output = b"lo\n"
                elif action == "exec" and "pg_restore" in flags:
                    self.assertEqual(options["stdin"].read(), payload)
                    events.append("restore")
                elif action == "exec" and "pg_dump" in flags:
                    database = flags[flags.index("-d") + 1]
                    output = b"CREATE TABLE synthetic();\n"
                    if (database == cli.STARTUP_DB and startup_snapshot_count
                            and contaminated == "schema_sha256"):
                        output += b"ALTER TABLE synthetic ADD COLUMN changed text;\n"
                elif action == "exec" and "psql" in flags:
                    sql = flags[-1]
                    database = flags[flags.index("-d") + 1]
                    if "json_build_object" in sql:
                        status = {"workflow_entity": 1, "credentials_entity": 1,
                                  "last_migration": {"id": 89}, "migrations_count": 89}
                        if database == cli.STARTUP_DB:
                            if startup_snapshot_count and migration:
                                status.update(migrations_count=92, last_migration={"id": 92},
                                              workflow_entity=2)
                            if startup_snapshot_count and contaminated == "last_migration":
                                status["last_migration"] = {"id": 90}
                            if startup_snapshot_count and contaminated == "workflow_entity":
                                status["workflow_entity"] = 2
                            startup_snapshot_count += 1
                        output = json.dumps(status).encode()
                        events.append(f"snapshot:{database}")
                    elif "json_agg" in sql:
                        output = b'["credential-id"]\n'
                    elif "SELECT count(*)" in sql:
                        output = b"1\n"
                    elif flags[-2:] == ["-f", "-"]:
                        output = b"t\n"
                    elif "DELETE FROM public.webhook_entity" in sql:
                        events.append("disable_webhooks")
                    elif "UPDATE public.workflow_entity" in sql:
                        events.append("disable_workflows")
                elif action == "exec" and "node" in flags:
                    self.assertIn("127.0.0.1:5678/healthz", flags[-1])
                    events.append("readiness" if "/healthz/readiness" in flags[-1] else "health")
                    output = b"200\n"
                return subprocess.CompletedProcess(command, result, output)

            stdout = io.StringIO()
            with (patch.object(sys, "argv", argv), contextlib.redirect_stdout(stdout),
                  patch.object(cli.shutil, "which", return_value="docker" if docker else None),
                  patch.object(cli.subprocess, "run", side_effect=docker_run) as run,
                  patch.object(cli.subprocess, "Popen") as start):
                process = start.return_value.__enter__.return_value
                process.poll.return_value = startup_exit

                def record_start(payload):
                    self.assertEqual(json.loads(payload)["key"], key)
                    record_container(start.call_args.args[0])
                    events.append("start")

                process.stdin.write.side_effect = record_start
                code = cli.main()
                if start.called:
                    self.assertIn(image, start.call_args.args[0])
                if not docker or invalid_dump:
                    run.assert_not_called()
            evidence = json.loads(log.read_bytes())
            record = evidence["record"]
            canonical = json.dumps(record, sort_keys=True, separators=(",", ":")).encode()
            self.assertEqual(evidence["record_sha256"], hashlib.sha256(canonical).hexdigest())
            self.assertEqual(json.loads(stdout.getvalue()),
                             {name: value for name, value in record.items()
                              if name not in ("started_at", "finished_at")})
            self.assertEqual(checked, created)
            if created:
                self.assertEqual(record["checks"]["cleanup"]["status"],
                                 "INCOMPLETE" if remaining else "PASS")
            if key:
                self.assertNotIn(key, log.read_text())
            if migration:
                self.assertEqual(record["scope"], "migration rehearsal")
                self.assertEqual(record["source_n8n_version"], cli.N8N_VERSION)
                self.assertEqual(record["target_n8n_version"], cli.MIGRATION_VERSION)
                self.assertEqual(record["target_n8n_image"], image)
                self.assertEqual(record["status"], ("移行成功", "移行失敗", "判定不能")[code])
            else:
                self.assertEqual(record["scope"], "week2_docker")
                self.assertEqual(record["status"], ("PASS", "FAIL", "INCOMPLETE")[code])
                self.assertNotIn("migration_changes", record["checks"])
            return code, record["checks"], events

    def test_correct_key_and_startup(self):
        code, checks, events = self.run_drill()
        self.assertEqual(code, 0)
        self.assertEqual(checks["credentials_decryption"]["success_count"], 1)
        self.assertEqual(checks["n8n_startup"]["http_status"], 200)
        self.assertEqual(checks["cleanup"]["status"], "PASS")
        self.assertEqual(events, ["restore", "snapshot:restoreproof", "decrypt",
                                  "rm:decrypt", "snapshot:restoreproof", "disable_workflows", "disable_webhooks",
                                  "snapshot:restoreproof_startup", "start", "health", "stop",
                                  "snapshot:restoreproof_startup", "rm:start", "rm:pg"])

    def test_wrong_key(self):
        code, checks, events = self.run_drill(key="wrong-key")
        self.assertEqual(code, 1)
        self.assertEqual(checks["credentials_decryption"]["status"], "FAIL")
        self.assertEqual(checks["credentials_decryption"]["failed_credential_ids"], ["credential-id"])
        self.assertEqual(checks["n8n_startup"]["status"], "SKIPPED")
        self.assertNotIn("start", events)

    def test_missing_key(self):
        code, checks, events = self.run_drill(key=None)
        self.assertEqual(code, 2)
        self.assertEqual(checks["credentials_decryption"]["reason"], "key_missing")
        self.assertEqual(events, ["restore", "rm:pg"])

    def test_startup_contamination(self):
        for field in ("workflow_entity", "last_migration", "schema_sha256"):
            with self.subTest(field=field):
                code, checks, _ = self.run_drill(contaminated=field)
                self.assertEqual(code, 2)
                self.assertEqual(checks["credentials_decryption"]["status"], "PASS")
                self.assertEqual(checks["n8n_startup"]["reason"], "database_contamination")
                self.assertEqual(checks["n8n_startup"]["changed"], [field])
                self.assertEqual(checks["n8n_startup"]["http_status"], 200)

    def test_docker_or_image_unavailable(self):
        for docker, image_available, reason in ((False, True, "docker_unavailable"),
                                               (True, False, "pinned_image_unavailable")):
            with self.subTest(reason=reason):
                code, checks, events = self.run_drill(docker=docker, image_available=image_available)
                self.assertEqual(code, 2)
                self.assertEqual(checks["restore"]["reason"], reason)
                self.assertEqual(events, [])

    def test_bad_hash_stops_before_docker(self):
        code, checks, events = self.run_drill(invalid_dump=True)
        self.assertEqual(code, 1)
        self.assertEqual(checks["sha256"]["reason"], "sha256_mismatch")
        self.assertEqual(events, [])

    def test_migration_success_checks_readiness_before_decryption(self):
        code, checks, events = self.run_drill(migration=True)
        self.assertEqual(code, 0)
        self.assertEqual(checks["n8n_startup"]["readiness_http_status"], 200)
        self.assertEqual(checks["credentials_decryption"]["success_count"], 1)
        self.assertEqual(events, ["version", "rm:version", "restore", "disable_workflows", "disable_webhooks",
                                  "snapshot:restoreproof_startup", "start", "health", "readiness",
                                  "stop", "snapshot:restoreproof_startup", "rm:start", "decrypt",
                                  "rm:decrypt", "rm:pg"])

    def test_migration_startup_failure_skips_decryption(self):
        code, checks, events = self.run_drill(migration=True, startup_exit=1)
        self.assertEqual(code, 1)
        self.assertEqual(checks["n8n_startup"]["reason"], "n8n_startup_failed")
        self.assertEqual(checks["n8n_startup"]["exit_code"], 1)
        self.assertEqual(checks["migration_changes"]["status"], "PASS")
        self.assertEqual(checks["cleanup"]["status"], "PASS")
        self.assertNotIn("decrypt", events)

    def test_migration_records_before_and_after_changes(self):
        code, checks, _ = self.run_drill(migration=True)
        self.assertEqual(code, 0)
        changes = checks["migration_changes"]
        self.assertEqual(changes["changed"], ["last_migration", "migrations_count", "workflow_entity"])
        self.assertEqual(changes["migrations_count_delta"], 3)
        for label, snap, migrations, workflows in (
                ("before", changes["before"], 89, 1), ("after", changes["after"], 92, 2)):
            with self.subTest(label=label):
                self.assertEqual(snap["last_migration"], {"id": migrations})
                self.assertEqual(snap["migrations_count"], migrations)
                self.assertEqual(snap["workflow_entity"], workflows)
                self.assertEqual(snap["credentials_entity"], 1)

    def test_migration_wrong_key_fails_after_startup(self):
        code, checks, events = self.run_drill(migration=True, key="wrong-key")
        self.assertEqual(code, 1)
        self.assertEqual(checks["n8n_startup"]["status"], "PASS")
        self.assertEqual(checks["credentials_decryption"]["reason"], "decryption_failed")
        self.assertEqual(events[-3:], ["decrypt", "rm:decrypt", "rm:pg"])

    def test_migration_prerequisite_failures_are_inconclusive(self):
        for options, stage, reason in (
                ({"key": None}, "credentials_decryption", "key_missing"),
                ({"target_version": cli.N8N_VERSION}, "target_version", "target_version_mismatch"),
                ({"invalid_dump": True}, "sha256", "sha256_mismatch")):
            with self.subTest(reason=reason):
                code, checks, events = self.run_drill(migration=True, **options)
                self.assertEqual(code, 2)
                self.assertEqual(checks[stage]["reason"], reason)
                self.assertNotIn("start", events)

    def test_cleanup_retries_removal_and_checks_for_leftovers(self):
        for failures, expected_code in ((1, 0), (2, 2)):
            with self.subTest(failures=failures):
                code, checks, events = self.run_drill(migration=True, removal_failures=failures)
                self.assertEqual(code, expected_code)
                self.assertEqual(events[:3], ["version", "rm:version", "restore"])
                self.assertEqual(events[-3:], ["rm:decrypt", "rm:version", "rm:pg"])
                self.assertEqual(checks["credentials_decryption"]["status"], "PASS")
                if failures == 2:
                    self.assertEqual(checks["cleanup"]["reason"], "container_cleanup_failed")

    def test_decrypt_timeout_removes_container_in_both_modes(self):
        for migration in (False, True):
            with self.subTest(migration=migration):
                code, checks, events = self.run_drill(migration=migration, decrypt_timeout=True)
                self.assertEqual(code, 2)
                self.assertEqual(checks["cleanup"]["status"], "PASS")
                stage, reason = (("migration_runtime", "docker_execution_error") if migration
                                 else ("credentials_decryption", "credential_check_timeout"))
                self.assertEqual(checks[stage]["reason"], reason)
                index = events.index("decrypt")
                self.assertEqual(events[index + 1], "rm:decrypt")

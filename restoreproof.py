#!/usr/bin/env python3
import argparse
import ctypes as C
from datetime import datetime, timezone
import errno
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import socket
import sys
import subprocess
import tempfile
import time

WORKSPACE = Path(__file__).resolve().parent
TABLES = ("workflow_entity", "credentials_entity")
TOOLS = ("initdb", "postgres", "psql", "pg_restore")
EXIT_CODES = {"PASS": 0, "FAIL": 1, "INCOMPLETE": 2}


POSTGRES_IMAGE = ("postgres@sha256:"
                  "ce81150802644ddfac1db4da9e63be6f2a3818aa6ee98a7a28838aeea65dc37a")
N8N_IMAGE = ("docker.n8n.io/n8nio/n8n@sha256:"
             "c6eb44cb25f116661b275739e7ec3e8b830aa6df522b084bd28479d64be475c8")
N8N_VERSION = "1.100.0"
MIGRATION_VERSION = "2.47.4"
MIGRATION_IMAGE_REPO = "docker.n8n.io/n8nio/n8n"
MIGRATION_EXIT_CODES = {"移行成功": 0, "移行失敗": 1, "判定不能": 2}
DOCKER_SOCKET = "unix:///var/run/docker.sock"
BASE_DB = "restoreproof"
STARTUP_DB = "restoreproof_startup"


class NetworkFilter:
    """Block creation of non-Unix sockets in PostgreSQL and its children."""

    class Comparison(C.Structure):
        _fields_ = [("arg", C.c_uint), ("op", C.c_int),
                    ("datum_a", C.c_uint64), ("datum_b", C.c_uint64)]

    def __init__(self):
        if not sys.platform.startswith("linux"):
            raise OSError("Linux is required")
        self.lib = C.CDLL("libseccomp.so.2")
        signatures = {
            "seccomp_init": (C.c_void_p, [C.c_uint32]),
            "seccomp_release": (None, [C.c_void_p]),
            "seccomp_load": (C.c_int, [C.c_void_p]),
            "seccomp_syscall_resolve_name": (C.c_int, [C.c_char_p]),
            "seccomp_rule_add_array": (
                C.c_int, [C.c_void_p, C.c_uint32, C.c_int, C.c_uint,
                          C.POINTER(self.Comparison)]
            ),
        }
        for name, (result, arguments) in signatures.items():
            function = getattr(self.lib, name)
            function.restype = result
            function.argtypes = arguments

    def __call__(self):
        context = self.lib.seccomp_init(0x7FFF0000)  # SCMP_ACT_ALLOW
        if not context:
            raise OSError("seccomp_init failed")
        try:
            deny = 0x00050000 | errno.EPERM  # SCMP_ACT_ERRNO
            non_unix = self.Comparison(0, 1, socket.AF_UNIX, 0)  # SCMP_CMP_NE
            rules = [(b"socket", non_unix), (b"socketpair", non_unix),
                     (b"io_uring_setup", None)]
            for name, comparison in rules:
                syscall = self.lib.seccomp_syscall_resolve_name(name)
                if syscall < 0 or self.lib.seccomp_rule_add_array(
                    context, deny, syscall, int(comparison is not None),
                    C.pointer(comparison) if comparison is not None else None,
                ) != 0:
                    raise OSError("seccomp_rule_add_array failed")
            if self.lib.seccomp_load(context) != 0:
                raise OSError("seccomp_load failed")
        finally:
            self.lib.seccomp_release(context)


def check(status, reason=None, *, performed=None, **details):
    item = {"performed": status != "SKIPPED" if performed is None else performed,
            "status": status, **details}
    if reason:
        item["reason"] = reason
    return item


def compare_restored_data(query, checks, expected, canary):
    for table in TABLES:
        result = query(table, "-c", f"SELECT count(*) FROM public.{table}")
        if result.returncode or not re.fullmatch(rb"[0-9]+\n", result.stdout):
            checks[table] = check("FAIL", "count_query_failed",
                                  expected=expected[table])
            continue
        actual = int(result.stdout)
        checks[table] = check("PASS" if actual == expected[table] else "FAIL",
                              None if actual == expected[table] else "count_mismatch",
                              expected=expected[table], actual=actual)
    if canary is not None:
        result = query(
            "canary", "-v", f"workflow_id={canary['workflow_id']}",
            "-v", f"workflow_name={canary['workflow_name']}",
            "-f", "-", stdin=None,
            input=b"SELECT EXISTS (SELECT 1 FROM public.workflow_entity "
                  b"WHERE id::text = :'workflow_id' AND name = :'workflow_name');",
        )
        if result.returncode or result.stdout not in (b"t\n", b"f\n"):
            checks["canary"] = check("FAIL", "canary_query_failed")
        elif result.stdout == b"t\n":
            checks["canary"] = check("PASS")
        else:
            checks["canary"] = check("FAIL", "canary_missing")


def restore_and_count(archive, checks, expected, canary=None):
    binaries = {name: shutil.which(name) for name in TOOLS}
    missing = [name for name, path in binaries.items() if path is None]
    if missing:
        checks["restore"] = check("INCOMPLETE", "missing_postgresql_tools",
                                  performed=False, missing=missing)
        return
    if os.geteuid() == 0:
        checks["restore"] = check("INCOMPLETE", "run_as_non_root", performed=False)
        return
    try:
        network_filter = NetworkFilter()
    except (OSError, AttributeError):
        checks["restore"] = check("INCOMPLETE", "network_filter_unavailable",
                                  performed=False)
        return

    if canary is not None:
        try:
            probe = subprocess.run(
                [sys.executable, "-I", str(Path(__file__).resolve()), "--probe-network"],
                env={}, preexec_fn=network_filter, capture_output=True, timeout=10,
            )
            if probe.returncode:
                raise OSError("socket probe failed")
        except (OSError, subprocess.SubprocessError):
            checks["native_network_probe"] = check("INCOMPLETE", "network_probe_failed")
            return
        checks["native_network_probe"] = check("PASS")

    directory = None
    stage = "initdb"
    try:
        with tempfile.TemporaryDirectory(prefix=".pg-", dir=WORKSPACE) as directory:
            root = Path(directory)
            socket_dir = root / "s"
            socket_dir.mkdir(mode=0o700)
            options = dict(
                cwd=root,
                env={"PATH": os.defpath, "HOME": str(root), "LC_ALL": "C",
                     "PGCONNECT_TIMEOUT": "2"},
                preexec_fn=network_filter,
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )

            def run(name, *args, **overrides):
                return subprocess.run([binaries[name], *args], timeout=60,
                                      **(options | overrides))

            user = "restoreproof"
            if run("initdb", "-D", "db", "-U", user, "--auth-local=trust",
                   "--auth-host=reject", "--no-instructions").returncode:
                checks["restore"] = check("INCOMPLETE", "initdb_failed", performed=False)
                return
            stage = "postgres"
            connection = ("-h", str(socket_dir), "-p", "5432", "-U", user, "-d", "postgres")
            server = subprocess.Popen(
                [binaries["postgres"], "-D", "db", "-c", "listen_addresses=",
                 "-c", f"unix_socket_directories={socket_dir}", "-c", "unix_socket_permissions=0700",
                 "-p", "5432"],
                start_new_session=True, **options,
            )
            try:
                deadline = time.monotonic() + 10
                while server.poll() is None and time.monotonic() < deadline:
                    if run("psql", "-X", "-w", *connection, "-c", "SELECT 1").returncode == 0:
                        break
                    time.sleep(0.1)
                else:
                    checks["restore"] = check("INCOMPLETE", "postgres_not_ready",
                                              performed=False)
                    return
                stage = "restore"
                if run("pg_restore", "-w", *connection, "--format=custom", "--no-owner", "--no-privileges",
                       "--single-transaction", "--exit-on-error", stdin=archive).returncode:
                    checks["restore"] = check("FAIL", "pg_restore_failed")
                    return
                checks["restore"] = check("PASS")

                def query(item, *flags, **options):
                    nonlocal stage
                    stage = item
                    return run("psql", "-X", "-w", *connection, "-At",
                               "-v", "ON_ERROR_STOP=1", *flags,
                               stdout=subprocess.PIPE, **options)

                compare_restored_data(query, checks, expected, canary)
            finally:
                if server.poll() is None:
                    server.terminate()
                    try:
                        server.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        os.killpg(server.pid, signal.SIGKILL)
                        server.wait()
    except (OSError, subprocess.SubprocessError, KeyError):
        item = stage if stage in checks else "restore"
        checks[item] = check("INCOMPLETE", f"{stage}_execution_error",
                             performed=stage in ("restore", *TABLES, "canary"))
    finally:
        if canary is not None and directory is not None:
            checks["cleanup"] = (check("INCOMPLETE", "temporary_cluster_cleanup_failed")
                                 if os.path.lexists(directory) else check("PASS"))


class Step5Error(Exception):
    pass


def snapshot(query, schema_dump):
    row = query("-c", """
        SELECT json_build_object(
            'workflow_entity', (SELECT count(*) FROM public.workflow_entity),
            'credentials_entity', (SELECT count(*) FROM public.credentials_entity),
            'migrations_count', (SELECT count(*) FROM public.migrations),
            'last_migration', (SELECT to_jsonb(m) FROM public.migrations m
                               ORDER BY id DESC LIMIT 1))
    """)
    if row.returncode or schema_dump.returncode:
        raise Step5Error("database_snapshot_failed")
    evidence = json.loads(row.stdout)
    # Newer pg_dump builds emit randomized psql restrict keys in each dump.
    schema = re.sub(rb"(?m)^\\(?:un)?restrict [^\n]+\n", b"", schema_dump.stdout)
    evidence["schema_sha256"] = hashlib.sha256(schema).hexdigest()
    return evidence


def with_snapshots(before, after, result):
    changed = sorted(name for name in before if before[name] != after[name])
    details = {"before": before, "after": after, "changed": changed}
    if changed:
        return check("INCOMPLETE", "database_contamination", **details,
                     observed_status=result["status"],
                     **{name: result[name] for name in
                        ("http_status", "success_count", "failed_credential_ids")
                        if name in result})
    return {**result, **details}


def read_key(args):
    if getattr(args, "key_file", None) is None:
        return None, "key_missing"
    try:
        key_path = args.key_file.resolve(strict=True)
        dump_path = args.dump.resolve(strict=True)
        if key_path.parent == dump_path.parent or key_path.samefile(dump_path):
            return None, "separate_key_directory_required"
        with key_path.open("rb") as source:
            data = source.read(4097)
        key = data.decode("utf-8").removesuffix("\n").removesuffix("\r")
        if not key or "\x00" in key or "\r" in key or "\n" in key or len(data) > 4096:
            return None, "key_invalid"
    except (OSError, RuntimeError, UnicodeError):
        return None, "key_unreadable"
    return key, None


class DockerDrill:
    def __init__(self, executable):
        self.command = [executable, "--host", DOCKER_SOCKET]
        self.prefix = "restoreproof-" + secrets.token_hex(10)
        self.pg = self.prefix + "-pg"
        self.containers = []
        self.removed_containers = set()
        self.password = secrets.token_hex(24)
        self.runtime = (WORKSPACE / "step5_runtime.js").read_text(encoding="utf-8")
        self.image = N8N_IMAGE

    def run(self, *args, stdin=None, input=None, capture=False, timeout=60):
        return subprocess.run(
            [*self.command, *args], input=input, timeout=timeout,
            stdin=stdin if input is not None or stdin is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE if capture else subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

    def ensure(self, *args, reason, **options):
        result = self.run(*args, **options)
        if result.returncode:
            raise Step5Error(reason)
        return result

    def query(self, database, *flags, **options):
        return self.run("exec", "-i", self.pg, "psql", "-X", "-w", "-U", "postgres",
                        "-d", database, "-At", "-v", "ON_ERROR_STOP=1",
                        *flags, capture=True, **options)

    def sql(self, database, sql):
        if self.query(database, "-c", sql).returncode:
            raise Step5Error("database_setup_failed")

    def prepare(self):
        self.ensure("info", "--format", "{{.ServerVersion}}", reason="docker_unavailable")
        for image in (POSTGRES_IMAGE, self.image):
            self.ensure("image", "inspect", image, reason="pinned_image_unavailable")
        self.containers.append(self.pg)
        self.ensure(
            "run", "--pull=never", "-d", "--name", self.pg, "--network", "none",
            "--log-driver", "none", "--tmpfs", "/var/lib/postgresql/data",
            "-e", "POSTGRES_PASSWORD=" + secrets.token_hex(24), POSTGRES_IMAGE,
            "postgres", "-c", "listen_addresses=127.0.0.1",
            reason="postgres_container_failed",
        )
        links = self.ensure("exec", self.pg, "ls", "-1", "/sys/class/net",
                            reason="network_probe_failed", capture=True)
        if links.stdout.split() != [b"lo"]:
            raise Step5Error("network_probe_failed")
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            if self.run("exec", self.pg, "pg_isready", "-h", "127.0.0.1",
                        "-U", "postgres", timeout=5).returncode == 0:
                break
            time.sleep(0.25)
        else:
            raise Step5Error("postgres_not_ready")

        self.sql("postgres", f"CREATE ROLE n8n LOGIN PASSWORD '{self.password}'")
        self.sql("postgres", f"CREATE DATABASE {BASE_DB} OWNER n8n")

    def restore(self, archive):
        return self.run(
            "exec", "-i", self.pg, "pg_restore", "-w", "-U", "postgres", "-d", BASE_DB,
            "--role=n8n", "--no-owner", "--no-privileges", "--single-transaction",
            "--exit-on-error", "--format=custom", stdin=archive, timeout=180,
        )

    def evidence(self, database):
        schema = self.run("exec", self.pg, "pg_dump", "-w", "-U", "postgres",
                          "-d", database, "--schema-only", "--no-owner",
                          "--no-privileges", capture=True)
        return snapshot(lambda *flags: self.query(database, *flags), schema)

    def n8n_command(self, name, database, action):
        self.containers.append(name)
        settings = {
            "DB_TYPE": "postgresdb", "DB_POSTGRESDB_HOST": "127.0.0.1",
            "DB_POSTGRESDB_USER": "n8n", "DB_POSTGRESDB_DATABASE": database,
            "N8N_USER_FOLDER": "/tmp", "N8N_LISTEN_ADDRESS": "127.0.0.1",
            "N8N_DIAGNOSTICS_ENABLED": "false", "N8N_VERSION_NOTIFICATIONS_ENABLED": "false",
            "N8N_TEMPLATES_ENABLED": "false", "N8N_COMMUNITY_PACKAGES_ENABLED": "false",
        }
        return [
            "run", "--pull=never", "-i", "--init", "--name", name,
            "--network", "container:" + self.pg, "--log-driver", "none",
            "--user", "1000:1000", "--read-only", "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges", "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,mode=1777",
            *[argument for name, value in settings.items() for argument in ("-e", f"{name}={value}")],
            "--entrypoint", "node", self.image, "-e", self.runtime, action,
        ]

    def decrypt(self, key, expected_count, database=BASE_DB):
        if expected_count == 0:
            return check("INCOMPLETE", "no_credentials_to_verify", performed=False)
        result = self.query(database, "-c",
                            "SELECT json_agg(id::text ORDER BY id) FROM public.credentials_entity")
        if result.returncode:
            raise Step5Error("credential_id_query_failed")
        ids = json.loads(result.stdout)
        if not isinstance(ids, list) or len(ids) != expected_count:
            raise Step5Error("credential_id_query_failed")
        name = self.prefix + "-decrypt"
        try:
            result = self.run(
                *self.n8n_command(name, database, "decrypt"),
                input=json.dumps({"key": key, "password": self.password, "ids": ids}).encode(),
                capture=True, timeout=180,
            )
        finally:
            self.remove_container(name)
        if result.returncode:
            return check("INCOMPLETE", "credential_check_runtime_failed")
        evidence = json.loads(result.stdout)
        outcome = evidence["outcome"]
        if outcome == "ok" and evidence["success_count"] == expected_count:
            return check("PASS", success_count=expected_count)
        if outcome == "decryption_failed":
            return check("FAIL", outcome, success_count=evidence["success_count"],
                         failed_credential_ids=evidence["failed_credential_ids"])
        return check("INCOMPLETE", "credential_" + outcome
                     if outcome in ("invalid_export", "export_failed")
                     else "credential_check_runtime_failed")

    def prepare_startup_copy(self):
        self.sql("postgres", f"CREATE DATABASE {STARTUP_DB} TEMPLATE {BASE_DB} OWNER n8n")
        self.sql("postgres", f"ALTER DATABASE {BASE_DB} ALLOW_CONNECTIONS false")
        self.sql(STARTUP_DB, "UPDATE public.workflow_entity SET active = false WHERE active")
        self.sql(STARTUP_DB, "DELETE FROM public.webhook_entity")

    def startup(self, key):
        self.prepare_startup_copy()
        before = self.evidence(STARTUP_DB)
        try:
            result = self.check_startup(key)
            return with_snapshots(before, self.evidence(STARTUP_DB), result)
        finally:
            self.remove_container(self.prefix + "-start")

    def check_startup(self, key, *, migration=False):
        name = self.prefix + "-start"
        args = self.n8n_command(name, STARTUP_DB, "start")
        payload = json.dumps({"key": key, "password": self.password}).encode()
        probe = (
            "fetch('http://127.0.0.1:5678/healthz',{redirect:'manual',signal:AbortSignal.timeout(1000)})"
            ".then(r=>console.log(r.status)).catch(()=>process.exitCode=1)"
        )
        readiness_probe = probe.replace("/healthz", "/healthz/readiness")
        http_status = readiness_status = None
        with subprocess.Popen([*self.command, *args], stdin=subprocess.PIPE,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as process:
            try:
                try:
                    process.stdin.write(payload)
                    process.stdin.close()
                except BrokenPipeError:
                    if not migration:
                        raise
                deadline = time.monotonic() + (180 if migration else 60)
                while process.poll() is None and time.monotonic() < deadline:
                    try:
                        response = self.run("exec", name, "node", "-e", probe,
                                            capture=True, timeout=5)
                    except subprocess.TimeoutExpired:
                        continue
                    if not response.returncode and re.fullmatch(rb"[1-5][0-9]{2}\n", response.stdout):
                        http_status = int(response.stdout)
                        if http_status == 200:
                            if not migration:
                                break
                            try:
                                ready = self.run("exec", name, "node", "-e", readiness_probe,
                                                 capture=True, timeout=5)
                            except subprocess.TimeoutExpired:
                                continue
                            if not ready.returncode and re.fullmatch(rb"[1-5][0-9]{2}\n", ready.stdout):
                                readiness_status = int(ready.stdout)
                                if readiness_status == 200:
                                    break
                    time.sleep(0.5)
                exit_code = process.poll()
            finally:
                try:
                    if process.poll() is None:
                        self.ensure("stop", "-t", "10", name, reason="n8n_stop_failed",
                                    timeout=20)
                finally:
                    if process.poll() is None:
                        process.terminate()
        healthy = http_status == 200 and exit_code is None
        if not migration:
            return (check("PASS", http_status=200) if healthy else
                    check("INCOMPLETE", "n8n_healthcheck_failed", http_status=http_status))
        details = {"http_status": http_status, "readiness_http_status": readiness_status,
                   "exit_code": exit_code}
        if healthy and readiness_status == 200:
            return check("PASS", **details)
        if exit_code in (125, 126, 127) or (exit_code is None and http_status is None):
            return check("INCOMPLETE", "n8n_startup_unobserved", **details)
        return check("FAIL", "n8n_startup_failed", **details)

    def check_migration_image_version(self):
        name = self.prefix + "-version"
        self.containers.append(name)
        try:
            version = self.ensure(
                "run", "--pull=never", "--name", name, "--network", "none", "--log-driver", "none",
                "--read-only", "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,mode=1777",
                "--user", "1000:1000", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                "-e", "N8N_USER_FOLDER=/tmp", "--entrypoint", "n8n", self.image, "--version",
                capture=True, reason="target_version_unavailable",
            )
            if version.stdout.strip() != MIGRATION_VERSION.encode():
                raise Step5Error("target_version_mismatch")
        finally:
            self.remove_container(name)

    def remove_container(self, name, *, reason=None):
        if name not in self.containers or name in self.removed_containers:
            return
        try:
            result = self.run("rm", "-f", "-v", name)
        except (OSError, subprocess.SubprocessError):
            if reason is not None:
                raise
            return
        if result.returncode == 0:
            self.removed_containers.add(name)
        elif reason is not None:
            raise Step5Error(reason)

    def cleanup(self):
        clean = True
        for container in reversed(self.containers):
            self.remove_container(container)
            try:
                remaining = self.run("ps", "-aq", "--filter", f"name=^/{container}$", capture=True)
                clean = clean and not remaining.returncode and not remaining.stdout.strip()
            except (OSError, subprocess.SubprocessError):
                clean = False
        return clean


def restore_with_docker(archive, checks, expected, canary, args):
    migration_image = getattr(args, "migration_image", None)
    key_requested = getattr(args, "key_file", None) is not None
    docker = shutil.which("docker")
    if not docker or args.n8n_version != N8N_VERSION:
        reason = "docker_unavailable" if not docker else "pinned_n8n_version_unavailable"
        checks["isolation"] = check("INCOMPLETE", reason, performed=False)
        checks["restore"] = check("INCOMPLETE", reason, performed=False)
        if key_requested:
            checks["credentials_decryption"] = check("INCOMPLETE", reason, performed=False)
        return

    drill = None
    stage = "isolation"
    try:
        drill = DockerDrill(docker)
        if migration_image:
            drill.image = migration_image
        drill.prepare()
        checks["isolation"] = check("PASS", network="shared_loopback_only",
                                    postgres_image=POSTGRES_IMAGE, n8n_image=drill.image)
        if migration_image:
            stage = "target_version"
            drill.check_migration_image_version()
            checks[stage] = check("PASS", actual=MIGRATION_VERSION)
        stage = "restore"
        if drill.restore(archive).returncode:
            checks[stage] = check("FAIL", "pg_restore_failed")
            return
        checks[stage] = check("PASS")
        stage = "database_checks"
        compare_restored_data(lambda item, *flags, **options: drill.query(BASE_DB, *flags, **options),
                              checks, expected, canary)
        if any(checks[name]["status"] != "PASS" for name in (*TABLES, "canary")):
            return
        if migration_image:
            stage = "migration_runtime"
            rehearse_migration(drill, checks, args)
            return
        stage = "credentials_decryption"
        key, key_reason = read_key(args)
        if key_reason:
            checks[stage] = check("INCOMPLETE", key_reason, performed=False)
            return
        before = drill.evidence(BASE_DB)
        try:
            result = drill.decrypt(key, expected["credentials_entity"])
        except subprocess.TimeoutExpired:
            result = check("INCOMPLETE", "credential_check_timeout")
            drill.remove_container(drill.prefix + "-decrypt", reason="credential_container_stop_failed")
        after = drill.evidence(BASE_DB)
        checks[stage] = with_snapshots(before, after, result)
        if checks[stage]["status"] != "PASS":
            return
        stage = "n8n_startup"
        checks[stage] = drill.startup(key)
    except (Step5Error, OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError) as exc:
        reason = str(exc) if isinstance(exc, Step5Error) else "docker_execution_error"
        checks[stage] = check("INCOMPLETE", reason)
        if stage == "isolation":
            checks["restore"] = check("INCOMPLETE", reason, performed=False)
            if key_requested:
                checks["credentials_decryption"] = check("INCOMPLETE", reason, performed=False)
    finally:
        if drill is not None and drill.containers:
            checks["cleanup"] = (check("PASS") if drill.cleanup() else
                                 check("INCOMPLETE", "container_cleanup_failed",
                                       container_prefix=drill.prefix))


def rehearse_migration(drill, checks, args):
    key, reason = read_key(args)
    if reason:
        checks["credentials_decryption"] = check("INCOMPLETE", reason, performed=False)
        return
    drill.prepare_startup_copy()
    before = drill.evidence(STARTUP_DB)
    checks["migration_changes"] = check("INCOMPLETE", "after_snapshot_unavailable", before=before)
    try:
        checks["n8n_startup"] = drill.check_startup(key, migration=True)
    finally:
        try:
            after = drill.evidence(STARTUP_DB)
            checks["migration_changes"] = check(
                "PASS", before=before, after=after,
                changed=sorted(name for name in before if before[name] != after[name]),
                migrations_count_delta=after["migrations_count"] - before["migrations_count"],
            )
        finally:
            drill.remove_container(drill.prefix + "-start")
    if checks["n8n_startup"]["status"] == "PASS":
        checks["credentials_decryption"] = drill.decrypt(
            key, after["credentials_entity"], database=STARTUP_DB)


def migration_report(checks, source_version, target_image):
    observed = [checks.get(name, {}).get("status")
                for name in ("n8n_startup", "credentials_decryption")]
    if "FAIL" in observed:
        status = "移行失敗"
    elif all(item["status"] == "PASS" for item in checks.values()) and observed == ["PASS", "PASS"]:
        status = "移行成功"
    else:
        status = "判定不能"
    return {"status": status, "scope": "migration rehearsal",
            "source_n8n_version": source_version, "target_n8n_version": MIGRATION_VERSION,
            "target_n8n_image": target_image, "checks": checks}


def verify(args, checks=None, canary=None):
    migration_image = getattr(args, "migration_image", None)
    expected = dict(zip(TABLES, (args.workflows, args.credentials)))
    checks = {**(checks or {}),
        "sha256": check("SKIPPED", "not_reached"),
        "restore": check("SKIPPED", "prerequisite_not_met"),
        **{table: check("SKIPPED", "restore_required", expected=count)
           for table, count in expected.items()},
        "credentials_decryption": (check("INCOMPLETE", "key_missing", performed=False)
                                   if canary else check("SKIPPED", "outside_prototype_scope")),
        "n8n_startup": check("SKIPPED", "container_isolation_required" if canary
                             else "outside_prototype_scope"),
    }
    if canary is not None and getattr(args, "docker", False):
        checks["credentials_decryption"] = (
            check("SKIPPED", "database_checks_required") if getattr(args, "key_file", None) else
            check("INCOMPLETE", "key_missing", performed=False)
        )
        checks["n8n_startup"] = check("SKIPPED", "restore_required" if migration_image
                                      else "decryption_required")
        if migration_image:
            checks["credentials_decryption"] = check("SKIPPED", "migration_startup_required")
    try:
        with tempfile.TemporaryFile(dir=WORKSPACE, buffering=0) as archive, args.dump.open("rb") as source:
            digest = hashlib.sha256()
            for block in iter(lambda: source.read(1024 * 1024), b""):
                digest.update(block)
                if archive.write(block) != len(block):
                    raise OSError("short write to dump snapshot")
            actual = digest.hexdigest()
            if args.sha256 is None:
                checks["sha256"] = check("INCOMPLETE", "reference_hash_missing",
                                         performed=False, actual=actual)
            elif not hmac.compare_digest(actual, args.sha256):
                checks["sha256"] = check("FAIL", "sha256_mismatch",
                                         expected=args.sha256, actual=actual)
            else:
                checks["sha256"] = check("PASS", expected=args.sha256, actual=actual)
            if (checks["sha256"]["status"] != "FAIL"
                    and checks.get("capture_integrity", {}).get("status") != "FAIL"):
                archive.seek(0)
                if archive.read(5) == b"PGDMP":
                    archive.seek(0)
                    if canary is not None and getattr(args, "docker", False):
                        restore_with_docker(archive, checks, expected, canary, args)
                    else:
                        restore_and_count(archive, checks, expected, canary)
                else:
                    checks["restore"] = check("INCOMPLETE", "custom_dump_required",
                                              performed=False)
    except OSError:
        if checks["sha256"]["status"] == "SKIPPED":
            checks["sha256"] = check("INCOMPLETE", "dump_snapshot_failed", performed=False)
        else:
            checks["restore"] = check("INCOMPLETE", "dump_snapshot_failed", performed=False)
    if migration_image:
        return migration_report(checks, args.n8n_version, migration_image)
    if canary is not None:
        return week2_report(checks, args.n8n_version, docker=getattr(args, "docker", False))
    required = [checks[name]["status"] for name in ("sha256", "restore", *TABLES)]
    status = ("FAIL" if "FAIL" in required else
              "PASS" if all(result == "PASS" for result in required) else "INCOMPLETE")
    return {"status": status, "scope": "postgresql_restore_prototype",
            "target_n8n_version": args.n8n_version, "checks": checks}


def read_manifest(args, checks):
    try:
        same_directory = args.manifest.resolve().parent == args.dump.resolve().parent
    except (OSError, RuntimeError):
        checks["manifest"] = check("INCOMPLETE", "manifest_path_unresolvable", performed=False)
        return None
    if same_directory:
        checks["manifest"] = check("INCOMPLETE", "separate_manifest_directory_required",
                                   performed=False)
        return None
    try:
        payload = args.manifest.read_bytes()
    except OSError:
        checks["manifest"] = check("INCOMPLETE", "manifest_unreadable", performed=False)
        return None
    actual = hashlib.sha256(payload).hexdigest()
    digests = {"expected": args.manifest_sha256, "actual": actual}
    if not hmac.compare_digest(actual, args.manifest_sha256):
        checks["manifest"] = check("FAIL", "manifest_sha256_mismatch", **digests)
        return None
    try:
        manifest = json.loads(payload.decode("utf-8"))
        counts = manifest["counts"]
        canary = manifest["canary"]
        valid = (
            type(manifest["schema_version"]) is int and manifest["schema_version"] == 1
            and re.fullmatch(r"[0-9a-fA-F]{64}", manifest["backup_sha256"])
            and isinstance(manifest["n8n_version"], str) and manifest["n8n_version"].strip()
            and isinstance(counts, dict) and set(counts) == set(TABLES)
            and all(type(value) is int and value >= 0 for value in counts.values())
            and isinstance(canary, dict) and set(canary) == {"workflow_id", "workflow_name"}
            and all(isinstance(value, str) and value.strip() and "\x00" not in value
                    and value.encode("utf-8") for value in canary.values())
            and manifest.get("integrity", "PASS") in ("PASS", "FAIL")
        )
    except (ValueError, TypeError, KeyError, RecursionError):
        valid = False
    if not valid:
        checks["manifest"] = check("INCOMPLETE", "invalid_manifest", **digests)
        return None
    checks["manifest"] = check("PASS", **digests)
    return manifest


def verify_manifest(args):
    checks = {
        "isolation": check("INCOMPLETE", "container_isolation_unavailable", performed=False),
        "native_network_probe": check("SKIPPED", "restore_required"),
        "canary": check("SKIPPED", "restore_required"),
        "cleanup": check("SKIPPED", "cluster_not_created"),
    }
    docker = getattr(args, "docker", False)
    migration_image = getattr(args, "migration_image", None)
    if docker:
        del checks["native_network_probe"]
    manifest = read_manifest(args, checks)
    if manifest is None:
        for name in ("sha256", "restore", *TABLES, "credentials_decryption", "n8n_startup"):
            checks[name] = check("SKIPPED", "manifest_required")
        if migration_image:
            return migration_report(checks, None, migration_image)
        return week2_report(checks, None, docker=docker)

    if "integrity" in manifest:
        status = manifest["integrity"]
        checks["capture_integrity"] = check(
            status, "capture_integrity_failed" if status == "FAIL" else None, performed=False,
        )
    args.sha256 = manifest["backup_sha256"].lower()
    args.n8n_version = manifest["n8n_version"]
    args.workflows, args.credentials = (manifest["counts"][table] for table in TABLES)
    return verify(args, checks, manifest["canary"])


def week2_report(checks, version, *, docker=False):
    statuses = [item["status"] for item in checks.values()]
    status = ("FAIL" if "FAIL" in statuses else
              "PASS" if all(value == "PASS" for value in statuses) else "INCOMPLETE")
    return {"status": status, "scope": "week2_docker" if docker else "week2_native_postgresql",
            "target_n8n_version": version, "checks": checks}


def write_log(path, report, started):
    record = {"started_at": started, "finished_at": datetime.now(timezone.utc).isoformat(),
              **report}
    canonical = json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    envelope = {"record": record, "record_sha256": hashlib.sha256(canonical.encode()).hexdigest()}
    with path.open("x", encoding="utf-8") as output:
        json.dump(envelope, output, indent=2)
        output.write("\n")


def probe_network_filter():
    # Test TCP and UDP (including DNS) socket creation without sending packets.
    for family in (socket.AF_INET, socket.AF_INET6):
        for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
            try:
                with socket.socket(family, kind):
                    return 1
            except OSError as exc:
                if exc.errno != errno.EPERM:
                    return 1
    return 0


def main():
    parser = argparse.ArgumentParser(description="Verify a trusted PostgreSQL custom dump.")
    parser.add_argument("dump", type=Path)

    def count(value):
        if not re.fullmatch(r"[0-9]+", value):
            raise argparse.ArgumentTypeError("expected a nonnegative integer")
        return int(value)

    def sha256(value):
        if not re.fullmatch(r"[0-9a-fA-F]{64}", value):
            raise argparse.ArgumentTypeError("expected 64 hexadecimal characters")
        return value.lower()

    parser.add_argument("--workflows", type=count)
    parser.add_argument("--credentials", type=count)
    parser.add_argument("--n8n-version")
    parser.add_argument("--sha256", type=sha256)
    parser.add_argument("--manifest", type=Path)
    parser.add_argument("--manifest-sha256", type=sha256)
    parser.add_argument("--verification-log", type=Path)
    parser.add_argument("--docker", action="store_true",
                        help="run the isolated Docker drill on synthetic data")
    parser.add_argument("--key-file", type=Path, help="separate file containing the synthetic n8n key")
    parser.add_argument("--migration-rehearsal", metavar="SHA256",
                        help=f"rehearse migration to n8n {MIGRATION_VERSION} using this image digest",
                        type=sha256)
    args = parser.parse_args()
    args.migration_image = None
    if args.migration_rehearsal:
        if not args.docker or args.manifest is None:
            parser.error("--migration-rehearsal requires --docker and --manifest")
        args.migration_image = f"{MIGRATION_IMAGE_REPO}@sha256:{args.migration_rehearsal}"
    if args.docker and args.manifest is None:
        parser.error("--docker requires --manifest")
    if args.key_file is not None and not args.docker:
        parser.error("--key-file requires --docker")
    legacy = (args.workflows, args.credentials, args.n8n_version)
    if args.manifest is not None:
        if args.manifest_sha256 is None or args.verification_log is None:
            parser.error("--manifest requires --manifest-sha256 and --verification-log")
        if any(value is not None for value in (*legacy, args.sha256)):
            parser.error("manifest mode supplies the expected hash, counts and version")
        started = datetime.now(timezone.utc).isoformat()
        result = verify_manifest(args)
        try:
            write_log(args.verification_log, result, started)
        except OSError:
            result["checks"]["verification_log"] = check("INCOMPLETE", "log_write_failed")
            if args.migration_image:
                result = migration_report(result["checks"], result["source_n8n_version"],
                                          args.migration_image)
            else:
                result = week2_report(result["checks"], result["target_n8n_version"],
                                      docker=args.docker)
    else:
        if any(value is None for value in legacy) or args.manifest_sha256 or args.verification_log:
            parser.error("provide a manifest or all of --workflows, --credentials and --n8n-version")
        result = verify(args)
    print(json.dumps(result, indent=2, ensure_ascii=not args.migration_image))
    exit_codes = MIGRATION_EXIT_CODES if args.migration_image else EXIT_CODES
    return exit_codes[result["status"]]


if __name__ == "__main__":
    if sys.argv[1:] == ["--probe-network"]:
        raise SystemExit(probe_network_filter())
    raise SystemExit(main())

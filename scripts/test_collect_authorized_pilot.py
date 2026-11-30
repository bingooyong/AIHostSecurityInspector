"""Local-only regression tests; no SSH connection or actual host collection."""
from pathlib import Path
import base64
import contextlib
import datetime
import hashlib
import io
import json
import os
import shlex
import stat
import subprocess
import sys
import tempfile
import time
import types
import unittest
from unittest.mock import patch

import collect_authorized_pilot as pilot


def elf_fixture():
    payload = bytearray(128)
    payload[:6] = b"\x7fELF\x02\x01"
    payload[18:20] = (62).to_bytes(2, "little")
    return bytes(payload)


class PilotTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="hostsec-pilot-test-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.root.chmod(0o700)
        self.payload = elf_fixture()
        artifact = self.root / "hostsec-collector-linux-amd64"
        artifact.write_bytes(self.payload)
        artifact.chmod(0o700)
        identity = self.root / "identity"
        identity.write_text("harmless fake private key; metadata only\n")
        identity.chmod(0o600)
        blob = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" + b"K" * 32
        known = self.root / "known_hosts"
        known.write_text("[192.0.2.160]:7321 ssh-ed25519 " + base64.b64encode(blob).decode() + "\n")
        known.chmod(0o600)
        self.now = datetime.datetime.now(datetime.timezone.utc)
        self.plan = {
            "schema_version": pilot.PLAN_SCHEMA, "host_id": "pilot-fixture-160", "address": "192.0.2.160",
            "port": 7321, "user": "root", "profile": "quick", "scan_id": "scan-pilot-fixture",
            "attempt_id": "attempt-fixture", "known_hosts": str(known),
            "expected_host_key_fingerprint": "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("="),
            "identity_file": str(identity), "collector_path": str(artifact), "collector_sha256": hashlib.sha256(self.payload).hexdigest(),
            "expires_at": (self.now + datetime.timedelta(minutes=10)).isoformat().replace("+00:00", "Z"),
            "root_read_only_exception": True, "out_dir": str(self.root / "capture"),
        }
        self.path = self.root / "plan.json"
        self.write_plan()

    def write_plan(self):
        self.path.write_text(json.dumps(self.plan))
        self.path.chmod(0o600)

    def test_plan_and_exact_key_binding(self):
        plan, payload, expiry = pilot.load_plan(self.path, self.now)
        self.assertEqual(plan, self.plan)
        self.assertEqual(payload, self.payload)
        self.assertGreater(expiry, self.now)
        commands = pilot.ssh_command(plan, "host_identity", len(payload))
        self.assertEqual(commands[0], "/usr/bin/ssh")
        for required in ("StrictHostKeyChecking=yes", "GlobalKnownHostsFile=/dev/null", "VerifyHostKeyDNS=no", "ControlMaster=no", "ControlPath=none", "ClearAllForwardings=yes", "IdentitiesOnly=yes", "IdentityAgent=none", "BatchMode=yes"):
            self.assertIn(required, commands)
        remote = shlex.split(commands[-1])
        self.assertEqual(remote[:5], ["/usr/bin/python3", "-I", "-B", "-S", "-c"])
        self.assertEqual(remote[5], pilot.REMOTE_LOADER)
        self.assertEqual(remote[6:], [plan["collector_sha256"], str(len(payload)), "host_identity", plan["scan_id"], plan["attempt_id"], plan["host_id"]])
        self.assertNotIn("execute_shell", commands)

    def test_invalid_plans_fail_before_transport(self):
        changes = (
            ("address", "192.0.2.0/24"), ("address", "example.com"), ("address", "0.0.0.0"),
            ("host_id", "192.0.2.160"), ("host_id", "x;id"), ("scan_id", "x\nprivate"),
            ("scan_id", "1scan"), ("attempt_id", "2attempt"),
            ("port", True), ("port", 0), ("user", "root;id"), ("profile", "deep"),
            ("root_read_only_exception", False), ("root_read_only_exception", 1),
            ("expires_at", "2020-01-01T00:00:00Z"),
            ("expires_at", (self.now + datetime.timedelta(minutes=16)).isoformat().replace("+00:00", "Z")),
            ("collector_sha256", "0" * 64), ("expected_host_key_fingerprint", "SHA256:wrong"),
        )
        original = dict(self.plan)
        for field, value in changes:
            with self.subTest(field=field, value=value):
                self.plan = dict(original, **{field: value})
                self.write_plan()
                with self.assertRaises(pilot.PilotError):
                    pilot.load_plan(self.path, self.now)
        self.plan = original
        self.write_plan()
        self.path.write_text(self.path.read_text()[:-1] + ',"profile":"quick"}')
        with self.assertRaises(pilot.PilotError):
            pilot.load_plan(self.path, self.now)

    def test_private_files_and_no_overwrite(self):
        self.path.chmod(0o644)
        with self.assertRaises(pilot.PilotError):
            pilot.load_plan(self.path, self.now)
        self.path.chmod(0o600)
        link = self.root / "plan-link"
        link.symlink_to(self.path)
        with self.assertRaises(pilot.PilotError):
            pilot.load_plan(link, self.now)
        self.plan["out_dir"] = str(self.root)
        self.write_plan()
        with self.assertRaises(pilot.PilotError):
            pilot.load_plan(self.path, self.now)
        target = self.root / "exclusive"
        pilot.private_write(target, b"keep")
        self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)
        with self.assertRaises(FileExistsError):
            pilot.private_write(target, b"replace")
        self.assertEqual(target.read_bytes(), b"keep")

    def test_collect_private_capture_and_never_echo_peer(self):
        plan, payload, expiry = pilot.load_plan(self.path)
        calls = []
        secret = b'{"token":"private-test-only-value"}'
        def runner(command, data, timeout):
            calls.append((command, data, timeout))
            return {"stdout": secret, "stderr": (json.dumps({"hostsec_bootstrap": 1, "collector_pid": 234, "collector_sha256": plan["collector_sha256"]}) + "\n").encode(), "exit_code": 0, "truncated": False, "transport_error_code": ""}
        summary = pilot.collect(plan, payload, expiry, runner)
        self.assertEqual(len(calls), 7)
        self.assertNotIn("private-test-only-value", json.dumps(summary))
        out = Path(plan["out_dir"])
        self.assertEqual(stat.S_IMODE(out.stat().st_mode), 0o700)
        capture = json.loads((out / "capture.json").read_text())
        self.assertEqual(set(capture), {"schema_version", "host_id", "scan_id", "attempt_id", "profile", "started_at", "completed_at", "collector_sha256", "transport", "modules"})
        self.assertEqual([item["module_id"] for item in capture["modules"]], list(pilot.MODULES))
        for item in capture["modules"]:
            self.assertEqual(base64.b64decode(item["stdout_base64"]), secret)
            self.assertEqual(item["collector_pid"], 234)
            self.assertEqual(set(item), {"module_id", "exit_code", "stdout_base64", "truncated", "transport_error_code", "collector_pid"})
        for item in out.iterdir():
            self.assertEqual(stat.S_IMODE(item.stat().st_mode), 0o600)
        with self.assertRaises(pilot.PilotError):
            pilot.collect(plan, payload, expiry, runner)

    def test_auth_failure_stops_subsequent_attempts(self):
        plan, payload, expiry = pilot.load_plan(self.path)
        calls = []
        def runner(*args):
            calls.append(args)
            return {"stdout": b"", "stderr": b"Permission denied (publickey).", "exit_code": 255, "truncated": False, "transport_error_code": "SSH_FAILED"}
        pilot.collect(plan, payload, expiry, runner)
        self.assertEqual(len(calls), 1)
        capture = json.loads((Path(plan["out_dir"]) / "capture.json").read_text())
        self.assertEqual(len(capture["modules"]), 7)
        self.assertTrue(all(item["transport_error_code"] == "SSH_FAILED" for item in capture["modules"]))

    def test_expired_dispatch_does_not_connect(self):
        plan, payload, _ = pilot.load_plan(self.path)
        def forbidden(*args):
            self.fail("expired plan dispatched SSH")
        summary = pilot.collect(plan, payload, utc_now_minus_seconds(1), forbidden)
        self.assertEqual(summary["transport_succeeded"], 0)

    def run_local_process(self, source, payload=b"", timeout=2):
        def local_popen(command, **kwargs):
            self.assertEqual(command, ["fixed-ssh-placeholder"])
            return subprocess.Popen([sys.executable, "-c", source], **kwargs)
        return pilot.run_bounded(["fixed-ssh-placeholder"], payload, timeout, local_popen)

    def test_bounded_outputs_and_nonreading_stdin_timeout(self):
        # Actual local harmless processes exercise pipe backpressure; no SSH runs.
        result = self.run_local_process("import sys; sys.stdout.buffer.write(b'a' * (2*1024*1024+1024)); sys.stdout.flush()")
        self.assertEqual(len(result["stdout"]), pilot.MAX_STDOUT)
        self.assertTrue(result["truncated"])
        self.assertEqual(result["transport_error_code"], "OUTPUT_LIMIT")
        result = self.run_local_process("import sys; sys.stderr.buffer.write(b'b' * (1024*1024+1024)); sys.stderr.flush()")
        self.assertEqual(len(result["stderr"]), pilot.MAX_STDERR)
        self.assertEqual(result["transport_error_code"], "OUTPUT_LIMIT")
        start = time.monotonic()
        result = self.run_local_process("import time; time.sleep(10)", b'x' * pilot.MAX_BINARY, timeout=0.2)
        self.assertLess(time.monotonic() - start, 2)
        self.assertEqual(result["transport_error_code"], "TIMEOUT")

    def test_pipe_round_trip_and_nonzero_exit(self):
        result = self.run_local_process("import sys; data=sys.stdin.buffer.read(); sys.stdout.buffer.write(data); sys.exit(7)", b"bounded input")
        self.assertEqual(result["stdout"], b"bounded input")
        self.assertEqual(result["exit_code"], 7)
        self.assertEqual(result["transport_error_code"], "SSH_FAILED")

    def test_fixed_loader_executes_only_verified_memfd(self):
        calls = []
        fake_os = types.ModuleType("os")
        fake_os.MFD_CLOEXEC, fake_os.MFD_ALLOW_SEALING = 1, 2
        fake_os.memfd_create = lambda name, flags: calls.append(("memfd", name, flags)) or 42
        fake_os.write = lambda fd, data: calls.append(("write", fd, bytes(data))) or len(data)
        fake_os.SEEK_SET = 0
        fake_os.lseek = lambda *args: calls.append(("seek", *args))
        fake_os.getpid = lambda: 123
        def execute(fd, argv, env):
            calls.append(("exec", fd, argv, env))
            raise SystemExit(0)
        fake_os.execve = execute
        fake_os.supports_fd = {execute}
        fake_fcntl = types.ModuleType("fcntl")
        for number, name in enumerate(("F_ADD_SEALS", "F_SEAL_SEAL", "F_SEAL_SHRINK", "F_SEAL_GROW", "F_SEAL_WRITE")):
            setattr(fake_fcntl, name, 1 << number)
        fake_fcntl.fcntl = lambda *args: calls.append(("seal", *args))
        def invoke(payload, digest, module="host_identity", scan_id=None):
            fake_sys = types.ModuleType("sys")
            fake_sys.argv = ["-c", digest, str(len(self.payload)), module, scan_id or self.plan["scan_id"], self.plan["attempt_id"], self.plan["host_id"]]
            fake_sys.stdin = types.SimpleNamespace(buffer=io.BytesIO(payload))
            fake_sys.stderr = io.StringIO()
            with patch.dict(sys.modules, {"os": fake_os, "fcntl": fake_fcntl, "sys": fake_sys}):
                with self.assertRaises(SystemExit) as exit_context:
                    exec(pilot.REMOTE_LOADER, {})
            return exit_context.exception.code, fake_sys.stderr.getvalue()
        status, diagnostic = invoke(self.payload, hashlib.sha256(self.payload).hexdigest())
        self.assertEqual(status, 0)
        self.assertEqual([call[0] for call in calls], ["memfd", "write", "seek", "seal", "exec"])
        self.assertEqual(calls[-1][2], ["hostsec-collector", "collect", "--module", "host_identity", "--scan-id", self.plan["scan_id"], "--attempt-id", self.plan["attempt_id"], "--host-id", self.plan["host_id"], "--profile", "quick", "--policy-version", "1.0", "--json"])
        self.assertEqual(json.loads(diagnostic)["collector_pid"], 123)
        for payload, digest, module in ((self.payload, "0" * 64, "host_identity"), (self.payload + b'extra', hashlib.sha256(self.payload).hexdigest(), "host_identity"), (self.payload, hashlib.sha256(self.payload).hexdigest(), "execute_shell")):
            calls.clear()
            status, diagnostic = invoke(payload, digest, module)
            self.assertEqual(status, 1)
            self.assertEqual(calls, [])
            self.assertNotIn("payload", diagnostic)
        calls.clear()
        status, _ = invoke(self.payload, hashlib.sha256(self.payload).hexdigest(), scan_id="1scan")
        self.assertEqual(status, 1)
        self.assertEqual(calls, [])

    def test_diagnostic_does_not_expose_sensitive_input(self):
        stderr = io.StringIO()
        with patch.object(sys, "argv", ["collect_authorized_pilot.py", "--plan", "unused"]), patch.object(pilot, "load_plan", side_effect=pilot.PilotError("private-test-only-secret")), contextlib.redirect_stderr(stderr):
            self.assertEqual(pilot.main(), 1)
        self.assertNotIn("private-test-only-secret", stderr.getvalue())
        self.assertEqual(json.loads(stderr.getvalue())["code"], "PILOT_REJECTED")

    def test_standard_versioned_plan_closed_modules_and_capture(self):
        self.plan.update(schema_version=pilot.STANDARD_PLAN_SCHEMA, profile="standard")
        self.write_plan()
        plan, payload, expiry = pilot.load_plan(self.path)
        calls = []
        def runner(command, data, timeout):
            argv = shlex.split(command[-1])
            self.assertEqual(argv[-1], "standard")
            calls.append(argv[-5])
            return {"stdout": b"{}", "stderr": b"", "exit_code": 0, "truncated": False, "transport_error_code": ""}
        summary = pilot.collect(plan, payload, expiry, runner)
        self.assertEqual(summary["module_count"], 10)
        self.assertEqual(calls, list(pilot.STANDARD_MODULES))
        capture = json.loads((Path(plan["out_dir"]) / "capture.json").read_text())
        self.assertEqual(capture["schema_version"], pilot.STANDARD_CAPTURE_SCHEMA)
        self.assertEqual(capture["profile"], "standard")
        for operation in ("execute_shell", "vulnerability_correlation", "baseline_assessment"):
            with self.assertRaises(pilot.PilotError):
                pilot.ssh_command(plan, operation, len(payload))

    def test_cross_version_profiles_rejected_before_dispatch(self):
        for schema, profile in ((pilot.PLAN_SCHEMA, "standard"), (pilot.STANDARD_PLAN_SCHEMA, "quick"), (pilot.STANDARD_PLAN_SCHEMA, "deep")):
            self.plan.update(schema_version=schema, profile=profile)
            self.write_plan()
            with self.assertRaises(pilot.PilotError):
                pilot.load_plan(self.path)


def utc_now_minus_seconds(seconds):
    return datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(seconds=seconds)


if __name__ == "__main__":
    unittest.main()

"""Operator-only, pinned Collector transport for an explicitly approved host pilot.

Detection remains in the Go Collector. This transport has no arbitrary command,
script, remote path, or argument option. It does not change product SSH policy.
"""
from pathlib import Path
import argparse
import base64
import datetime
import hashlib
import ipaddress
import json
import os
import re
import selectors
import shlex
import stat
import subprocess
import sys
import time

MODULES = (
    "host_identity", "process_inventory", "network_inventory", "account_inventory",
    "service_inventory", "persistence_inventory", "security_config",
)
STANDARD_MODULES = MODULES + ("package_inventory", "targeted_file_scan", "log_analysis")
PLAN_SCHEMA = "hostsec-memory-pilot-plan-v1"
CAPTURE_SCHEMA = "hostsec-pilot-capture-v1"
STANDARD_PLAN_SCHEMA = "hostsec-memory-pilot-plan-v2"
STANDARD_CAPTURE_SCHEMA = "hostsec-pilot-capture-v2"
MAX_BINARY = 8 << 20
MAX_STDOUT = 2 << 20
MAX_STDERR = 1 << 20
MODULE_TIMEOUT = 40
TOTAL_TIMEOUT = 300
PLAN_FIELDS = {
    "schema_version", "host_id", "address", "port", "user", "profile", "scan_id",
    "attempt_id", "known_hosts", "expected_host_key_fingerprint", "identity_file",
    "collector_path", "collector_sha256", "expires_at", "root_read_only_exception",
    "out_dir",
}
ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")
ENTITY_RE = re.compile(r"[A-Za-z][A-Za-z0-9._-]{0,63}\Z")
SHA_RE = re.compile(r"[0-9a-f]{64}\Z")


class PilotError(Exception):
    """A deliberately generic operator diagnostic, never a peer error dump."""


def utc_now():
    return datetime.datetime.now(datetime.timezone.utc)


def timestamp():
    return utc_now().isoformat().replace("+00:00", "Z")


def unique_object(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise PilotError("duplicate JSON field")
        value[key] = item
    return value


def local_file(path, *, private, maximum=None):
    if not isinstance(path, str) or not path or not Path(path).is_absolute() or "\x00" in path:
        raise PilotError("invalid local file reference")
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            forbidden = 0o077 if private else 0o022
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & forbidden:
                raise PilotError("local file ownership or permissions are invalid")
            if maximum is None:
                return None  # Identity metadata only: never read private key bytes.
            data = stream.read(maximum + 1)
            if len(data) > maximum:
                raise PilotError("local input exceeds limit")
            return data
    except OSError as error:
        raise PilotError("local file is unavailable") from error


def check_private_parent(path):
    if not isinstance(path, str) or not Path(path).is_absolute() or "\x00" in path:
        raise PilotError("invalid output directory")
    directory = Path(path)
    if directory.name in {"", ".", ".."} or any(p == ".." for p in directory.parts):
        raise PilotError("invalid output directory")
    try:
        if directory.exists() or directory.is_symlink():
            raise PilotError("output directory already exists")
        parent = directory.parent
        info = parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise PilotError("output parent must be private and owned by the operator")
        for component in [parent, *parent.parents]:
            if component.is_symlink():
                raise PilotError("output parent may not contain symbolic links")
    except OSError as error:
        raise PilotError("output directory is unavailable") from error
    return directory


def load_plan(path, now=None):
    try:
        plan = json.loads(local_file(str(Path(path).absolute()), private=True, maximum=65536), object_pairs_hook=unique_object)
    except (ValueError, TypeError, UnicodeError) as error:
        raise PilotError("invalid plan JSON") from error
    if not isinstance(plan, dict) or set(plan) != PLAN_FIELDS or plan["schema_version"] not in (PLAN_SCHEMA, STANDARD_PLAN_SCHEMA):
        raise PilotError("invalid plan fields")
    for field in ("host_id", "scan_id", "attempt_id"):
        pattern = ID_RE if field == "host_id" else ENTITY_RE
        if not isinstance(plan[field], str) or not pattern.fullmatch(plan[field]):
            raise PilotError("invalid plan identity")
    try:
        ipaddress.ip_address(plan["host_id"])
    except ValueError:
        pass
    else:
        raise PilotError("host identity cannot be an IP address")
    try:
        address = ipaddress.ip_address(plan["address"])
    except (ValueError, TypeError) as error:
        raise PilotError("target must be a literal address") from error
    if str(address) != plan["address"] or "%" in plan["address"] or address.is_unspecified or address.is_multicast:
        raise PilotError("invalid target address")
    if type(plan["port"]) is not int or not 1 <= plan["port"] <= 65535 or plan["profile"] not in ("quick", "standard"):
        raise PilotError("invalid pilot endpoint")
    if (plan["schema_version"] == PLAN_SCHEMA) != (plan["profile"] == "quick"):
        raise PilotError("profile requires its versioned plan contract")
    if not isinstance(plan["user"], str) or not re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", plan["user"]):
        raise PilotError("invalid SSH user")
    if type(plan["root_read_only_exception"]) is not bool or (plan["user"] == "root") != plan["root_read_only_exception"]:
        raise PilotError("root requires the explicit host-bound read-only exception")
    current = now or utc_now()
    try:
        raw_expiry = plan["expires_at"]
        if not isinstance(raw_expiry, str) or not raw_expiry.endswith("Z"):
            raise ValueError()
        expiry = datetime.datetime.fromisoformat(raw_expiry[:-1] + "+00:00")
    except (ValueError, TypeError) as error:
        raise PilotError("invalid plan expiry") from error
    if not current < expiry <= current + datetime.timedelta(minutes=15):
        raise PilotError("plan is expired or exceeds the fifteen-minute authorization window")
    if not isinstance(plan["collector_sha256"], str) or not SHA_RE.fullmatch(plan["collector_sha256"]):
        raise PilotError("invalid Collector digest")
    payload = local_file(plan["collector_path"], private=False, maximum=MAX_BINARY)
    if len(payload) < 64 or payload[:6] != b"\x7fELF\x02\x01" or int.from_bytes(payload[18:20], "little") != 62:
        raise PilotError("this pilot requires the verified Linux amd64 Collector artifact")
    if hashlib.sha256(payload).hexdigest() != plan["collector_sha256"]:
        raise PilotError("Collector digest mismatch")
    local_file(plan["identity_file"], private=True)
    known = local_file(plan["known_hosts"], private=True, maximum=65536)
    validate_host_key(plan, known)
    check_private_parent(plan["out_dir"])
    return plan, payload, expiry


def validate_host_key(plan, known):
    try:
        lines = [line.split() for line in known.decode("ascii").splitlines() if line.strip() and not line.lstrip().startswith("#")]
        if len(lines) != 1 or len(lines[0]) != 3:
            raise ValueError()
        host, algorithm, encoded = lines[0]
        expected_host = plan["address"] if plan["port"] == 22 else f'[{plan["address"]}]:{plan["port"]}'
        blob = base64.b64decode(encoded, validate=True)
        if host != expected_host or algorithm != "ssh-ed25519" or len(blob) != 51 or blob[:19] != b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20":
            raise ValueError()
        fingerprint = "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
        if fingerprint != plan["expected_host_key_fingerprint"]:
            raise ValueError()
    except (ValueError, TypeError, UnicodeError) as error:
        raise PilotError("the exact endpoint host-key pin is invalid") from error


# This is a closed bootstrap, not a shell scanner. All host inspection is done
# by the pinned Go artifact. It never opens a remote filesystem path for writing.
REMOTE_LOADER = r'''
import base64, fcntl, hashlib, json, os, re, sys
def fail():
    sys.stderr.write('{"hostsec_bootstrap_error":"REJECTED"}\n')
    raise SystemExit(1)
try:
    modules = ("host_identity", "process_inventory", "network_inventory", "account_inventory", "service_inventory", "persistence_inventory", "security_config")
    if len(sys.argv) not in (7, 8) or not re.fullmatch("[0-9a-f]{64}", sys.argv[1]): fail()
    profile = sys.argv[7] if len(sys.argv) == 8 else "quick"
    if profile not in ("quick", "standard"): fail()
    if profile == "standard": modules += ("package_inventory", "targeted_file_scan", "log_analysis")
    length = int(sys.argv[2])
    if length < 64 or length > 8 * 1024 * 1024 or sys.argv[3] not in modules: fail()
    if any(not re.fullmatch("[A-Za-z][A-Za-z0-9._-]{0,63}", token) for token in sys.argv[4:6]): fail()
    if not re.fullmatch("[A-Za-z0-9][A-Za-z0-9._-]{0,63}", sys.argv[6]): fail()
    payload = sys.stdin.buffer.read(length + 1)
    if len(payload) != length or hashlib.sha256(payload).hexdigest() != sys.argv[1]: fail()
    if payload[:6] != b"\x7fELF\x02\x01" or int.from_bytes(payload[18:20], "little") != 62: fail()
    if not hasattr(os, "memfd_create") or os.execve not in os.supports_fd: fail()
    fd = os.memfd_create("hostsec-collector", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
    view = memoryview(payload)
    while view:
        count = os.write(fd, view)
        if count <= 0: fail()
        view = view[count:]
    os.lseek(fd, 0, os.SEEK_SET)
    fcntl.fcntl(fd, fcntl.F_ADD_SEALS, fcntl.F_SEAL_SEAL | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_GROW | fcntl.F_SEAL_WRITE)
    sys.stderr.write(json.dumps({"hostsec_bootstrap":1,"collector_pid":os.getpid(),"collector_sha256":sys.argv[1]}) + "\n")
    sys.stderr.flush()
    policy_version = "1.1" if profile == "standard" else "1.0"
    argv = ["hostsec-collector", "collect", "--module", sys.argv[3], "--scan-id", sys.argv[4], "--attempt-id", sys.argv[5], "--host-id", sys.argv[6], "--profile", profile, "--policy-version", policy_version, "--json"]
    os.execve(fd, argv, {"PATH":"/usr/bin:/bin", "LANG":"C", "LC_ALL":"C"})
except SystemExit:
    raise
except BaseException:
    fail()
'''.strip()


def modules_for(profile):
    if profile == "quick":
        return MODULES
    if profile == "standard":
        return STANDARD_MODULES
    raise PilotError("unsupported pilot profile")


def ssh_command(plan, module, length):
    if module not in modules_for(plan["profile"]):
        raise PilotError("unknown module")
    values = (
        plan["collector_sha256"], length, module, plan["scan_id"], plan["attempt_id"], plan["host_id"],
    )
    if plan["profile"] == "standard":
        values += ("standard",)
    remote = "/usr/bin/python3 -I -B -S -c " + shlex.quote(REMOTE_LOADER) + " " + " ".join(shlex.quote(str(value)) for value in values)
    return [
        "/usr/bin/ssh", "-F", "/dev/null", "-p", str(plan["port"]), "-l", plan["user"],
        "-i", plan["identity_file"], "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none",
        "-o", "BatchMode=yes", "-o", "PasswordAuthentication=no", "-o", "KbdInteractiveAuthentication=no",
        "-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile=" + plan["known_hosts"],
        "-o", "GlobalKnownHostsFile=/dev/null", "-o", "HostKeyAlgorithms=ssh-ed25519",
        "-o", "VerifyHostKeyDNS=no", "-o", "ControlMaster=no", "-o", "ControlPath=none",
        "-o", "UpdateHostKeys=no", "-o", "ConnectTimeout=10", "-o", "ConnectionAttempts=1",
        "-o", "ServerAliveInterval=5", "-o", "ServerAliveCountMax=2", "-o", "ClearAllForwardings=yes",
        "-o", "RequestTTY=no", "--", plan["address"], remote,
    ]


def run_bounded(command, payload, timeout, popen=subprocess.Popen):
    """Multiplex all three pipes; neither output nor stdin can block the budget."""
    env = {key: value for key, value in os.environ.items() if key not in {"SSH_AUTH_SOCK", "SSH_ASKPASS", "SSH_ASKPASS_REQUIRE", "DISPLAY"}}
    process = popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, start_new_session=True)
    streams = {"stdout": bytearray(), "stderr": bytearray()}
    limits = {"stdout": MAX_STDOUT, "stderr": MAX_STDERR}
    error, truncated, sent = "", False, 0
    deadline = time.monotonic() + timeout
    selector = selectors.DefaultSelector()
    try:
        for name, stream, event in (("stdin", process.stdin, selectors.EVENT_WRITE), ("stdout", process.stdout, selectors.EVENT_READ), ("stderr", process.stderr, selectors.EVENT_READ)):
            os.set_blocking(stream.fileno(), False)
            selector.register(stream, event, name)
        while selector.get_map():
            remaining_time = deadline - time.monotonic()
            if remaining_time <= 0:
                error = "TIMEOUT"
                break
            for key, _ in selector.select(min(remaining_time, 0.2)):
                stream, name = key.fileobj, key.data
                if name == "stdin":
                    try:
                        written = os.write(stream.fileno(), memoryview(payload)[sent:sent + 65536])
                        sent += written
                    except (BrokenPipeError, ConnectionResetError):
                        sent = len(payload)
                    if sent == len(payload):
                        selector.unregister(stream)
                        stream.close()
                else:
                    chunk = os.read(stream.fileno(), 65536)
                    if not chunk:
                        selector.unregister(stream)
                        continue
                    available = limits[name] - len(streams[name])
                    streams[name].extend(chunk[:available])
                    if len(chunk) > available:
                        truncated, error = True, "OUTPUT_LIMIT"
                        break
            if error:
                break
        if error and process.poll() is None:
            process.kill()  # Only the local SSH process owned by this operation.
        try:
            code = process.wait(timeout=max(0.001, min(5, deadline - time.monotonic())))
        except subprocess.TimeoutExpired:
            if process.poll() is None:
                process.kill()
            code = process.wait(timeout=5)
            error = error or "TIMEOUT"
        return {"stdout": bytes(streams["stdout"]), "stderr": bytes(streams["stderr"]), "exit_code": code, "truncated": truncated, "transport_error_code": error or ("SSH_FAILED" if code != 0 else "")}
    finally:
        selector.close()
        if process.poll() is None:
            process.kill()
            process.wait(timeout=5)
        for stream in (process.stdin, process.stdout, process.stderr):
            stream.close()


def private_write(path, payload):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(payload)
        stream.flush()
        os.fsync(stream.fileno())


def bootstrap_pid(stderr, digest):
    for line in stderr.splitlines():
        if len(line) > 1024:
            continue
        try:
            record = json.loads(line, object_pairs_hook=unique_object)
        except (ValueError, UnicodeError, PilotError):
            continue
        if isinstance(record, dict) and set(record) == {"hostsec_bootstrap", "collector_pid", "collector_sha256"} and record["hostsec_bootstrap"] == 1 and record["collector_sha256"] == digest and type(record["collector_pid"]) is int and 0 < record["collector_pid"] < 1 << 31:
            return record["collector_pid"]
    return 0


def collect(plan, payload, expiry, runner=run_bounded):
    out = check_private_parent(plan["out_dir"])
    out.mkdir(mode=0o700)
    started = timestamp()
    end = time.monotonic() + min(TOTAL_TIMEOUT, max(0, (expiry - utc_now()).total_seconds()))
    modules, fatal = [], False
    for module in modules_for(plan["profile"]):
        remaining = min(end - time.monotonic(), (expiry - utc_now()).total_seconds())
        if fatal or remaining <= 0:
            result = {"stdout": b"", "stderr": b"", "exit_code": None, "truncated": False, "transport_error_code": "SSH_FAILED" if fatal else "TIMEOUT"}
        else:
            try:
                result = runner(ssh_command(plan, module, len(payload)), payload, min(MODULE_TIMEOUT, remaining))
            except OSError:
                result = {"stdout": b"", "stderr": b"", "exit_code": None, "truncated": False, "transport_error_code": "SSH_FAILED"}
        # SSH255 and authentication/key failures must not cause repeated attempts.
        lower = result["stderr"].lower()
        fatal = fatal or result["exit_code"] in (None, 255) or any(value in lower for value in (b"permission denied", b"host key verification failed", b"remote host identification has changed"))
        private_write(out / (module + ".stderr"), result["stderr"])
        modules.append({
            "module_id": module, "exit_code": result["exit_code"],
            "stdout_base64": base64.b64encode(result["stdout"]).decode("ascii"),
            "truncated": result["truncated"], "transport_error_code": result["transport_error_code"],
            "collector_pid": bootstrap_pid(result["stderr"], plan["collector_sha256"]),
        })
    capture = {"schema_version": CAPTURE_SCHEMA if plan["profile"] == "quick" else STANDARD_CAPTURE_SCHEMA, "host_id": plan["host_id"], "scan_id": plan["scan_id"], "attempt_id": plan["attempt_id"], "profile": plan["profile"], "started_at": started, "completed_at": timestamp(), "collector_sha256": plan["collector_sha256"], "transport": "ssh-memory-pilot", "modules": modules}
    capture_path = out / "capture.json"
    private_write(capture_path, (json.dumps(capture, separators=(",", ":")) + "\n").encode())
    return {"scan_id": plan["scan_id"], "host_id": plan["host_id"], "capture_path": str(capture_path), "module_count": len(modules), "transport_succeeded": sum(item["exit_code"] == 0 and not item["transport_error_code"] and not item["truncated"] for item in modules), "capture_bytes": capture_path.stat().st_size}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", required=True)
    args = parser.parse_args()
    try:
        plan, payload, expiry = load_plan(args.plan)
        print(json.dumps(collect(plan, payload, expiry)))
    except (PilotError, OSError, ValueError, subprocess.SubprocessError):
        # Inputs/peer text are deliberately excluded from the diagnostic.
        print(json.dumps({"level": "error", "code": "PILOT_REJECTED", "message": "pilot input, transport or local output failed"}), file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print(json.dumps({"level": "error", "code": "CANCELLED", "message": "pilot cancelled"}), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

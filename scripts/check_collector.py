"""Verify the standalone Collector without reading host data or starting SSH."""
from pathlib import Path
import argparse
import json
import os
import subprocess

ROOT = Path(__file__).resolve().parents[1]
PREFIX = "github.com/bingooyong/AIHostSecurityInspector/backend/"
ALLOWED = {PREFIX + path for path in (
    "cmd/hostsec-collector", "internal/collectorcommand", "internal/collector",
    "internal/collector/linux", "internal/domain",
)}
FORBIDDEN_STDLIB = {"os/exec", "net/http", "database/sql", "plugin"}


def dependencies(goos=None, goarch=None):
    env = dict(os.environ)
    if goos:
        env.update(GOOS=goos, GOARCH=goarch, CGO_ENABLED="0")
    process = subprocess.run(
        ["go", "list", "-deps", "-json", "./cmd/hostsec-collector"],
        cwd=ROOT / "backend", env=env, capture_output=True, text=True, check=True, timeout=120,
    )
    decoder = json.JSONDecoder()
    remaining = process.stdout.lstrip()
    packages = []
    while remaining:
        package, end = decoder.raw_decode(remaining)
        name = package["ImportPath"]
        if package.get("Standard"):
            if name in FORBIDDEN_STDLIB:
                raise SystemExit("forbidden Collector dependency: " + name)
        elif name not in ALLOWED:
            raise SystemExit("unapproved Collector dependency: " + name)
        packages.append(name)
        remaining = remaining[end:].lstrip()
    if not ALLOWED.issubset(packages):
        raise SystemExit("missing standalone Collector packages")
    print(json.dumps({"dependency_gate": "PASS", "target": f"{goos}/{goarch}" if goos else "local",
                      "package_count": len(packages),
                      "project_packages": sorted(ALLOWED), "third_party_packages": []}))


def commands():
    binary = ROOT / "build/hostsec-collector"
    env = dict(os.environ)
    env.pop("SSH_ORIGINAL_COMMAND", None)
    for args in (["version"], ["--help"]):
        process = subprocess.run([str(binary), *args], env=env, capture_output=True, text=True, timeout=10)
        assert process.returncode == 0 and process.stdout and not process.stderr, process
        if args == ["version"]:
            assert json.loads(process.stdout)["collector_version"], process
    # None of these requests can reach collection, including on Linux CI.
    rejected = [
        ["api"], ["preflight"], ["execute_shell", "id"], ["collect", "--json"],
        ["collect", "--command", "id"], ["collect", "x" * 2049],
    ]
    for args in rejected:
        process = subprocess.run([str(binary), *args], env=env, capture_output=True, text=True, timeout=10)
        assert process.returncode == 2 and not process.stdout, process
        assert json.loads(process.stderr)["code"] == "INVALID_ARGUMENT", process
    for original in ("", "hostsec-collector api", "hostsec-collector version", "hostsec-collector collect;id"):
        # Even a safe argv version must not bypass a present SSH forced command.
        process = subprocess.run([str(binary), "version"], env=dict(env, SSH_ORIGINAL_COMMAND=original),
                                 capture_output=True, text=True, timeout=10)
        assert process.returncode == 2 and not process.stdout, process
        assert json.loads(process.stderr)["code"] == "INVALID_ARGUMENT", process
    print("standalone Collector process gate: PASS (help/version/rejections only; no host collection)")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--deps-only", action="store_true")
    args = parser.parse_args()
    dependencies()
    for arch in ("amd64", "arm64"):
        dependencies("linux", arch)
    if not args.deps_only:
        commands()

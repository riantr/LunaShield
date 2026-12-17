#!/usr/bin/env python3
"""P4 daemon acceptance: a resident process must reuse its grammar/query caches
and produce byte-identical reports across requests.

Guards the actual reason the daemon exists (P3 §6: ~233 ms per grammar paid
once per process), not just that a socket answers:
  - two identical scans return byte-identical report text
  - `grammar_loads` / `query_compiles` stay flat on the second scan
  - a different language still loads its grammar exactly once
  - fail-on / baseline semantics match the CLI
  - `shutdown` stops the process cleanly
"""
import json
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

# Import the sibling module by path (an isolated interpreter drops the script
# directory from sys.path).
sys.path.insert(0, str(Path(__file__).resolve().parent))
from merge_reports import find_json_artifact

ROOT = Path(__file__).resolve().parent.parent
EXE = ROOT / "_build/native/debug/build/apps/scan-daemon/scan-daemon.exe"
SCAN = ROOT / "_build/native/debug/build/apps/scan/scan.exe"
PACK = ROOT / "rulepacks/official"
FIXTURES = ROOT / "tests/fixtures"


def send(port: int, request: dict) -> dict:
    with socket.create_connection(("127.0.0.1", port), timeout=90) as sock:
        sock.sendall((json.dumps(request) + "\n").encode("utf-8"))
        buf = b""
        while not buf.endswith(b"\n"):
            chunk = sock.recv(1 << 20)
            if not chunk:
                break
            buf += chunk
    return json.loads(buf.decode("utf-8"))


def wait_ready(proc: subprocess.Popen, port: int) -> bool:
    for _ in range(60):
        if proc.poll() is not None:
            return False
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1):
                return True
        except OSError:
            time.sleep(0.1)
    return False


def main() -> int:
    if not EXE.exists():
        raise SystemExit(f"missing {EXE}; run `moon build --target native apps/scan-daemon`")
    if not SCAN.exists():
        raise SystemExit(f"missing {SCAN}; run `moon build --target native apps/scan`")

    tmp = Path(tempfile.mkdtemp(prefix="ls-daemon-"))
    # Use a free port chosen by the OS, then release it before the daemon binds.
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    proc = subprocess.Popen(
        [str(EXE), "--listen", f"127.0.0.1:{port}"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    if not wait_ready(proc, port):
        raise SystemExit("daemon did not become ready")
    ok = True
    try:
        base = {
            "root": str(FIXTURES / "C001"),
            "rules": str(PACK),
            "format": ["console", "json"],
            "fail_on": "never",
        }
        first = send(port, {**base, "id": "first"})
        second = send(port, {**base, "id": "second"})
        if not first["ok"] or first["exit_code"] != 0:
            print(f"  first scan failed: {first['error']}")
            ok = False
        if [r["text"] for r in first["reports"]] != [r["text"] for r in second["reports"]]:
            print("  reports differ across requests")
            ok = False
        if first["stats"] != second["stats"]:
            print(f"  cache counters grew: {first['stats']} -> {second['stats']}")
            ok = False
        else:
            print(f"  identical reports, caches flat at {first['stats']}")

        # A second language must construct its grammar exactly once: first
        # request pays for it, the replay must not.
        py_req = {**base, "root": str(FIXTURES / "PY001"), "id": "py-1"}
        py1 = send(port, py_req)
        py2 = send(port, {**py_req, "id": "py-2"})
        if py1["stats"]["grammar_loads"] <= first["stats"]["grammar_loads"]:
            print("  Python grammar was not loaded for the Python fixture")
            ok = False
        elif py1["stats"] != py2["stats"]:
            print(f"  Python caches not reused: {py1['stats']} -> {py2['stats']}")
            ok = False
        else:
            print(f"  new grammar loaded once, replay flat at {py1['stats']}")

        # Gate semantics: same scan with default fail-on must return 1.
        gated = send(port, {**base, "fail_on": "high", "id": "gated"})
        if not gated["ok"] or gated["exit_code"] != 1:
            print(f"  fail-on gate did not trigger: exit={gated['exit_code']}")
            ok = False
        else:
            print("  fail-on high exits 1")

        # A CLI JSON report supplied as an inline baseline must suppress all
        # known findings, matching `--baseline` on the CLI.
        cli = subprocess.run(
            [str(SCAN), str(FIXTURES / "C001"), "--rules", str(PACK),
             "--format", "json", "--out", str(tmp), "--fail-on", "never"],
            capture_output=True, text=True,
            encoding="utf-8", errors="replace",
        )
        if cli.returncode != 0:
            print(f"  CLI baseline scan failed: {cli.stderr}")
            ok = False
        else:
            baseline = find_json_artifact(tmp).read_text(encoding="utf-8")
            based = send(port, {**base, "baseline": baseline, "id": "baseline"})
            report = next(r for r in based["reports"] if r["format"] == "json")
            if len(json.loads(report["text"])["findings"]) != 0:
                print("  inline baseline did not suppress known findings")
                ok = False
            else:
                print("  inline baseline suppresses known findings")

        bye = send(port, {"command": "shutdown", "id": "bye"})
        if not bye["error"].startswith("daemon shutting down"):
            print(f"  unexpected shutdown response: {bye}")
            ok = False
        proc.wait(timeout=10)
        if proc.returncode != 0:
            print(f"  daemon exited with {proc.returncode}")
            ok = False
        else:
            print("  shutdown exits 0")
    finally:
        if proc.poll() is None:
            proc.terminate()
            proc.wait(timeout=10)
    print("DAEMON CHECK %s" % ("PASSED" if ok else "FAILED"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())

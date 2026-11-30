#!/usr/bin/env python3
"""Minimal NDJSON client for the resident scan daemon.

Usage:
  python3 scripts/daemon_client.py --listen 127.0.0.1:49311 \
      --root ../tests/fixtures/C001 --format console,json --fail-on never

Prints each requested report to stdout in canonical order and exits with the
daemon's `exit_code` (0 clean / 1 gate hit / 2 config error / 3 scan failure).
"""
import argparse
import json
import socket
import sys


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--listen", default="127.0.0.1:49311")
    ap.add_argument("--root", required=True)
    ap.add_argument("--rules", default="rulepacks/official")
    ap.add_argument("--langs", default="")
    ap.add_argument("--format", default="console,json")
    ap.add_argument("--fail-on", default="high")
    ap.add_argument("--taint", default="off")
    ap.add_argument("--shard", default="0/1")
    ap.add_argument("--incremental", action="store_true")
    ap.add_argument("--fast-cache", action="store_true")
    ap.add_argument("--cache-dir", default=".lunashield-cache")
    ap.add_argument("--baseline", default="", help="path to a LunaShield JSON report")
    ap.add_argument("--shutdown", action="store_true")
    args = ap.parse_args()

    if args.shutdown:
        request = {"command": "shutdown"}
    else:
        request = {
            "root": args.root,
            "rules": args.rules,
            "format": [f.strip() for f in args.format.split(",") if f.strip()],
            "fail_on": args.fail_on,
            "taint": args.taint,
            "shard": args.shard,
            "incremental": args.incremental,
            "fast_cache": args.fast_cache,
            "cache_dir": args.cache_dir,
        }
        if args.langs:
            request["langs"] = [x.strip() for x in args.langs.split(",") if x.strip()]
        if args.baseline:
            with open(args.baseline, encoding="utf-8") as handle:
                request["baseline"] = handle.read()

    host, _, port = args.listen.rpartition(":")
    if not host or host.startswith("["):
        host, port = "127.0.0.1", args.listen
    with socket.create_connection((host, int(port)), timeout=120) as sock:
        sock.sendall((json.dumps(request) + "\n").encode("utf-8"))
        buf = b""
        while not buf.endswith(b"\n"):
            chunk = sock.recv(1 << 20)
            if not chunk:
                break
            buf += chunk
    response = json.loads(buf.decode("utf-8"))
    if not response.get("ok"):
        print("daemon: " + response.get("error", "unknown error"), file=sys.stderr)
        return int(response.get("exit_code", 3))
    for report in response["reports"]:
        print(report["text"])
    return int(response.get("exit_code", 0))


if __name__ == "__main__":
    sys.exit(main())

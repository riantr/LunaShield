#!/usr/bin/env python3
"""Regression guard for the sharded scan: merged output must be byte-identical
to a single-process scan over the same tree.

Covers the parts that are easy to get wrong when merging:
  - ignored files (reported by every shard)
  - unregistered-language files (reported by every shard)
  - cross-language files (reported as skipped by all but their own shard)
  - findings order / dedupe / stats
Runs the comparison for taint off, report and strict.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

# Import the sibling module by path (an isolated interpreter drops the script
# directory from sys.path).
sys.path.insert(0, str(Path(__file__).resolve().parent))
from merge_reports import find_json_artifact

ROOT = Path(__file__).resolve().parent.parent
EXE = ROOT / "_build/native/debug/build/apps/scan/scan.exe"
PACK = ROOT / "rulepacks/official"
FIXTURES = ROOT / "tests/fixtures"
SHARD_SCRIPT = ROOT / "scripts/scan_by_lang.py"
SHARD_SCRIPT_SH = ROOT / "scripts/scan_by_lang.sh"
PY = sys.executable


def build_corpus(tmp: Path) -> Path:
    corpus = tmp / "corpus"
    shutil.copytree(FIXTURES, corpus)
    # No extension: skipped as unregistered-language by every shard.
    (corpus / "README.md").write_text("# fixture corpus\n", encoding="utf-8")
    # Ignored by config: skipped as ignored by every shard.
    (corpus / ".sastignore").write_text("CFG010/positive.json\n", encoding="utf-8")
    return corpus


def run(cmd: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True,
                          encoding="utf-8", errors="replace")


def bash_candidates() -> list[str]:
    """Every bash worth trying, best first.

    On a Windows machine `bash` on the PATH is often `C:\\Windows\\System32\\bash.exe`
    -- the WSL LAUNCHER -- and it fails with "Windows Subsystem for Linux has no
    installed distributions" when no distro is installed. MEASURED on the
    windows-latest runner, 2026-11-30: the `sh` case failed there while the
    three Python cases passed, and the WSL message was the whole stderr.

    Git for Windows is the shell this script needs, and it is not on the PATH
    under that name -- it lives in the Git installation directory, which is
    not the same place on every machine.
    """
    out: list[str] = []
    which = shutil.which("bash")
    if which:
        out.append(which)
    # Git for Windows keeps `git.exe` in its `cmd` directory and `bash.exe`
    # in its `bin` directory, so the `git` on the PATH says where the shell
    # is. That holds wherever Git was installed -- MEASURED on this machine:
    # Git is on `D:` while PROGRAMFILES is on `C:`, so the environment
    # variables alone would have missed it.
    git = shutil.which("git")
    if git:
        git_root = Path(git).resolve().parent.parent
        out.append(str(git_root / "bin" / "bash.exe"))
        out.append(str(git_root / "usr" / "bin" / "bash.exe"))
        out.append(str(git_root / "bin" / "sh.exe"))
    for env in ("PROGRAMFILES", "PROGRAMFILES(X86)", "LOCALAPPDATA"):
        base = os.environ.get(env)
        if not base:
            continue
        for rel in ("Git/bin/bash.exe", "Git/usr/bin/bash.exe",
                    "Git/bin/sh.exe", "Git/usr/bin/sh.exe"):
            out.append(str(Path(base) / rel))
    return out


def find_bash() -> str | None:
    """A bash that actually RUNS, not one that merely exists.

    THE PROBE IS BEHAVIOURAL, and that is the whole point: the WSL launcher
    is a file called `bash.exe`, it sits on the PATH, and only running it
    tells it apart from a shell. A candidate is accepted when it runs
    `echo <marker>` and the marker comes back.
    """
    marker = "lunashield-bash-ok"
    for candidate in bash_candidates():
        path = Path(candidate)
        if not path.exists():
            continue
        try:
            probe = subprocess.run(
                [str(path), "-c", f"echo {marker}"],
                capture_output=True, text=True, encoding="utf-8",
                errors="replace", timeout=60,
            )
        except (OSError, subprocess.SubprocessError):
            continue
        if probe.returncode == 0 and marker in (probe.stdout or ""):
            return str(path)
    return None


def compare(corpus: Path, tmp: Path, taint: str, tag: str, script: Path,
            bash: str | None = None) -> bool:
    base = tmp / f"base-{tag}"
    sharded = tmp / f"sharded-{tag}"
    one = run([str(EXE), str(corpus), "--rules", str(PACK), "--format", "json",
               "--out", str(base), "--fail-on", "never", "--taint", taint])
    if one.returncode != 0:
        print(f"  {tag}: baseline scan failed\n{one.stdout}\n{one.stderr}", file=sys.stderr)
        return False
    sharded_cmd = ([PY, str(script)] if script.suffix == ".py"
                   else [bash or "bash", str(script)])
    many = run(sharded_cmd + [str(corpus), "--out", str(sharded),
                              "--rules", str(PACK), "--taint", taint])
    if many.returncode != 0:
        print(f"  {tag}: sharded scan failed\n{many.stdout}\n{many.stderr}", file=sys.stderr)
        return False

    a = find_json_artifact(base).read_bytes()
    b = find_json_artifact(sharded).read_bytes()
    if a != b:
        ja, jb = json.loads(a), json.loads(b)
        print(f"  {tag}: MISMATCH stats={ja['stats']} vs {jb['stats']} "
              f"findings={len(ja['findings'])} vs {len(jb['findings'])} "
              f"skipped={ja['stats'].get('files_skipped')} vs "
              f"{jb['stats'].get('files_skipped')}")
        return False
    report = json.loads(a)
    print(f"  {tag}: byte-identical ({len(report['findings'])} findings, "
          f"{report['stats']['files_skipped']} skipped)")
    return True


def main() -> int:
    if not EXE.exists():
        raise SystemExit(f"missing {EXE}; run `moon build --target native apps/scan`")
    tmp = Path(tempfile.mkdtemp(prefix="ls-sharded-"))
    corpus = build_corpus(tmp)
    ok = True
    for taint in ("off", "report", "strict"):
        ok = compare(corpus, tmp, taint, f"py-{taint}", SHARD_SCRIPT) and ok
    # The bash wrapper is a portability fallback; one mode is enough to guard
    # that its merge inputs stay in sync with the Python orchestrator.
    #
    # IT NEEDS A REAL SHELL, and the one on the PATH is not always one: on a
    # Windows machine `bash` is often the WSL launcher, which is not a shell
    # and fails when no distro is installed. The shell is found by PROBING,
    # and when there is none the case is SKIPPED AND SAID SO -- a case that
    # quietly did not run is a case that looks green.
    bash = find_bash()
    skipped = 0
    if bash is None:
        print("  sh: SKIPPED -- no working bash on this machine")
        print("       (the WSL launcher on the PATH is not a shell; "
              "Git Bash is what this case needs)")
        skipped = 1
    else:
        print(f"  sh: using bash at {bash}")
        ok = compare(corpus, tmp, "off", "sh", SHARD_SCRIPT_SH, bash=bash) and ok

    # The official pack declares every positive fixture as a sink and supplies
    # a source for it, so strict must not prune any of them. Pin that contract:
    # a future edit that drops a source would otherwise still pass the
    # byte-identity checks above (off/report/strict would all just agree).
    off_report = json.loads(
        find_json_artifact(tmp / "base-py-off").read_text(encoding="utf-8")
    )
    strict_report = json.loads(
        find_json_artifact(tmp / "base-py-strict").read_text(encoding="utf-8")
    )
    off_ids = {f["primary"]["path"] for f in off_report["findings"]}
    strict_ids = {f["primary"]["path"] for f in strict_report["findings"]}
    missing = sorted(off_ids - strict_ids)
    if missing:
        print(f"  strict pruned declared positives: {missing}")
        ok = False
    else:
        print(f"  strict keeps all {len(off_ids)} positive findings (no taint pruning)")

    # The verdict is printed BEFORE the exit code, and the two must agree.
    # MEASURED 2026-12-09: this script printed "SHARDED CHECK PASSED" and
    # exited 1 at the same time, so the log's last line said PASSED while the
    # gate had stopped. A message that contradicts the exit code is worse than
    # no message: it is read as the verdict.
    if not ok:
        print("SHARDED CHECK FAILED")
        return 1
    if skipped:
        print(f"SHARDED CHECK PASSED ({skipped} case skipped: no working bash)")
    else:
        print("SHARDED CHECK PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())

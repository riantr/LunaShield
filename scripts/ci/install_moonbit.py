#!/usr/bin/env python3
"""Install the MoonBit toolchain pinned by `moonbit-version`.

The toolchain archives live in the GitHub release
`chawyehsu/moonbit-binaries`, tagged `v<version>`. The GitHub API reports a
SHA-256 digest for every release asset, so this script downloads each archive
and verifies it against that digest before unpacking it: a truncated or
tampered download cannot become the build toolchain.

The archives are unpacked into `$MOONUP_HOME/toolchains/<version>` with the
layout the toolchain expects:

    <root>/bin/moon            the toolchain executables
    <root>/lib/core            the moonbitlang/core library

The release ships a `.zip` for Windows and a `.tar.gz` for the Unix targets;
the core library is a universal `.zip`. The script does not assume where the
archive puts its top level -- it finds the `bin/moon` executable and the
`core` directory after extraction and puts them where they belong.

Prints the toolchain `bin` directory on stdout so the caller can put it on
PATH; diagnostics go to stderr.

Usage:
    python scripts/ci/install_moonbit.py
"""

import hashlib
import json
import os
import platform
import shutil
import stat
import subprocess
import sys
import tarfile
import time
import urllib.error
import urllib.request
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
REPO = "chawyehsu/moonbit-binaries"
RELEASE_TAG_PREFIX = "v"
API_URL = "https://api.github.com/repos/{repo}/releases/tags/{tag}"
DOWNLOAD_RETRIES = 5
RETRY_DELAY_SECONDS = 5
CONNECT_TIMEOUT_SECONDS = 30

# Per-OS release asset suffix and archive kind.
PLATFORMS = {
    "Windows": ("x86_64-pc-windows", "zip"),
    "Linux": ("x86_64-unknown-linux", "tar.gz"),
    "Darwin": ("x86_64-apple-darwin", "tar.gz"),
}


def fail(message):
    print("install-moonbit: " + message, file=sys.stderr)
    raise SystemExit(1)


def log(message):
    print("install-moonbit: " + message, file=sys.stderr)


def pinned_version():
    path = os.path.join(ROOT, "moonbit-version")
    try:
        with open(path, encoding="utf-8") as handle:
            return handle.read().strip()
    except OSError as exc:
        fail("cannot read %s: %s" % (path, exc))


def platform_asset():
    system = platform.system()
    if system not in PLATFORMS:
        fail("unsupported platform: %s" % system)
    machine = platform.machine().lower()
    if machine not in ("x86_64", "amd64"):
        fail("unsupported architecture: %s" % platform.machine())
    return PLATFORMS[system]


def request(url, headers=None):
    """GET url with retries. Returns the response body as bytes."""
    last = None
    for attempt in range(1, DOWNLOAD_RETRIES + 1):
        try:
            request_object = urllib.request.Request(url, headers=headers or {})
            with urllib.request.urlopen(
                request_object, timeout=CONNECT_TIMEOUT_SECONDS
            ) as response:
                return response.read()
        except Exception as exc:  # noqa: BLE001 - retry on anything transient
            last = exc
            log(
                "attempt %d/%d failed for %s: %s"
                % (attempt, DOWNLOAD_RETRIES, url, exc)
            )
            if attempt < DOWNLOAD_RETRIES:
                time.sleep(RETRY_DELAY_SECONDS)
    fail("could not fetch %s: %s" % (url, last))


def release_assets(tag):
    body = request(
        API_URL.format(repo=REPO, tag=tag),
        headers={"Accept": "application/vnd.github+json"},
    )
    try:
        release = json.loads(body)
    except ValueError as exc:
        fail("could not parse the release metadata for %s: %s" % (tag, exc))
    assets = {}
    for asset in release.get("assets") or []:
        assets[asset["name"]] = asset
    if not assets:
        fail("release %s has no assets" % tag)
    return assets


def digest_of(asset):
    """The SHA-256 the GitHub API reports for an asset, without the prefix."""
    digest = asset.get("digest") or ""
    if digest.startswith("sha256:"):
        digest = digest[len("sha256:") :]
    digest = digest.strip().lower()
    if len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
        fail("asset %s has no usable sha256 digest" % asset.get("name"))
    return digest


def download(asset, dest):
    url = asset["browser_download_url"]
    last = None
    for attempt in range(1, DOWNLOAD_RETRIES + 1):
        try:
            request_object = urllib.request.Request(url)
            with urllib.request.urlopen(
                request_object, timeout=CONNECT_TIMEOUT_SECONDS
            ) as response:
                with open(dest, "wb") as handle:
                    shutil.copyfileobj(response, handle)
            return
        except Exception as exc:  # noqa: BLE001 - retry on anything transient
            last = exc
            log(
                "attempt %d/%d failed downloading %s: %s"
                % (attempt, DOWNLOAD_RETRIES, asset["name"], exc)
            )
            if attempt < DOWNLOAD_RETRIES:
                time.sleep(RETRY_DELAY_SECONDS)
    fail("could not download %s: %s" % (asset["name"], last))


def sha256_of(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def extract_zip(archive, dest):
    """Extract a zip into dest, restoring the Unix permission bits.

    zipfile drops the mode bits on extraction, and the toolchain's binaries
    need them (on Linux `moon` would not be executable).
    """
    os.makedirs(dest, exist_ok=True)
    with zipfile.ZipFile(archive) as zf:
        for info in zf.infolist():
            zf.extract(info, dest)
            if info.create_system == 3:  # unix
                mode = info.external_attr >> 16
                if mode:
                    target = os.path.join(dest, info.filename)
                    if os.path.isfile(target):
                        os.chmod(target, stat.S_IMODE(mode))


def extract_tar(archive, dest):
    """Extract a tar.gz into dest, keeping the stored permissions."""
    os.makedirs(dest, exist_ok=True)
    with tarfile.open(archive, "r:gz") as tf:
        # Python 3.12+ warns without a filter; the members are trusted
        # release artifacts of the pinned toolchain.
        try:
            tf.extractall(dest, filter="tar")
        except TypeError:
            tf.extractall(dest)


def find_moon(root):
    """Locate the moon executable under root, at most three levels deep."""
    direct = os.path.join(root, "bin")
    if os.path.isdir(direct):
        for name in ("moon.exe", "moon"):
            if os.path.isfile(os.path.join(direct, name)):
                return direct
    for current, dirs, files in os.walk(root):
        depth = current[len(root) :].count(os.sep)
        if depth >= 3:
            dirs[:] = []
            continue
        if os.path.basename(current) == "bin":
            for name in ("moon.exe", "moon"):
                if name in files:
                    return current
    return None


def find_dir(root, name):
    """Locate a directory called name under root, at most two levels deep."""
    if os.path.isdir(os.path.join(root, name)):
        return os.path.join(root, name)
    for current, dirs, files in os.walk(root):
        depth = current[len(root) :].count(os.sep)
        if depth >= 2:
            dirs[:] = []
            continue
        if name in dirs:
            return os.path.join(current, name)
    return None


def move_tree(source, dest):
    """Move the contents of source into dest, replacing what is there."""
    if os.path.isdir(dest):
        shutil.rmtree(dest)
    shutil.move(source, dest)


def main():
    version = pinned_version()
    suffix, kind = platform_asset()
    tag = RELEASE_TAG_PREFIX + version
    moonup_home = os.environ.get("MOONUP_HOME") or os.path.join(
        os.path.expanduser("~"), ".moonup"
    )
    toolchain = os.path.join(moonup_home, "toolchains", version)
    bin_dir = os.path.join(toolchain, "bin")

    if find_moon(toolchain):
        log("toolchain %s already installed" % version)
        print(bin_dir)
        return 0

    assets = release_assets(tag)
    toolchain_name = "moonbit-v%s-%s.%s" % (version, suffix, kind)
    core_name = "moonbit-core-v%s-universal.zip" % version
    for name in (toolchain_name, core_name):
        if name not in assets:
            fail(
                "release %s does not carry %s (it has: %s)"
                % (tag, name, ", ".join(sorted(assets)))
            )

    work = os.path.join(moonup_home, "downloads", version)
    os.makedirs(work, exist_ok=True)
    staging = os.path.join(work, "staging")
    if os.path.isdir(staging):
        shutil.rmtree(staging)
    os.makedirs(staging)

    # 1. the toolchain itself
    archive = os.path.join(work, toolchain_name)
    log("fetching %s" % toolchain_name)
    download(assets[toolchain_name], archive)
    actual = sha256_of(archive)
    expected = digest_of(assets[toolchain_name])
    if actual != expected:
        fail(
            "SHA-256 mismatch for %s: expected %s, got %s"
            % (toolchain_name, expected, actual)
        )
    log("%s ok" % toolchain_name)
    extracted = os.path.join(staging, "toolchain")
    if kind == "zip":
        extract_zip(archive, extracted)
    else:
        extract_tar(archive, extracted)

    # 2. the core library, unpacked next to the toolchain's lib/
    core_archive = os.path.join(work, core_name)
    log("fetching %s" % core_name)
    download(assets[core_name], core_archive)
    actual = sha256_of(core_archive)
    expected = digest_of(assets[core_name])
    if actual != expected:
        fail(
            "SHA-256 mismatch for %s: expected %s, got %s"
            % (core_name, expected, actual)
        )
    log("%s ok" % core_name)
    core_staging = os.path.join(staging, "core")
    extract_zip(core_archive, core_staging)

    # 3. put the pieces where the toolchain expects them
    bin_found = find_moon(extracted)
    if not bin_found:
        fail("no moon executable inside %s" % toolchain_name)
    toolchain_root = os.path.dirname(bin_found)
    if os.path.abspath(toolchain_root) != os.path.abspath(extracted):
        move_tree(toolchain_root, toolchain)
    else:
        move_tree(extracted, toolchain)

    core_found = find_dir(core_staging, "core")
    if not core_found:
        fail("no core library inside %s" % core_name)
    move_tree(core_found, os.path.join(toolchain, "lib", "core"))

    shutil.rmtree(staging, ignore_errors=True)

    bin_dir = os.path.join(toolchain, "bin")
    if not find_moon(toolchain):
        fail("toolchain unpacked but no moon binary in %s" % bin_dir)
    log("toolchain %s installed in %s" % (version, toolchain))
    print(bin_dir)
    return 0


if __name__ == "__main__":
    sys.exit(main())

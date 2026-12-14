#!/usr/bin/env python3

# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Lemon4ksan

"""scripts/sync_vendor.py.

Synchronizes gitignored reference repositories (`vendor/`), protocol docs
(`.agents/docs/`), and IETF RFCs/drafts (`.agents/rfc/`) for local AI and
differential protocol verification.
"""

from __future__ import annotations

import argparse
import subprocess
import sys
import urllib.request
from pathlib import Path

VENDOR_REPOS: tuple[tuple[str, str], ...] = (
    ("vendor/iroh", "https://github.com/n0-computer/iroh.git"),
    ("vendor/iroh-gossip", "https://github.com/n0-computer/iroh-gossip.git"),
    ("vendor/iroh-blobs", "https://github.com/n0-computer/iroh-blobs.git"),
    ("vendor/irpc", "https://github.com/n0-computer/irpc.git"),
    ("vendor/noq", "https://github.com/n0-computer/noq.git"),
    ("vendor/net-tools", "https://github.com/n0-computer/net-tools.git"),
    ("vendor/blake3", "https://github.com/BLAKE3-team/BLAKE3.git"),
    ("vendor/postcard", "https://github.com/jamesmunns/postcard.git"),
    ("vendor/pkarr", "https://github.com/pubky/pkarr.git"),
    ("vendor/goose", "https://github.com/aardappel/goose.git"),
    ("vendor/goose-wing", "https://github.com/Lemon4ksan/goose-wing.git"),
    ("vendor/goose-crypto", "https://github.com/SorinS/goose-crypto.git"),
    (".agents/docs/iroh-site", "https://github.com/n0-computer/iroh.computer.git"),
    (".agents/docs/blake3-specs", "https://github.com/BLAKE3-team/BLAKE3-specs.git"),
)

RFC_NUMBERS: tuple[int, ...] = (4648, 5705, 6455, 7250, 8032, 8446, 9000, 9001, 9002, 9221, 9729)

IETF_DRAFTS: tuple[tuple[str, str], ...] = (
    (
        "draft-ietf-quic-multipath-21.txt",
        "https://www.ietf.org/archive/id/draft-ietf-quic-multipath-21.txt",
    ),
    (
        "draft-seemann-quic-nat-traversal-02.txt",
        "https://www.ietf.org/archive/id/draft-seemann-quic-nat-traversal-02.txt",
    ),
    (
        "draft-ietf-quic-address-discovery-00.txt",
        "https://www.ietf.org/archive/id/draft-ietf-quic-address-discovery-00.txt",
    ),
)


def clone_if_missing(root: Path, rel_dir: str, url: str) -> None:
    target = root / rel_dir
    if target.exists():
        print(f"[SKIP] {rel_dir} already exists")
        return
    target.parent.mkdir(parents=True, exist_ok=True)
    local_sibling = root.parent / Path(rel_dir).name
    src = str(local_sibling) if rel_dir.startswith("vendor/goose") and local_sibling.exists() else url
    cmd = ["git", "clone", "--depth", "1", src, str(target)]
    print(f"[CLONE] {rel_dir} <- {src}")
    subprocess.run(cmd, check=True)


def fetch_file_if_missing(dst: Path, url: str) -> None:
    if dst.exists() and dst.stat().st_size > 500:
        print(f"[SKIP] {dst.name} already exists")
        return
    dst.parent.mkdir(parents=True, exist_ok=True)
    req = urllib.request.Request(url, headers={"User-Agent": "goose-iroh-sync/1.0"})
    print(f"[FETCH] {dst.name} <- {url}")
    with urllib.request.urlopen(req, timeout=20) as resp:
        dst.write_bytes(resp.read())


def main() -> int:
    parser = argparse.ArgumentParser(description="Sync gitignored vendor repos and docs.")
    parser.parse_args()
    root = Path(__file__).resolve().parent.parent

    for rel_dir, url in VENDOR_REPOS:
        clone_if_missing(root, rel_dir, url)

    rfc_dir = root / ".agents" / "rfc"
    for num in RFC_NUMBERS:
        fetch_file_if_missing(rfc_dir / f"rfc{num}.txt", f"https://www.rfc-editor.org/rfc/rfc{num}.txt")

    for fname, url in IETF_DRAFTS:
        fetch_file_if_missing(rfc_dir / fname, url)

    return 0


if __name__ == "__main__":
    sys.exit(main())

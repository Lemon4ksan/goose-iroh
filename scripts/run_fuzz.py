#!/usr/bin/env python3

# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Lemon4ksan

"""Run `goose-lit fuzz` with goose-wing C shims and platform socket libraries."""

from __future__ import annotations

import os
import platform
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

WING_SHIM_FILES = (
    "rio.c",
    "uring.c",
    "kqueue.c",
    "simd.c",
    "tcp.c",
    "af_xdp.c",
    "dpdk.c",
    "smartnic.c",
    "page_ring.c",
    "page_mem.c",
    "spsc.c",
    "tls_backend.c",
)


def find_wing_shim_dir() -> Path:
    goose_home = os.environ.get("GOOSE_HOME", "").strip()
    candidates: list[Path] = []
    if goose_home:
        candidates.append(
            Path(goose_home) / "pkg" / "github.com" / "Lemon4ksan" / "goose-wing" / "main" / "shim"
        )
    candidates.append(
        Path.home()
        / ".goose"
        / "pkg"
        / "github.com"
        / "Lemon4ksan"
        / "goose-wing"
        / "main"
        / "shim"
    )
    candidates.append(ROOT / "vendor" / "goose-wing" / "shim")
    for cand in candidates:
        if cand.is_dir():
            return cand
    raise RuntimeError(
        "could not locate goose-wing C shims (checked GOOSE_HOME, ~/.goose, vendor/goose-wing/shim)"
    )


def main() -> int:
    shim_dir = find_wing_shim_dir()
    args = sys.argv[1:] or ["fuzz/c_fuzz_entry.goose", "--runs", "1000"]
    cmd = ["goose-lit", "fuzz", *args]
    for name in WING_SHIM_FILES:
        cmd.extend(["--extra-c", str(shim_dir / name)])
    libs = ("ws2_32", "mswsock") if platform.system() == "Windows" else ("pthread", "m", "dl")
    for lib in libs:
        cmd.extend(["--extra-lib", lib])
    return subprocess.run(cmd, cwd=str(ROOT), check=False).returncode


if __name__ == "__main__":
    sys.exit(main())

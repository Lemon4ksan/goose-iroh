#!/usr/bin/env python3

# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Lemon4ksan

"""scripts/test_lit.py.

Master test runner for goose-lit native test suites in goose-wing.
Supports parallel execution, filtering, verbose tracing, and clean exit status.
"""

import argparse
import fnmatch
import os
import platform
import re
import shutil
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

from ratchet import configure_goose_cc, find_or_build_goose_lit, using_clutch


def print_colored(text: str, color: str = "") -> None:
    colors = {
        "red": "\033[31m",
        "yellow": "\033[33m",
        "green": "\033[32m",
        "cyan": "\033[36m",
        "reset": "\033[0m",
    }
    if sys.stdout.isatty():
        sys.stdout.write(f"{colors.get(color, '')}{text}{colors['reset']}\n")
    else:
        sys.stdout.write(f"{text}\n")


def run_single_test(
    lit_bin: Path, test_file: Path, verbose: bool
) -> tuple[Path, int, int, str, str]:
    t0 = time.perf_counter()
    cmd = [str(lit_bin), str(test_file)]
    if verbose:
        cmd.append("--verbose")
    proc = subprocess.run(cmd, capture_output=True, text=True)
    elapsed_ms = int((time.perf_counter() - t0) * 1000)
    return test_file, proc.returncode, elapsed_ms, proc.stdout, proc.stderr


def default_lit_jobs() -> int:
    use_clutch = using_clutch()
    cpu_cap = min(os.cpu_count() or 4, 4)
    avail_mb = 0
    if platform.system() == "Windows":
        try:
            import ctypes

            class MEMORYSTATUSEX(ctypes.Structure):
                _fields_ = [
                    ("dwLength", ctypes.c_ulong),
                    ("dwMemoryLoad", ctypes.c_ulong),
                    ("ullTotalPhys", ctypes.c_ulonglong),
                    ("ullAvailPhys", ctypes.c_ulonglong),
                    ("ullTotalPageFile", ctypes.c_ulonglong),
                    ("ullAvailPageFile", ctypes.c_ulonglong),
                    ("ullTotalVirtual", ctypes.c_ulonglong),
                    ("ullAvailVirtual", ctypes.c_ulonglong),
                    ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
                ]

            stat = MEMORYSTATUSEX()
            stat.dwLength = ctypes.sizeof(MEMORYSTATUSEX)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat)):
                avail_mb = int(stat.ullAvailPageFile // (1024 * 1024))
        except Exception:
            avail_mb = 0
    elif Path("/proc/meminfo").exists():
        try:
            for line in Path("/proc/meminfo").read_text(encoding="utf-8", errors="ignore").splitlines():
                if line.startswith("MemAvailable:"):
                    avail_mb = int(line.split()[1]) // 1024
                    break
        except Exception:
            avail_mb = 0

    if avail_mb > 0:
        # Clutch sharded clang peaks under ~450 MB per shard; monolithic MinGW GCC -O3 peaks near 2.2 GB.
        worker_mb = 1024 if use_clutch else 2200
        mem_cap = max(1, (avail_mb - 1536) // worker_mb)
        return max(1, min(cpu_cap, mem_cap))
    return cpu_cap


def main() -> int:
    parser = argparse.ArgumentParser(description="goose-iroh Native LIT Test Runner")
    parser.add_argument("pattern", nargs="?", default="*", help="File filter pattern")
    parser.add_argument("--pattern", dest="opt_pattern", default="", help="File filter pattern")
    parser.add_argument(
        "--check-only",
        action="store_true",
        help="Run offline goose check on selected LIT files without executing them",
    )
    parser.add_argument(
        "-j", "--jobs", type=int, default=default_lit_jobs(), help="Concurrency limit"
    )
    parser.add_argument("-v", "--verbose", action="store_true", help="Verbose output")
    parser.add_argument("--sequential", action="store_true", help="Run tests sequentially")
    parser.add_argument("--shard", default="", help="Deterministic shard K/N (1-based, e.g. 1/4)")
    args = parser.parse_args()

    shard_idx = 0
    shard_total = 0
    if args.shard:
        parts = args.shard.split("/")
        if len(parts) != 2 or not parts[0].isdigit() or not parts[1].isdigit():
            print_colored(f"ERROR: Invalid --shard '{args.shard}' (expected K/N).", "red")
            return 2
        shard_idx, shard_total = int(parts[0]), int(parts[1])
        if shard_total < 1 or shard_idx < 1 or shard_idx > shard_total:
            print_colored(f"ERROR: Invalid --shard '{args.shard}' (require 1 <= K <= N).", "red")
            return 2

    pattern = args.opt_pattern or args.pattern
    root = Path(__file__).resolve().parent.parent
    lit_dir = root / "tests" / "lit"

    if not lit_dir.exists():
        print_colored(f"ERROR: LIT tests directory not found at {lit_dir}", "red")
        return 1

    lit_bin = find_or_build_goose_lit(root)
    configure_goose_cc(root, os.environ)

    raw_patterns = [p.strip() for p in re.split(r"[,|]", pattern) if p.strip()]
    if not raw_patterns:
        raw_patterns = ["*"]
    glob_pats = [p if p.endswith(".goose") else f"{p}.goose" for p in raw_patterns]

    test_files = [
        f
        for f in sorted(lit_dir.rglob("*.goose"))
        if f.name != "wire_kit.goose" and any(fnmatch.fnmatch(f.name, gp) for gp in glob_pats)
    ]

    if shard_total > 0:
        test_files = [f for i, f in enumerate(test_files) if i % shard_total == shard_idx - 1]
        print_colored(
            f"Shard {shard_idx}/{shard_total}: selected {len(test_files)} LIT suite(s).",
            "cyan",
        )

    if not test_files:
        print_colored(f"No tests found matching pattern '{pattern}' in {lit_dir}", "yellow")
        return 0

    if args.check_only:
        goose_bin = shutil.which("goose") or "goose"
        print_colored(f"Checking {len(test_files)} LIT suite(s)...", "cyan")
        for tf in test_files:
            proc = subprocess.run([goose_bin, "check", "--offline", str(tf)], cwd=str(root), capture_output=True, text=True)
            if proc.returncode != 0:
                print_colored(f"  [FAIL] {tf.name}", "red")
                if proc.stderr:
                    print_colored(proc.stderr, "red")
                return 1
            print_colored(f"  [OK] {tf.name}", "green")
        return 0

    max_workers = 1 if args.sequential else max(1, min(args.jobs, os.cpu_count() or 4))
    print_colored(
        f"Running {len(test_files)} goose-lit verification suites (concurrency: {max_workers})...",
        "cyan",
    )

    t_start = time.perf_counter()
    passed = 0
    failed = 0

    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = [
            executor.submit(run_single_test, lit_bin, tf, args.verbose)
            for tf in test_files
        ]
        for fut in as_completed(futures):
            tf, rc, ms, stdout, stderr = fut.result()
            if rc == 0:
                passed += 1
                print_colored(f"  [PASS] {tf.name} ({ms} ms)", "green")
                if args.verbose and stdout:
                    print(stdout)
            else:
                failed += 1
                print_colored(f"  [FAIL] {tf.name} (exit {rc}, {ms} ms)", "red")
                if stdout:
                    print_colored(stdout, "yellow")
                if stderr:
                    print_colored(stderr, "red")

    total_ms = int((time.perf_counter() - t_start) * 1000)

    # Cleanup temp artifacts
    for tmp in lit_dir.rglob("*.tmp*"):
        try:
            tmp.unlink()
        except OSError:
            pass

    print("-" * 71)
    summary_color = "green" if failed == 0 else "red"
    print_colored(f"Test Summary: {passed} passed, {failed} failed in {total_ms} ms", summary_color)

    return 1 if failed > 0 else 0


if __name__ == "__main__":
    sys.exit(main())

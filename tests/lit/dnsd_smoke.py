#!/usr/bin/env python3

# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Lemon4ksan

"""End-to-end harness for `iroh_dnsd`: CLI checks, Pkarr persistence, restart, UDP/DoH, /metrics.

Usage: dnsd_smoke.py <iroh_dnsd.exe> <verify_dnsd.exe>
"""

import re
import subprocess
import sys
import tempfile
from pathlib import Path


def parse_ready_banner(proc: subprocess.Popen[str]) -> tuple[int, int, int]:
    assert proc.stdout is not None
    http_line = proc.stdout.readline()
    dns_line = proc.stdout.readline()
    rel_line = proc.stdout.readline()
    m_http = re.search(r"READY_HTTP_PORT:(\d+)", http_line)
    m_dns = re.search(r"READY_DNS_PORT:(\d+)", dns_line)
    m_rel = re.search(r"READY_RELOADED:(\d+)", rel_line)
    if m_http is None or m_dns is None or m_rel is None:
        raise RuntimeError(f"missing READY banner: {http_line!r} {dns_line!r} {rel_line!r}")
    return int(m_http.group(1)), int(m_dns.group(1)), int(m_rel.group(1))


def check_cli_flags(dnsd_bin: str) -> None:
    ver = subprocess.run(
        [dnsd_bin, "--version"], capture_output=True, text=True, check=False, timeout=15
    )
    if ver.returncode != 0 or "iroh-dnsd" not in ver.stdout:
        raise RuntimeError(f"--version failed: rc={ver.returncode} out={ver.stdout!r}")

    st = subprocess.run(
        [dnsd_bin, "--self-test"], capture_output=True, text=True, check=False, timeout=15
    )
    if st.returncode != 0 or "DNSD_DOCTOR_OK" not in st.stdout:
        raise RuntimeError(f"--self-test failed: rc={st.returncode} out={st.stdout!r}")

    for bad_args in (
        ["--state-dir", "../escape"],
        ["--idle-timeout-ms", "999999999999999"],
    ):
        bad = subprocess.run(
            [dnsd_bin, *bad_args],
            capture_output=True,
            text=True,
            check=False,
            timeout=15,
        )
        if bad.returncode == 0:
            raise RuntimeError(f"expected non-zero exit for {bad_args!r}")


def run_daemon_phase(
    dnsd_bin: str,
    state_dir: str,
    max_requests: int,
    expected_reloaded: int,
    client_args_fn,
) -> None:
    args = [
        dnsd_bin,
        "serve",
        "--http-bind",
        "127.0.0.1:0",
        "--dns-bind",
        "127.0.0.1:0",
        "--origin",
        "dns.iroh.local",
        "--state-dir",
        state_dir,
        "--max-requests",
        str(max_requests),
        "--idle-timeout-ms",
        "15000",
    ]
    with subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as dnsd:
        try:
            http_port, dns_port, reloaded = parse_ready_banner(dnsd)
            if reloaded != expected_reloaded:
                raise RuntimeError(f"expected READY_RELOADED:{expected_reloaded}, got {reloaded}")
            client_cmd = client_args_fn(http_port, dns_port)
            res = subprocess.run(
                client_cmd, capture_output=True, text=True, check=False, timeout=30
            )
            if res.returncode != 0:
                raise RuntimeError(
                    f"client failed rc={res.returncode} out={res.stdout!r} err={res.stderr!r}"
                )
            sys.stdout.write(res.stdout)
            _, stderr_out = dnsd.communicate(timeout=15)
        finally:
            if dnsd.poll() is None:
                dnsd.kill()
        if dnsd.returncode != 0:
            raise RuntimeError(f"dnsd exited with rc={dnsd.returncode} stderr={stderr_out!r}")


def main() -> int:
    dnsd_bin, client_bin = sys.argv[1], sys.argv[2]
    check_cli_flags(dnsd_bin)

    with tempfile.TemporaryDirectory(prefix="iroh_dnsd_e2e_") as tmp_dir:
        tmp_path = Path(tmp_dir)
        run_daemon_phase(
            dnsd_bin,
            str(tmp_path),
            max_requests=6,
            expected_reloaded=0,
            client_args_fn=lambda hp, dp: [client_bin, "--phase1", str(hp), str(dp)],
        )

        pkarr_files = list(tmp_path.glob("*.pkarr"))
        if len(pkarr_files) != 1:
            raise RuntimeError(f"expected 1 .pkarr file on disk, found {pkarr_files}")

        # Drop an invalid .pkarr file to ensure reload skips corrupt entries cleanly.
        (tmp_path / "corrupt.pkarr").write_bytes(b"corrupt-payload")
        (tmp_path / "ybndrfg8ejkmcpqxot1uwisza345h769ybndrfg8ejkmcpqxot1u.pkarr").write_bytes(
            b"\x00" * 120
        )

        # Seed 260 valid signed .pkarr records to verify reload works past 256 entries.
        seed_res = subprocess.run(
            [client_bin, "--seed-many", str(tmp_path), "260"],
            capture_output=True,
            text=True,
            check=False,
            timeout=30,
        )
        if seed_res.returncode != 0:
            raise RuntimeError(
                f"--seed-many failed rc={seed_res.returncode} err={seed_res.stderr!r}"
            )

        run_daemon_phase(
            dnsd_bin,
            str(tmp_path),
            max_requests=10,
            expected_reloaded=261,
            client_args_fn=lambda hp, dp: [client_bin, "--phase2", str(hp), str(dp)],
        )

    sys.stdout.write("IROH_DNSD_E2E_OK\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())

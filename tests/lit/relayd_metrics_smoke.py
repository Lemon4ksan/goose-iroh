#!/usr/bin/env python3

# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Lemon4ksan

"""Spawn `iroh_relayd` in plain, TLS, and persistent pkarr modes for smoke checks.

Usage: relayd_metrics_smoke.py <iroh_relayd.exe> <verify_relay.exe>
"""

import os
import re
import subprocess
import sys
import tempfile

PLAIN_ARGS = ["--port", "0", "--http-timeout-ms", "250", "--max-requests", "8", "--idle-ms", "8000"]


def check_cli_rejects_invalid_args(relayd_bin: str) -> bool:
    bad_invocations = [
        ("--tls-cert", "dummy.pem"),
        ("--tls-key", "dummy.key"),
        ("--canonical-url", "not-a-url"),
        ("--idle-ms", "9999999999999999"),
    ]
    for flag, val in bad_invocations:
        res = subprocess.run(
            [relayd_bin, flag, val],
            check=False,
            capture_output=True,
            text=True,
            timeout=10,
        )
        if res.returncode == 0:
            sys.stderr.write(f"relayd_metrics_smoke: expected failure for {flag} {val}\n")
            return False
    return True


def run_relayd_case(
    relayd_bin: str,
    client_bin: str,
    relayd_args: list[str],
    client_flag: str,
    expected_url_prefix: str = "",
) -> bool:
    with subprocess.Popen([relayd_bin, *relayd_args], stdout=subprocess.PIPE, text=True) as relayd:
        try:
            assert relayd.stdout is not None
            match = re.search(r"READY_PORT:(\d+)", relayd.stdout.readline())
            if match is None:
                sys.stderr.write(f"relayd_metrics_smoke: missing READY_PORT ({client_flag})\n")
                return False
            url_line = relayd.stdout.readline()
            if expected_url_prefix and not url_line.startswith(expected_url_prefix):
                sys.stderr.write(f"relayd_metrics_smoke: unexpected URL line {url_line!r}\n")
                return False
            smoke = subprocess.run(
                [client_bin, client_flag, match.group(1)],
                check=False,
                text=True,
                stdout=subprocess.PIPE,
                timeout=30,
            )
            relayd.communicate(timeout=10)
        finally:
            if relayd.poll() is None:
                relayd.kill()
    sys.stdout.write(smoke.stdout)
    if smoke.returncode != 0 or relayd.returncode != 0:
        sys.stderr.write(
            f"relayd_metrics_smoke ({client_flag}): "
            f"client={smoke.returncode} relayd={relayd.returncode}\n"
        )
        return False
    return True


def main() -> int:
    relayd_bin, client_bin = sys.argv[1], sys.argv[2]
    if not check_cli_rejects_invalid_args(relayd_bin):
        return 1
    if not run_relayd_case(relayd_bin, client_bin, PLAIN_ARGS, "--relayd-metrics-smoke"):
        return 1
    with tempfile.TemporaryDirectory() as tmpdir:
        cert_pem = os.path.join(tmpdir, "cert.pem")
        key_pem = os.path.join(tmpdir, "key.pem")
        pkarr_dir = os.path.join(tmpdir, "pkarr")
        gen = subprocess.run(
            [client_bin, "--write-test-pem", cert_pem, key_pem],
            check=False,
            timeout=15,
        )
        if gen.returncode != 0:
            sys.stderr.write("relayd_metrics_smoke: failed writing test PEM files\n")
            return 1
        tls_common = [
            "--port",
            "0",
            "--tls-cert",
            cert_pem,
            "--tls-key",
            key_pem,
            "--pkarr-dir",
            pkarr_dir,
        ]
        tls_args = [*tls_common, "--min-version", "v3", "--max-requests", "6", "--idle-ms", "8000"]
        if not run_relayd_case(
            relayd_bin, client_bin, tls_args, "--relayd-tls-smoke", "READY_URL:https://127.0.0.1:"
        ):
            return 1
        pk_args = [*tls_common, "--max-requests", "1", "--idle-ms", "8000"]
        if not run_relayd_case(
            relayd_bin, client_bin, pk_args, "--relayd-pkarr-get", "READY_URL:https://127.0.0.1:"
        ):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

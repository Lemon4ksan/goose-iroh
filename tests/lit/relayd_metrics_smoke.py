#!/usr/bin/env python3

# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Lemon4ksan

"""Spawn `iroh_relayd` on an ephemeral port and drive the `/metrics` smoke client.

Usage: relayd_metrics_smoke.py <iroh_relayd.exe> <verify_relay.exe>
"""

import re
import subprocess
import sys

RELAYD_ARGS = ["--port", "0", "--max-requests", "4", "--idle-ms", "8000"]


def main() -> int:
    relayd_bin, client_bin = sys.argv[1], sys.argv[2]
    with subprocess.Popen([relayd_bin, *RELAYD_ARGS], stdout=subprocess.PIPE, text=True) as relayd:
        try:
            match = re.search(r"READY_PORT:(\d+)", relayd.stdout.readline())
            if match is None:
                sys.stderr.write("relayd_metrics_smoke: missing READY_PORT banner\n")
                return 1
            relayd.stdout.readline()
            smoke = subprocess.run(
                [client_bin, "--relayd-metrics-smoke", match.group(1)],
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
            f"relayd_metrics_smoke: client={smoke.returncode} relayd={relayd.returncode}\n"
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

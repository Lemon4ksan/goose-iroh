#!/usr/bin/env python3

# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Lemon4ksan

"""interop/run_rust_interop.py.

Reproducible cross-implementation wire-compatibility harness between `goose-iroh`
and upstream Rust `vendor/iroh` (`iroh-relay`, `iroh-base`, `iroh-dns`, `iroh`).
"""

from __future__ import annotations

import argparse
import os
import queue
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RUST_MANIFEST = ROOT / "interop" / "rust_peer" / "Cargo.toml"
RUST_TARGET_DIR = ROOT / "interop" / "rust_peer" / "target"
GOOSE_PEER_SRC = ROOT / "interop" / "goose_peer.goose"
GOOSE_PEER_EXE = ROOT / "build" / "goose_peer.exe"

SEED_RUST_HEX = "51" * 32
SEED_GOOSE_HEX = "27" * 32
INTEROP_ALPN = "iroh-interop/1"


def find_cargo() -> str:
    found = shutil.which("cargo")
    if found:
        return found
    default_cargo = Path(r"C:\Users\senya\.cargo\bin\cargo.exe")
    if default_cargo.is_file():
        return str(default_cargo)
    raise RuntimeError("cargo executable not found in PATH or C:\\Users\\senya\\.cargo\\bin")


def find_goose() -> str:
    found = shutil.which("goose")
    if found:
        return found
    raise RuntimeError("goose executable not found in PATH")


def run_build_step(
    cmd: list[str],
    label: str,
    cwd: Path = ROOT,
    env: dict[str, str] | None = None,
    timeout_s: float = 240.0,
) -> None:
    print(f"[BUILD] {label}: {' '.join(cmd)}", flush=True)
    proc = subprocess.run(
        cmd,
        cwd=str(cwd),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout_s,
    )
    if proc.returncode != 0:
        tail = "\n".join((proc.stdout + "\n" + proc.stderr).splitlines()[-40:])
        raise RuntimeError(f"{label} failed (rc={proc.returncode}):\n{tail}")


def configure_goose_env() -> dict[str, str]:
    env = os.environ.copy()
    if not env.get("GOOSE_CC", "").strip():
        clutch_bin = shutil.which("clutch")
        if clutch_bin:
            env["GOOSE_CC"] = clutch_bin
        elif os.name == "nt":
            cc_win = ROOT / "tools" / "cc_windows.cmd"
            if cc_win.is_file():
                env["GOOSE_CC"] = str(cc_win)
    return env


def build_peers(cargo_bin: str, goose_bin: str, offline: bool) -> Path:
    if not (ROOT / "vendor" / "iroh" / "Cargo.toml").is_file():
        raise RuntimeError("vendor/iroh/Cargo.toml not found (run scripts/sync_vendor.py first)")

    cargo_env = os.environ.copy()
    cargo_env.setdefault("RUSTFLAGS", "-C link-arg=-Wl,--exclude-libs,ALL")

    cargo_cmd = [
        cargo_bin,
        "build",
        "--manifest-path",
        str(RUST_MANIFEST),
        "--target-dir",
        str(RUST_TARGET_DIR),
    ]
    if offline:
        cargo_cmd.append("--offline")
    run_build_step(cargo_cmd, "rust_peer", cwd=RUST_MANIFEST.parent, env=cargo_env, timeout_s=300.0)

    rust_exe = RUST_TARGET_DIR / "debug" / ("rust_peer.exe" if os.name == "nt" else "rust_peer")
    if not rust_exe.is_file():
        raise RuntimeError(f"rust_peer binary missing at {rust_exe}")

    goose_env = configure_goose_env()
    GOOSE_PEER_EXE.parent.mkdir(parents=True, exist_ok=True)
    goose_cmd = [
        goose_bin,
        "build",
        "--offline",
        "-O2",
        "-o",
        str(GOOSE_PEER_EXE),
        str(GOOSE_PEER_SRC),
    ]
    run_build_step(goose_cmd, "goose_peer", env=goose_env, timeout_s=300.0)
    return rust_exe


class ManagedProc:
    """Bounded-IO wrapper around a subprocess emitting line-oriented status."""

    def __init__(self, cmd: list[str], name: str) -> None:
        self.name = name
        self.proc = subprocess.Popen(
            cmd,
            cwd=str(ROOT),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        self._out_lines: list[str] = []
        self._err_lines: list[str] = []
        self._q: queue.Queue[tuple[str, str | None]] = queue.Queue()
        self._t_out = threading.Thread(
            target=self._pump, args=("out", self.proc.stdout, self._out_lines), daemon=True
        )
        self._t_err = threading.Thread(
            target=self._pump, args=("err", self.proc.stderr, self._err_lines), daemon=True
        )
        self._t_out.start()
        self._t_err.start()

    def _pump(self, tag: str, stream: object, sink: list[str]) -> None:
        assert hasattr(stream, "readline")
        try:
            for line in iter(stream.readline, ""):
                s = line.rstrip("\r\n")
                sink.append(s)
                self._q.put((tag, s))
        finally:
            self._q.put((tag, None))

    def wait_ready(self, timeout_s: float = 15.0) -> dict[str, str]:
        deadline = time.monotonic() + timeout_s
        eof_out = False
        while time.monotonic() < deadline:
            rem = max(0.05, deadline - time.monotonic())
            try:
                tag, line = self._q.get(timeout=min(0.25, rem))
            except queue.Empty:
                if self.proc.poll() is not None and eof_out:
                    break
                continue
            if tag == "out" and line is None:
                eof_out = True
                if self.proc.poll() is not None:
                    break
                continue
            if tag == "out" and line and line.startswith("READY "):
                parsed: dict[str, str] = {}
                for tok in line.split()[1:]:
                    if "=" in tok:
                        k, v = tok.split("=", 1)
                        parsed[k] = v
                return parsed
        raise RuntimeError(f"{self.name} failed before READY:\n{self.dump_logs()}")

    def send_line(self, text: str) -> None:
        if self.proc.stdin and not self.proc.stdin.closed:
            self.proc.stdin.write(text + "\n")
            self.proc.stdin.flush()

    def wait_ok(self, marker: str, timeout_s: float = 15.0) -> None:
        rc = self.proc.wait(timeout=timeout_s)
        self._t_out.join(timeout=1.0)
        self._t_err.join(timeout=1.0)
        out = "\n".join(self._out_lines)
        if rc != 0 or marker not in out:
            raise RuntimeError(f"{self.name} failed (rc={rc}):\n{self.dump_logs()}")

    def dump_logs(self) -> str:
        out_txt = "\n".join(self._out_lines)
        err_txt = "\n".join(self._err_lines)
        return f"--- {self.name} stdout ---\n{out_txt}\n--- {self.name} stderr ---\n{err_txt}"

    def close(self) -> None:
        if self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait(timeout=3.0)
        self._t_out.join(timeout=0.5)
        self._t_err.join(timeout=0.5)


def run_oneshot(cmd: list[str], name: str, marker: str, timeout_s: float = 15.0) -> str:
    proc = subprocess.run(
        cmd,
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout_s,
    )
    if proc.returncode != 0 or marker not in proc.stdout:
        raise RuntimeError(
            f"{name} failed (rc={proc.returncode}):\n"
            f"--- stdout ---\n{proc.stdout}\n--- stderr ---\n{proc.stderr}"
        )
    return proc.stdout


def derive_goose_id(seed_hex: str) -> str:
    out = run_oneshot(
        [str(GOOSE_PEER_EXE), "--mode", "pubkey", "--seed-hex", seed_hex],
        "goose_pubkey",
        "PUBKEY ",
        timeout_s=10.0,
    )
    for line in out.splitlines():
        if line.startswith("PUBKEY "):
            return line.split()[1].strip()
    raise RuntimeError(f"unexpected pubkey output: {out}")


def run_relay_flow(
    rust_exe: Path,
    goose_id: str,
    *,
    tls: bool,
    min_ver: str,
    offer_v3: bool,
    expect_auth: str,
    tag: str,
) -> None:
    msg = f"goose-to-rust-{tag}"
    reply = f"rust-to-goose-{tag}"
    with tempfile.TemporaryDirectory() as tmpdir:
        ca_path = Path(tmpdir) / "relay_ca.der"
        rust_cmd = [
            str(rust_exe),
            "--mode",
            "relay-server",
            "--tls",
            "1" if tls else "0",
            "--min-ver",
            min_ver,
            "--offer-v3",
            "1" if offer_v3 else "0",
            "--seed-hex",
            SEED_RUST_HEX,
            "--expect-peer-hex",
            goose_id,
            "--expect-msg",
            msg,
            "--reply-msg",
            reply,
            "--timeout-ms",
            "15000",
        ]
        if tls:
            rust_cmd.extend(["--cert-out", str(ca_path)])

        srv = ManagedProc(rust_cmd, f"rust_relay_{tag}")
        try:
            ready = srv.wait_ready(timeout_s=15.0)
            goose_cmd = [
                str(GOOSE_PEER_EXE),
                "--mode",
                "relay-client",
                "--seed-hex",
                SEED_GOOSE_HEX,
                "--peer-id-hex",
                ready["rust_id"],
                "--relay-url",
                ready["url"],
                "--min-ver",
                min_ver,
                "--expect-ver",
                min_ver,
                "--expect-auth",
                expect_auth,
                "--msg",
                msg,
                "--expect-reply",
                reply,
                "--timeout-ms",
                "12000",
            ]
            if tls:
                goose_cmd.extend(["--ca-der", str(ca_path)])
            run_oneshot(goose_cmd, f"goose_relay_{tag}", "GOOSE_RELAY_OK", timeout_s=15.0)
            srv.wait_ok("RUST_RELAY_OK", timeout_s=15.0)
        finally:
            srv.close()


def run_relay_downgrade_reject(rust_exe: Path, goose_id: str) -> None:
    rust_cmd = [
        str(rust_exe),
        "--mode",
        "relay-server",
        "--tls",
        "0",
        "--min-ver",
        "v2",
        "--offer-v3",
        "0",
        "--reject-wait",
        "1",
        "--timeout-ms",
        "10000",
    ]
    srv = ManagedProc(rust_cmd, "rust_relay_v2_only")
    try:
        ready = srv.wait_ready(timeout_s=15.0)
        goose_cmd = [
            str(GOOSE_PEER_EXE),
            "--mode",
            "relay-client",
            "--seed-hex",
            SEED_GOOSE_HEX,
            "--peer-id-hex",
            goose_id,
            "--relay-url",
            ready["url"],
            "--min-ver",
            "v3",
            "--expect-reject",
            "1",
            "--timeout-ms",
            "8000",
        ]
        run_oneshot(goose_cmd, "goose_relay_v3_reject", "GOOSE_RELAY_REJECT_OK", timeout_s=12.0)
        srv.send_line("STOP")
        srv.wait_ok("RUST_RELAY_REJECT_WAIT_OK", timeout_s=10.0)
    finally:
        srv.close()


def run_quic_direct_goose_to_rust(rust_exe: Path, goose_id: str) -> None:
    msg = "hello-goose-rpk-direct"
    prefix = "rust-echo:"
    rust_cmd = [
        str(rust_exe),
        "--mode",
        "iroh-node",
        "--role",
        "accept",
        "--with-relay",
        "0",
        "--seed-hex",
        SEED_RUST_HEX,
        "--peer-id-hex",
        goose_id,
        "--alpn",
        INTEROP_ALPN,
        "--msg",
        msg,
        "--reply-prefix",
        prefix,
        "--require-qad",
        "1",
        "--timeout-ms",
        "15000",
    ]
    srv = ManagedProc(rust_cmd, "rust_quic_accept")
    try:
        ready = srv.wait_ready(timeout_s=15.0)
        goose_cmd = [
            str(GOOSE_PEER_EXE),
            "--mode",
            "quic-dial",
            "--seed-hex",
            SEED_GOOSE_HEX,
            "--peer-id-hex",
            ready["id"],
            "--peer-ip",
            "127.0.0.1",
            "--peer-port",
            ready["udp_port"],
            "--alpn",
            INTEROP_ALPN,
            "--msg",
            msg,
            "--expect-reply",
            f"{prefix}{msg}",
            "--require-qad",
            "1",
            "--timeout-ms",
            "12000",
        ]
        run_oneshot(goose_cmd, "goose_quic_dial", "GOOSE_DIAL_OK", timeout_s=15.0)
        srv.wait_ok("RUST_NODE_OK", timeout_s=15.0)
    finally:
        srv.close()


def run_quic_direct_rust_to_goose(rust_exe: Path, goose_id: str) -> None:
    # Derive Rust public id using a quick pubkey? Actually pass expected Rust peer id via --seed-hex.
    # Wait: compute rust_id or pass goose_peer --mode pubkey on SEED_RUST_HEX (cross-checks Ed25519 too!).
    rust_id = derive_goose_id(SEED_RUST_HEX)
    msg = "hello-rust-rpk-direct"
    prefix = "goose-echo:"
    goose_cmd = [
        str(GOOSE_PEER_EXE),
        "--mode",
        "quic-accept",
        "--seed-hex",
        SEED_GOOSE_HEX,
        "--peer-id-hex",
        rust_id,
        "--alpn",
        INTEROP_ALPN,
        "--reply-prefix",
        prefix,
        "--require-qad",
        "1",
        "--timeout-ms",
        "15000",
    ]
    srv = ManagedProc(goose_cmd, "goose_quic_accept")
    try:
        ready = srv.wait_ready(timeout_s=15.0)
        assert ready["id"] == goose_id
        rust_cmd = [
            str(rust_exe),
            "--mode",
            "iroh-node",
            "--role",
            "dial",
            "--with-relay",
            "0",
            "--seed-hex",
            SEED_RUST_HEX,
            "--peer-id-hex",
            ready["id"],
            "--peer-ip",
            "127.0.0.1",
            "--peer-port",
            ready["udp_port"],
            "--alpn",
            INTEROP_ALPN,
            "--msg",
            msg,
            "--expect-reply",
            f"{prefix}{msg}",
            "--require-qad",
            "1",
            "--timeout-ms",
            "12000",
        ]
        run_oneshot(rust_cmd, "rust_quic_dial", "RUST_NODE_OK", timeout_s=15.0)
        srv.wait_ok("GOOSE_ACCEPT_OK", timeout_s=15.0)
    finally:
        srv.close()


def run_pkarr_rust_publish_goose_dial(rust_exe: Path, goose_id: str) -> None:
    msg = "hello-pkarr-relay-from-goose"
    prefix = "rust-relay-echo:"
    with tempfile.TemporaryDirectory() as tmpdir:
        ca_path = Path(tmpdir) / "relay_ca.der"
        rust_cmd = [
            str(rust_exe),
            "--mode",
            "iroh-node",
            "--role",
            "accept",
            "--with-relay",
            "1",
            "--with-pkarr",
            "1",
            "--pkarr-mode",
            "publish",
            "--cert-out",
            str(ca_path),
            "--seed-hex",
            SEED_RUST_HEX,
            "--peer-id-hex",
            goose_id,
            "--alpn",
            INTEROP_ALPN,
            "--msg",
            msg,
            "--reply-prefix",
            prefix,
            "--require-qad",
            "0",
            "--timeout-ms",
            "18000",
        ]
        srv = ManagedProc(rust_cmd, "rust_pkarr_accept")
        try:
            ready = srv.wait_ready(timeout_s=18.0)
            goose_cmd = [
                str(GOOSE_PEER_EXE),
                "--mode",
                "pkarr-dial",
                "--seed-hex",
                SEED_GOOSE_HEX,
                "--peer-id-hex",
                ready["id"],
                "--relay-url",
                ready["relay_url"],
                "--pkarr-url",
                ready["pkarr_url"],
                "--ca-der",
                str(ca_path),
                "--alpn",
                INTEROP_ALPN,
                "--msg",
                msg,
                "--expect-reply",
                f"{prefix}{msg}",
                "--require-qad",
                "0",
                "--timeout-ms",
                "15000",
            ]
            run_oneshot(goose_cmd, "goose_pkarr_dial", "GOOSE_DIAL_OK", timeout_s=18.0)
            srv.wait_ok("RUST_NODE_OK", timeout_s=15.0)
        finally:
            srv.close()


def run_pkarr_goose_publish_rust_dial(rust_exe: Path, goose_id: str) -> None:
    msg = "hello-pkarr-relay-from-rust"
    prefix = "goose-relay-echo:"
    rust_id = derive_goose_id(SEED_RUST_HEX)
    with tempfile.TemporaryDirectory() as tmpdir:
        ca_path = Path(tmpdir) / "relay_ca.der"
        rust_cmd = [
            str(rust_exe),
            "--mode",
            "iroh-node",
            "--role",
            "dial",
            "--with-relay",
            "1",
            "--with-pkarr",
            "1",
            "--pkarr-mode",
            "resolve",
            "--cert-out",
            str(ca_path),
            "--seed-hex",
            SEED_RUST_HEX,
            "--peer-id-hex",
            goose_id,
            "--alpn",
            INTEROP_ALPN,
            "--msg",
            msg,
            "--expect-reply",
            f"{prefix}{msg}",
            "--require-qad",
            "0",
            "--timeout-ms",
            "18000",
        ]
        rust_dialer = ManagedProc(rust_cmd, "rust_pkarr_dial")
        goose_accepter: ManagedProc | None = None
        try:
            ready_r = rust_dialer.wait_ready(timeout_s=18.0)
            goose_cmd = [
                str(GOOSE_PEER_EXE),
                "--mode",
                "pkarr-accept",
                "--seed-hex",
                SEED_GOOSE_HEX,
                "--peer-id-hex",
                rust_id,
                "--relay-url",
                ready_r["relay_url"],
                "--pkarr-url",
                ready_r["pkarr_url"],
                "--ca-der",
                str(ca_path),
                "--alpn",
                INTEROP_ALPN,
                "--reply-prefix",
                prefix,
                "--require-qad",
                "0",
                "--timeout-ms",
                "16000",
            ]
            goose_accepter = ManagedProc(goose_cmd, "goose_pkarr_accept")
            ready_g = goose_accepter.wait_ready(timeout_s=15.0)
            assert ready_g["id"] == goose_id
            rust_dialer.send_line("GO")
            rust_dialer.wait_ok("RUST_NODE_OK", timeout_s=18.0)
            goose_accepter.wait_ok("GOOSE_ACCEPT_OK", timeout_s=15.0)
        finally:
            if goose_accepter is not None:
                goose_accepter.close()
            rust_dialer.close()


def main() -> int:
    parser = argparse.ArgumentParser(description="Run goose-iroh <-> Rust vendor/iroh interop suite")
    parser.add_argument("--offline", action="store_true", help="Pass --offline to cargo build")
    parser.add_argument("--skip-build", action="store_true", help="Reuse prebuilt binaries")
    parser.add_argument("--only", default="", help="Substring filter for test cases")
    args = parser.parse_args()

    if args.skip_build:
        rust_exe = RUST_TARGET_DIR / "debug" / ("rust_peer.exe" if os.name == "nt" else "rust_peer")
        if not rust_exe.is_file() or not GOOSE_PEER_EXE.is_file():
            raise RuntimeError("--skip-build set but binaries are missing")
    else:
        rust_exe = build_peers(find_cargo(), find_goose(), args.offline)

    goose_id = derive_goose_id(SEED_GOOSE_HEX)

    cases: list[tuple[str, object]] = [
        (
            "relay_v3_wss_ekm",
            lambda: run_relay_flow(
                rust_exe,
                goose_id,
                tls=True,
                min_ver="v3",
                offer_v3=True,
                expect_auth="ekm",
                tag="v3-wss-ekm",
            ),
        ),
        (
            "relay_v3_ws_blake3",
            lambda: run_relay_flow(
                rust_exe,
                goose_id,
                tls=False,
                min_ver="v3",
                offer_v3=True,
                expect_auth="challenge",
                tag="v3-ws-blake3",
            ),
        ),
        (
            "relay_v2_ws_blake3",
            lambda: run_relay_flow(
                rust_exe,
                goose_id,
                tls=False,
                min_ver="v2",
                offer_v3=False,
                expect_auth="challenge",
                tag="v2-ws-blake3",
            ),
        ),
        (
            "relay_v3_downgrade_reject",
            lambda: run_relay_downgrade_reject(rust_exe, goose_id),
        ),
        (
            "quic_direct_goose_to_rust_rpk_qad",
            lambda: run_quic_direct_goose_to_rust(rust_exe, goose_id),
        ),
        (
            "quic_direct_rust_to_goose_rpk_qad",
            lambda: run_quic_direct_rust_to_goose(rust_exe, goose_id),
        ),
        (
            "pkarr_rust_publish_goose_dial_via_relay",
            lambda: run_pkarr_rust_publish_goose_dial(rust_exe, goose_id),
        ),
        (
            "pkarr_goose_publish_rust_dial_via_relay",
            lambda: run_pkarr_goose_publish_rust_dial(rust_exe, goose_id),
        ),
    ]

    selected = [(n, fn) for (n, fn) in cases if not args.only or args.only in n]
    if not selected:
        raise RuntimeError(f"no interop cases matched --only {args.only!r}")

    for name, fn in selected:
        t0 = time.perf_counter()
        fn()  # type: ignore[operator]
        dt_ms = int((time.perf_counter() - t0) * 1000)
        print(f"[PASS] {name} ({dt_ms}ms)", flush=True)

    print(f"ALL_RUST_INTEROP_OK ({len(selected)}/{len(selected)} passed)", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())

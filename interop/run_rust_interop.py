#!/usr/bin/env python3

# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Lemon4ksan

"""interop/run_rust_interop.py.

Reproducible cross-implementation wire-compatibility harness between `goose-iroh`
and upstream Rust `vendor/iroh` (`iroh-relay`, `iroh-base`, `iroh-dns`, `iroh`)
plus `blake3` Bao streaming.

Documented Upstream Protocol Deltas (no fake passes):
- `iroh_dnsd` DoH: `apps/iroh_dnsd.goose` serves RFC 8484 DoH over plain HTTP
  (`/dns-query`), whereas `iroh_dns::dns::NameserverConfig::https` requires TLS.
  Rust UDP DNS is verified directly via `iroh_dns::dns::DnsResolver`, and HTTP
  DoH POST/GET is verified via `simple_dns` wire packets + `EndpointInfo`.
- `blobs` Bao streaming: `vendor/iroh` does not include `n0-computer/iroh-blobs`
  (which uses `postcard` `Request` + `RangeSpecSeq` + `bao-tree` 16 KiB chunk
  groups). `goose-iroh` (`blobs/bao_stream.goose`) implements standard 1 KiB
  (`BAO_CHUNK_LEN=1024`) BLAKE3 Bao pre-order streams with a 34-byte
  `BlobGetRequest` + 1-byte status over `/iroh-bytes/4`. Rust interop verifies
  live QUIC `/iroh-bytes/4` Bao trees directly via `iroh` + `blake3::hazmat`.
"""

from __future__ import annotations

import argparse
import os
import queue
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RUST_MANIFEST = ROOT / "interop" / "rust_peer" / "Cargo.toml"
RUST_TARGET_DIR = ROOT / "interop" / "rust_peer" / "target"
GOOSE_PEER_SRC = ROOT / "interop" / "goose_peer.goose"
GOOSE_PEER_EXE = ROOT / "build" / "goose_peer.exe"
RELAYD_SRC = ROOT / "apps" / "iroh_relayd.goose"
RELAYD_EXE = ROOT / "build" / "iroh_relayd.exe"
DNSD_SRC = ROOT / "apps" / "iroh_dnsd.goose"
DNSD_EXE = ROOT / "build" / "iroh_dnsd.exe"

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
    for label, src, exe in (
        ("goose_peer", GOOSE_PEER_SRC, GOOSE_PEER_EXE),
        ("iroh_relayd", RELAYD_SRC, RELAYD_EXE),
        ("iroh_dnsd", DNSD_SRC, DNSD_EXE),
    ):
        goose_cmd = [goose_bin, "build", "--offline", "-O2", "-o", str(exe), str(src)]
        run_build_step(goose_cmd, label, env=goose_env, timeout_s=300.0)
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

    def wait_kv_lines(self, required_keys: tuple[str, ...], timeout_s: float = 15.0) -> dict[str, str]:
        deadline = time.monotonic() + timeout_s
        eof_out = False
        parsed: dict[str, str] = {}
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
            if tag == "out" and line and ":" in line:
                k, v = line.split(":", 1)
                if k in required_keys:
                    parsed[k] = v.strip()
                    if all(rk in parsed for rk in required_keys):
                        return parsed
        raise RuntimeError(f"{self.name} missing banner keys {required_keys}:\n{self.dump_logs()}")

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


def generate_test_tls_files(tmpdir: Path) -> tuple[Path, Path, Path]:
    cert_pem = tmpdir / "cert.pem"
    key_pem = tmpdir / "key.pem"
    ca_der = tmpdir / "ca.der"
    run_oneshot(
        [
            str(GOOSE_PEER_EXE),
            "--mode",
            "write-test-pem",
            "--cert-out",
            str(cert_pem),
            "--key-out",
            str(key_pem),
            "--ca-der",
            str(ca_der),
        ],
        "goose_write_test_pem",
        "GOOSE_PEM_OK",
        timeout_s=10.0,
    )
    return cert_pem, key_pem, ca_der


def run_relayd_tls_ekm_v3(rust_exe: Path, goose_id: str) -> None:
    msg = "goose-to-rust-relayd-v3"
    reply = "rust-to-goose-relayd-v3"
    with tempfile.TemporaryDirectory() as tmp:
        tmpdir = Path(tmp)
        cert_pem, key_pem, ca_der = generate_test_tls_files(tmpdir)
        pkarr_dir = tmpdir / "pkarr"
        pkarr_dir.mkdir(parents=True, exist_ok=True)
        relayd = ManagedProc(
            [
                str(RELAYD_EXE),
                "--port",
                "0",
                "--tls-cert",
                str(cert_pem),
                "--tls-key",
                str(key_pem),
                "--min-version",
                "v3",
                "--pkarr-dir",
                str(pkarr_dir),
                "--idle-ms",
                "12000",
            ],
            "iroh_relayd_tls",
        )
        rust_cli: ManagedProc | None = None
        try:
            ready = relayd.wait_kv_lines(("READY_PORT", "READY_URL"), timeout_s=15.0)
            rust_cli = ManagedProc(
                [
                    str(rust_exe),
                    "--mode",
                    "relay-client",
                    "--seed-hex",
                    SEED_RUST_HEX,
                    "--peer-id-hex",
                    goose_id,
                    "--relay-url",
                    ready["READY_URL"],
                    "--min-ver",
                    "v3",
                    "--msg",
                    msg,
                    "--reply-msg",
                    reply,
                    "--timeout-ms",
                    "15000",
                ],
                "rust_relay_client",
            )
            ready_r = rust_cli.wait_ready(timeout_s=15.0)
            run_oneshot(
                [
                    str(GOOSE_PEER_EXE),
                    "--mode",
                    "relay-client",
                    "--seed-hex",
                    SEED_GOOSE_HEX,
                    "--peer-id-hex",
                    ready_r["rust_id"],
                    "--relay-url",
                    ready["READY_URL"],
                    "--ca-der",
                    str(ca_der),
                    "--min-ver",
                    "v3",
                    "--expect-ver",
                    "v3",
                    "--expect-auth",
                    "ekm",
                    "--msg",
                    msg,
                    "--expect-reply",
                    reply,
                    "--timeout-ms",
                    "12000",
                ],
                "goose_relayd_client",
                "GOOSE_RELAY_OK",
                timeout_s=15.0,
            )
            rust_cli.wait_ok("RUST_RELAY_CLIENT_OK", timeout_s=15.0)

            ctx = ssl.create_default_context(cafile=str(cert_pem))
            with urllib.request.urlopen(
                f"https://127.0.0.1:{ready['READY_PORT']}/metrics", context=ctx, timeout=5.0
            ) as resp:
                metrics = resp.read().decode("utf-8", errors="replace")
            if (
                "iroh_relay_sessions_accepted_total 2\n" not in metrics
                or "iroh_relay_auth_failures_total 0\n" not in metrics
                or "iroh_relay_datagrams_forwarded_total 2\n" not in metrics
            ):
                raise RuntimeError(f"unexpected relayd metrics:\n{metrics}")
        finally:
            if rust_cli is not None:
                rust_cli.close()
            relayd.close()


def run_relayd_tls_v3_downgrade_reject() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        cert_pem, key_pem, _ = generate_test_tls_files(Path(tmp))
        relayd = ManagedProc(
            [
                str(RELAYD_EXE),
                "--port",
                "0",
                "--tls-cert",
                str(cert_pem),
                "--tls-key",
                str(key_pem),
                "--min-version",
                "v3",
                "--max-requests",
                "2",
                "--idle-ms",
                "8000",
            ],
            "iroh_relayd_v3_reject",
        )
        try:
            ready = relayd.wait_kv_lines(("READY_PORT", "READY_URL"), timeout_s=15.0)
            ctx = ssl.create_default_context(cafile=str(cert_pem))
            with (
                socket.create_connection(("127.0.0.1", int(ready["READY_PORT"])), timeout=5.0) as s,
                ctx.wrap_socket(s, server_hostname="127.0.0.1") as tls_sock,
            ):
                    req = (
                        "GET /relay HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                        "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                        "Sec-WebSocket-Version: 13\r\n"
                        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                        "Sec-WebSocket-Protocol: iroh-relay-v2\r\n\r\n"
                    ).encode("ascii")
                    tls_sock.sendall(req)
                    resp = tls_sock.recv(1024).decode("utf-8", errors="replace")
            if not resp.startswith("HTTP/1.1 426 "):
                raise RuntimeError(f"expected HTTP 426 downgrade rejection, got: {resp!r}")
        finally:
            relayd.close()


def run_dnsd_udp_doh_pkarr_rust_interop(rust_exe: Path, goose_id: str) -> None:
    relay_hint = "https://relay.iroh.example/"
    origin = "dns.iroh.local"
    with tempfile.TemporaryDirectory() as tmp:
        dnsd = ManagedProc(
            [
                str(DNSD_EXE),
                "serve",
                "--http-bind",
                "127.0.0.1:0",
                "--dns-bind",
                "127.0.0.1:0",
                "--origin",
                origin,
                "--state-dir",
                tmp,
                "--idle-timeout-ms",
                "15000",
            ],
            "iroh_dnsd",
        )
        rust_chk: ManagedProc | None = None
        try:
            ready = dnsd.wait_kv_lines(
                ("READY_HTTP_PORT", "READY_DNS_PORT", "READY_RELOADED"), timeout_s=15.0
            )
            hp = ready["READY_HTTP_PORT"]
            dp = ready["READY_DNS_PORT"]
            pkarr_url = f"http://127.0.0.1:{hp}/pkarr"
            doh_url = f"http://127.0.0.1:{hp}/dns-query"
            rust_chk = ManagedProc(
                [
                    str(rust_exe),
                    "--mode",
                    "dns-check",
                    "--pkarr-url",
                    pkarr_url,
                    "--doh-url",
                    doh_url,
                    "--dns-addr",
                    f"127.0.0.1:{dp}",
                    "--origin",
                    origin,
                    "--seed-hex",
                    SEED_RUST_HEX,
                    "--peer-id-hex",
                    goose_id,
                    "--relay-url",
                    relay_hint,
                    "--timeout-ms",
                    "15000",
                ],
                "rust_dns_check",
            )
            ready_r = rust_chk.wait_ready(timeout_s=15.0)
            run_oneshot(
                [
                    str(GOOSE_PEER_EXE),
                    "--mode",
                    "dns-interop",
                    "--seed-hex",
                    SEED_GOOSE_HEX,
                    "--peer-id-hex",
                    ready_r["rust_id"],
                    "--pkarr-url",
                    pkarr_url,
                    "--doh-url",
                    doh_url,
                    "--dns-port",
                    dp,
                    "--origin",
                    origin,
                    "--relay-url",
                    relay_hint,
                    "--timeout-ms",
                    "12000",
                ],
                "goose_dnsd_interop",
                "GOOSE_DNS_OK",
                timeout_s=15.0,
            )
            rust_chk.send_line("GO")
            rust_chk.wait_ok("RUST_DNS_CHECK_OK", timeout_s=15.0)
        finally:
            if rust_chk is not None:
                rust_chk.close()
            dnsd.close()


def run_dns_rust_server_goose_udp_doh_pkarr(rust_exe: Path, goose_id: str) -> None:
    relay_hint = "https://relay.iroh.example/"
    origin = "dns.iroh.local"
    srv = ManagedProc(
        [str(rust_exe), "--mode", "dns-server", "--origin", origin, "--timeout-ms", "15000"],
        "rust_dns_server",
    )
    try:
        ready = srv.wait_ready(timeout_s=15.0)
        run_oneshot(
            [
                str(GOOSE_PEER_EXE),
                "--mode",
                "dns-interop",
                "--seed-hex",
                SEED_GOOSE_HEX,
                "--peer-id-hex",
                goose_id,
                "--pkarr-url",
                ready["pkarr_url"],
                "--doh-url",
                ready["doh_url"],
                "--dns-port",
                ready["udp_port"],
                "--origin",
                origin,
                "--relay-url",
                relay_hint,
                "--timeout-ms",
                "12000",
            ],
            "goose_against_rust_dns",
            "GOOSE_DNS_OK",
            timeout_s=15.0,
        )
        srv.send_line("STOP")
        srv.wait_ok("RUST_DNS_SERVER_OK", timeout_s=12.0)
    finally:
        srv.close()


def run_blobs_bao_goose_to_rust(
    rust_exe: Path,
    *,
    blob_mode: str = "single",
    blob_len: int = 40960,
) -> None:
    srv = ManagedProc(
        [
            str(GOOSE_PEER_EXE),
            "--mode",
            "blobs-server",
            "--seed-hex",
            SEED_GOOSE_HEX,
            "--blob-len",
            str(blob_len),
            "--blob-seed",
            "7",
            "--blob-mode",
            blob_mode,
            "--timeout-ms",
            "15000",
        ],
        f"goose_blobs_server_{blob_mode}",
    )
    try:
        ready = srv.wait_ready(timeout_s=15.0)
        cli_cmd = [
            str(rust_exe),
            "--mode",
            "blobs-client",
            "--seed-hex",
            SEED_RUST_HEX,
            "--peer-id-hex",
            ready["id"],
            "--peer-port",
            ready["udp_port"],
            "--blob-hash-hex",
            ready["hash"],
            "--blob-len",
            str(blob_len),
            "--blob-seed",
            "7",
            "--blob-mode",
            blob_mode,
            "--timeout-ms",
            "12000",
        ]
        if blob_mode == "get-many":
            cli_cmd.extend(["--blob-hash2-hex", ready["hash2"]])
        run_oneshot(
            cli_cmd,
            f"rust_blobs_client_{blob_mode}",
            "RUST_BLOBS_CLIENT_OK",
            timeout_s=15.0,
        )
        srv.wait_ok("GOOSE_BLOBS_SERVER_OK", timeout_s=15.0)
    finally:
        srv.close()


def run_blobs_bao_rust_to_goose(
    rust_exe: Path,
    goose_id: str,
    *,
    tamper: bool = False,
    blob_mode: str = "single",
    blob_len: int = 40960,
) -> None:
    tag = "tamper" if tamper else blob_mode
    srv = ManagedProc(
        [
            str(rust_exe),
            "--mode",
            "blobs-server",
            "--seed-hex",
            SEED_RUST_HEX,
            "--peer-id-hex",
            goose_id,
            "--blob-len",
            str(blob_len),
            "--blob-seed",
            "9",
            "--blob-mode",
            blob_mode,
            "--tamper-bao",
            "1" if tamper else "0",
            "--timeout-ms",
            "15000",
        ],
        f"rust_blobs_server_{tag}",
    )
    try:
        ready = srv.wait_ready(timeout_s=15.0)
        marker = "GOOSE_BLOBS_REJECT_OK" if tamper else "GOOSE_BLOBS_CLIENT_OK"
        cli_cmd = [
            str(GOOSE_PEER_EXE),
            "--mode",
            "blobs-client",
            "--seed-hex",
            SEED_GOOSE_HEX,
            "--peer-id-hex",
            ready["id"],
            "--peer-ip",
            "127.0.0.1",
            "--peer-port",
            ready["udp_port"],
            "--blob-hash-hex",
            ready["hash"],
            "--blob-len",
            str(blob_len),
            "--blob-seed",
            "9",
            "--blob-mode",
            blob_mode,
            "--expect-reject",
            "1" if tamper else "0",
            "--timeout-ms",
            "12000",
        ]
        if blob_mode == "get-many":
            cli_cmd.extend(["--blob-hash2-hex", ready["hash2"]])
        run_oneshot(
            cli_cmd,
            f"goose_blobs_client_{tag}",
            marker,
            timeout_s=15.0,
        )
        srv.wait_ok("RUST_BLOBS_SERVER_OK", timeout_s=15.0)
    finally:
        srv.close()


def run_blobs_range_both(rust_exe: Path, goose_id: str) -> None:
    run_blobs_bao_goose_to_rust(rust_exe, blob_mode="range", blob_len=40960)
    run_blobs_bao_rust_to_goose(rust_exe, goose_id, blob_mode="range", blob_len=40960)


def run_blobs_get_many_both(rust_exe: Path, goose_id: str) -> None:
    run_blobs_bao_goose_to_rust(rust_exe, blob_mode="get-many", blob_len=40960)
    run_blobs_bao_rust_to_goose(rust_exe, goose_id, blob_mode="get-many", blob_len=40960)


IRPC_INTEROP_ALPN = "iroh-irpc-interop/1"


def run_irpc_goose_to_rust(
    rust_exe: Path,
    skip_bad: bool = False,
    irpc_mode: str = "",
) -> None:
    tag = irpc_mode if irpc_mode else ("skip_bad" if skip_bad else "full")
    srv_cmd = [
        str(rust_exe),
        "--mode",
        "irpc-server",
        "--seed-hex",
        SEED_RUST_HEX,
        "--alpn",
        IRPC_INTEROP_ALPN,
        "--skip-bad",
        "1" if skip_bad else "0",
        "--timeout-ms",
        "20000",
    ]
    cli_cmd = [
        str(GOOSE_PEER_EXE),
        "--mode",
        "irpc-client",
        "--seed-hex",
        SEED_GOOSE_HEX,
        "--peer-id-hex",
        "",
        "--peer-ip",
        "127.0.0.1",
        "--peer-port",
        "",
        "--alpn",
        IRPC_INTEROP_ALPN,
        "--skip-bad",
        "1" if skip_bad else "0",
        "--timeout-ms",
        "18000",
    ]
    if irpc_mode:
        srv_cmd.extend(["--irpc-mode", irpc_mode])
        cli_cmd.extend(["--irpc-mode", irpc_mode])

    srv = ManagedProc(srv_cmd, f"rust_irpc_server_{tag}")
    try:
        ready = srv.wait_ready(timeout_s=15.0)
        cli_cmd[cli_cmd.index("--peer-id-hex") + 1] = ready["id"]
        cli_cmd[cli_cmd.index("--peer-port") + 1] = ready["udp_port"]
        run_oneshot(
            cli_cmd,
            f"goose_irpc_client_{tag}",
            "GOOSE_IRPC_CLIENT_OK",
            timeout_s=20.0,
        )
        srv.wait_ok("RUST_IRPC_SERVER_OK", timeout_s=20.0)
    finally:
        srv.close()


def run_irpc_rust_to_goose(
    rust_exe: Path,
    skip_bad: bool = False,
    irpc_mode: str = "",
) -> None:
    tag = irpc_mode if irpc_mode else ("skip_bad" if skip_bad else "full")
    srv_cmd = [
        str(GOOSE_PEER_EXE),
        "--mode",
        "irpc-server",
        "--seed-hex",
        SEED_GOOSE_HEX,
        "--alpn",
        IRPC_INTEROP_ALPN,
        "--skip-bad",
        "1" if skip_bad else "0",
        "--timeout-ms",
        "20000",
    ]
    cli_cmd = [
        str(rust_exe),
        "--mode",
        "irpc-client",
        "--seed-hex",
        SEED_RUST_HEX,
        "--peer-id-hex",
        "",
        "--peer-port",
        "",
        "--alpn",
        IRPC_INTEROP_ALPN,
        "--skip-bad",
        "1" if skip_bad else "0",
        "--timeout-ms",
        "18000",
    ]
    if irpc_mode:
        srv_cmd.extend(["--irpc-mode", irpc_mode])
        cli_cmd.extend(["--irpc-mode", irpc_mode])

    srv = ManagedProc(srv_cmd, f"goose_irpc_server_{tag}")
    try:
        ready = srv.wait_ready(timeout_s=15.0)
        cli_cmd[cli_cmd.index("--peer-id-hex") + 1] = ready["id"]
        cli_cmd[cli_cmd.index("--peer-port") + 1] = ready["udp_port"]
        run_oneshot(
            cli_cmd,
            f"rust_irpc_client_{tag}",
            "RUST_IRPC_CLIENT_OK",
            timeout_s=20.0,
        )
        srv.wait_ok("GOOSE_IRPC_SERVER_OK", timeout_s=20.0)
    finally:
        srv.close()


def run_irpc_skip_bad_both(rust_exe: Path) -> None:
    run_irpc_goose_to_rust(rust_exe, skip_bad=True)
    run_irpc_rust_to_goose(rust_exe, skip_bad=True)


def run_irpc_large_both(rust_exe: Path) -> None:
    run_irpc_goose_to_rust(rust_exe, irpc_mode="large")
    run_irpc_rust_to_goose(rust_exe, irpc_mode="large")


def run_irpc_span_both(rust_exe: Path) -> None:
    run_irpc_goose_to_rust(rust_exe, irpc_mode="span")
    run_irpc_rust_to_goose(rust_exe, irpc_mode="span")


def run_irpc_lazy_goose_to_rust(rust_exe: Path) -> None:
    run_irpc_goose_to_rust(rust_exe, irpc_mode="lazy")


def _run_dgram_or_mp_pair(
    srv_exe: Path,
    cli_exe: Path,
    srv_mode: str,
    cli_mode: str,
    srv_seed: str,
    cli_seed: str,
    srv_ok: str,
    cli_ok: str,
    include_peer_ip: bool,
    tag: str,
) -> None:
    srv = ManagedProc(
        [
            str(srv_exe),
            "--mode",
            srv_mode,
            "--seed-hex",
            srv_seed,
            "--alpn",
            INTEROP_ALPN,
            "--timeout-ms",
            "15000",
        ],
        f"{tag}_srv",
    )
    try:
        ready = srv.wait_ready(timeout_s=15.0)
        cli_cmd = [
            str(cli_exe),
            "--mode",
            cli_mode,
            "--seed-hex",
            cli_seed,
            "--peer-id-hex",
            ready["id"],
            "--peer-port",
            ready["udp_port"],
            "--alpn",
            INTEROP_ALPN,
            "--timeout-ms",
            "12000",
        ]
        if include_peer_ip:
            cli_cmd.extend(["--peer-ip", "127.0.0.1"])
        run_oneshot(cli_cmd, f"{tag}_cli", cli_ok, timeout_s=15.0)
        srv.wait_ok(srv_ok, timeout_s=15.0)
    finally:
        srv.close()


def run_quic_datagram_both(rust_exe: Path) -> None:
    _run_dgram_or_mp_pair(
        rust_exe,
        GOOSE_PEER_EXE,
        "dgram-server",
        "dgram-client",
        SEED_RUST_HEX,
        SEED_GOOSE_HEX,
        "RUST_DGRAM_SERVER_OK",
        "GOOSE_DGRAM_CLIENT_OK",
        include_peer_ip=True,
        tag="dgram_g2r",
    )
    _run_dgram_or_mp_pair(
        GOOSE_PEER_EXE,
        rust_exe,
        "dgram-server",
        "dgram-client",
        SEED_GOOSE_HEX,
        SEED_RUST_HEX,
        "GOOSE_DGRAM_SERVER_OK",
        "RUST_DGRAM_CLIENT_OK",
        include_peer_ip=False,
        tag="dgram_r2g",
    )


def run_quic_multipath_both(rust_exe: Path) -> None:
    _run_dgram_or_mp_pair(
        rust_exe,
        GOOSE_PEER_EXE,
        "mp-server",
        "mp-client",
        SEED_RUST_HEX,
        SEED_GOOSE_HEX,
        "RUST_MP_SERVER_OK",
        "GOOSE_MP_CLIENT_OK",
        include_peer_ip=True,
        tag="mp_g2r",
    )
    _run_dgram_or_mp_pair(
        GOOSE_PEER_EXE,
        rust_exe,
        "mp-server",
        "mp-client",
        SEED_GOOSE_HEX,
        SEED_RUST_HEX,
        "GOOSE_MP_SERVER_OK",
        "RUST_MP_CLIENT_OK",
        include_peer_ip=False,
        tag="mp_r2g",
    )


def run_mdns_interop_both(rust_exe: Path, goose_id: str) -> None:
    rust_id = derive_goose_id(SEED_RUST_HEX)
    ver_srv = ManagedProc(
        [
            str(rust_exe),
            "--mode",
            "mdns-verify-goose",
            "--peer-id-hex",
            goose_id,
            "--quic-port",
            "4455",
            "--timeout-ms",
            "12000",
        ],
        "rust_mdns_verify",
    )
    try:
        ready = ver_srv.wait_ready(timeout_s=10.0)
        run_oneshot(
            [
                str(GOOSE_PEER_EXE),
                "--mode",
                "mdns-announce",
                "--seed-hex",
                SEED_GOOSE_HEX,
                "--peer-port",
                ready["udp_port"],
                "--quic-port",
                "4455",
                "--timeout-ms",
                "10000",
            ],
            "goose_mdns_announce",
            "GOOSE_MDNS_ANNOUNCE_OK",
            timeout_s=12.0,
        )
        ver_srv.wait_ok("RUST_MDNS_VERIFY_OK", timeout_s=12.0)
    finally:
        ver_srv.close()

    disc_srv = ManagedProc(
        [
            str(GOOSE_PEER_EXE),
            "--mode",
            "mdns-discover",
            "--seed-hex",
            SEED_GOOSE_HEX,
            "--peer-id-hex",
            rust_id,
            "--quic-port",
            "4466",
            "--timeout-ms",
            "12000",
        ],
        "goose_mdns_discover",
    )
    try:
        ready2 = disc_srv.wait_ready(timeout_s=10.0)
        run_oneshot(
            [
                str(rust_exe),
                "--mode",
                "mdns-announce",
                "--seed-hex",
                SEED_RUST_HEX,
                "--peer-port",
                ready2["udp_port"],
                "--quic-port",
                "4466",
            ],
            "rust_mdns_announce",
            "RUST_MDNS_ANNOUNCE_OK",
            timeout_s=12.0,
        )
        disc_srv.wait_ok("GOOSE_MDNS_DISCOVER_OK", timeout_s=12.0)
    finally:
        disc_srv.close()


GOSSIP_TOPIC_HEX = "5a" * 32


def run_gossip_goose_joins_rust(rust_exe: Path) -> None:
    srv = ManagedProc(
        [
            str(rust_exe),
            "--mode",
            "gossip-bootstrap",
            "--seed-hex",
            SEED_RUST_HEX,
            "--topic-hex",
            GOSSIP_TOPIC_HEX,
            "--msg",
            "swarm:from-goose",
            "--reply-msg",
            "swarm:from-rust",
            "--timeout-ms",
            "15000",
        ],
        "rust_gossip_bootstrap",
    )
    try:
        ready = srv.wait_ready(timeout_s=12.0)
        run_oneshot(
            [
                str(GOOSE_PEER_EXE),
                "--mode",
                "gossip-join",
                "--seed-hex",
                SEED_GOOSE_HEX,
                "--topic-hex",
                GOSSIP_TOPIC_HEX,
                "--peer-id-hex",
                ready["id"],
                "--peer-port",
                ready["udp_port"],
                "--msg",
                "swarm:from-goose",
                "--expect-reply",
                "swarm:from-rust",
                "--timeout-ms",
                "15000",
            ],
            "goose_gossip_join",
            "GOOSE_GOSSIP_JOIN_OK",
            timeout_s=18.0,
        )
        srv.wait_ok("RUST_GOSSIP_BOOTSTRAP_OK", timeout_s=15.0)
    finally:
        srv.close()


def run_gossip_rust_joins_goose(rust_exe: Path) -> None:
    srv = ManagedProc(
        [
            str(GOOSE_PEER_EXE),
            "--mode",
            "gossip-bootstrap",
            "--seed-hex",
            SEED_GOOSE_HEX,
            "--topic-hex",
            GOSSIP_TOPIC_HEX,
            "--msg",
            "swarm:from-rust",
            "--reply-msg",
            "swarm:from-goose",
            "--timeout-ms",
            "15000",
        ],
        "goose_gossip_bootstrap",
    )
    try:
        ready = srv.wait_ready(timeout_s=12.0)
        run_oneshot(
            [
                str(rust_exe),
                "--mode",
                "gossip-join",
                "--seed-hex",
                SEED_RUST_HEX,
                "--topic-hex",
                GOSSIP_TOPIC_HEX,
                "--peer-id-hex",
                ready["id"],
                "--peer-port",
                ready["udp_port"],
                "--msg",
                "swarm:from-rust",
                "--expect-reply",
                "swarm:from-goose",
                "--timeout-ms",
                "15000",
            ],
            "rust_gossip_join",
            "RUST_GOSSIP_JOIN_OK",
            timeout_s=18.0,
        )
        srv.wait_ok("GOOSE_GOSSIP_BOOTSTRAP_OK", timeout_s=15.0)
    finally:
        srv.close()


def run_gossip_3node_hybrid_mesh(rust_exe: Path) -> None:
    seed_a = "61" * 32
    seed_b = "62" * 32
    seed_c = "63" * 32
    hub = ManagedProc(
        [
            str(GOOSE_PEER_EXE),
            "--mode",
            "gossip-mesh-hub",
            "--seed-hex",
            seed_b,
            "--topic-hex",
            GOSSIP_TOPIC_HEX,
            "--msg",
            "from-rust-a",
            "--expect-reply",
            "from-rust-c",
            "--reply-msg",
            "from-goose-b",
            "--timeout-ms",
            "15000",
        ],
        "goose_gossip_mesh_hub",
    )
    try:
        ready = hub.wait_ready(timeout_s=12.0)
        peer_a = ManagedProc(
            [
                str(rust_exe),
                "--mode",
                "gossip-mesh-peer",
                "--seed-hex",
                seed_a,
                "--topic-hex",
                GOSSIP_TOPIC_HEX,
                "--peer-id-hex",
                ready["id"],
                "--peer-port",
                ready["udp_port"],
                "--msg",
                "from-rust-a",
                "--expect-reply",
                "from-goose-b",
                "--reply-msg",
                "from-rust-c",
                "--timeout-ms",
                "15000",
            ],
            "rust_gossip_mesh_a",
        )
        peer_c = ManagedProc(
            [
                str(rust_exe),
                "--mode",
                "gossip-mesh-peer",
                "--seed-hex",
                seed_c,
                "--topic-hex",
                GOSSIP_TOPIC_HEX,
                "--peer-id-hex",
                ready["id"],
                "--peer-port",
                ready["udp_port"],
                "--msg",
                "from-rust-c",
                "--expect-reply",
                "from-goose-b",
                "--reply-msg",
                "from-rust-a",
                "--timeout-ms",
                "15000",
            ],
            "rust_gossip_mesh_c",
        )
        try:
            peer_a.wait_ok("RUST_GOSSIP_MESH_OK", timeout_s=18.0)
            peer_c.wait_ok("RUST_GOSSIP_MESH_OK", timeout_s=18.0)
            hub.wait_ok("GOOSE_GOSSIP_MESH_OK", timeout_s=18.0)
        finally:
            peer_a.close()
            peer_c.close()
    finally:
        hub.close()


def main() -> int:
    parser = argparse.ArgumentParser(description="Run goose-iroh <-> Rust vendor/iroh interop suite")
    parser.add_argument("--offline", action="store_true", help="Pass --offline to cargo build")
    parser.add_argument("--skip-build", action="store_true", help="Reuse prebuilt binaries")
    parser.add_argument("--only", default="", help="Substring filter for test cases")
    args = parser.parse_args()

    if args.skip_build:
        rust_exe = RUST_TARGET_DIR / "debug" / ("rust_peer.exe" if os.name == "nt" else "rust_peer")
        if (
            not rust_exe.is_file()
            or not GOOSE_PEER_EXE.is_file()
            or not RELAYD_EXE.is_file()
            or not DNSD_EXE.is_file()
        ):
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
        (
            "relayd_tls_ekm_v3_rust_and_goose",
            lambda: run_relayd_tls_ekm_v3(rust_exe, goose_id),
        ),
        (
            "relayd_tls_v3_downgrade_reject",
            run_relayd_tls_v3_downgrade_reject,
        ),
        (
            "dnsd_udp_doh_pkarr_rust_interop",
            lambda: run_dnsd_udp_doh_pkarr_rust_interop(rust_exe, goose_id),
        ),
        (
            "dns_rust_server_goose_udp_doh_pkarr",
            lambda: run_dns_rust_server_goose_udp_doh_pkarr(rust_exe, goose_id),
        ),
        (
            "blobs_bao_goose_to_rust",
            lambda: run_blobs_bao_goose_to_rust(rust_exe),
        ),
        (
            "blobs_bao_rust_to_goose",
            lambda: run_blobs_bao_rust_to_goose(rust_exe, goose_id, tamper=False),
        ),
        (
            "blobs_bao_tamper_reject",
            lambda: run_blobs_bao_rust_to_goose(rust_exe, goose_id, tamper=True),
        ),
        (
            "blobs_range_proof_both",
            lambda: run_blobs_range_both(rust_exe, goose_id),
        ),
        (
            "blobs_get_many_both",
            lambda: run_blobs_get_many_both(rust_exe, goose_id),
        ),
        (
            "irpc_goose_client_to_rust_server",
            lambda: run_irpc_goose_to_rust(rust_exe, skip_bad=False),
        ),
        (
            "irpc_rust_client_to_goose_server",
            lambda: run_irpc_rust_to_goose(rust_exe, skip_bad=False),
        ),
        (
            "irpc_skip_bad_requests_interop",
            lambda: run_irpc_skip_bad_both(rust_exe),
        ),
        (
            "irpc_large_300k_both",
            lambda: run_irpc_large_both(rust_exe),
        ),
        (
            "irpc_span_propagation_both",
            lambda: run_irpc_span_both(rust_exe),
        ),
        (
            "irpc_lazy_reconnect_goose_to_rust",
            lambda: run_irpc_lazy_goose_to_rust(rust_exe),
        ),
        (
            "quic_datagram_interop_both",
            lambda: run_quic_datagram_both(rust_exe),
        ),
        (
            "quic_multipath_interop_both",
            lambda: run_quic_multipath_both(rust_exe),
        ),
        (
            "mdns_interop_both",
            lambda: run_mdns_interop_both(rust_exe, goose_id),
        ),
        (
            "gossip_goose_joins_rust_swarm",
            lambda: run_gossip_goose_joins_rust(rust_exe),
        ),
        (
            "gossip_rust_joins_goose_swarm",
            lambda: run_gossip_rust_joins_goose(rust_exe),
        ),
        (
            "gossip_3node_hybrid_mesh_interop",
            lambda: run_gossip_3node_hybrid_mesh(rust_exe),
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

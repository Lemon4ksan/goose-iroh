#!/usr/bin/env python3

# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Lemon4ksan

"""Run `goose-lit fuzz` single-shot or continuously in bounded batches."""

from __future__ import annotations

import argparse
import base64
import os
import platform
import random
import re
import struct
import subprocess
import sys
import time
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

_SANCOV_METRIC_RE = re.compile(
    r"SANCOV_EXECS:\s*(\d+).*?TARGETS:\s*(\d+/\d+).*?"
    r"CORPUS:\s*(\d+)\s*\((\d+)\s*B\).*?EDGES:\s*(\d+).*?"
    r"NEW_COV:\s*(\d+).*?MAX_INPUT_MS:\s*([0-9.]+).*?"
    r"RSS_DRIFT_KB:\s*([0-9.]+/[0-9.]+).*?SAVED:\s*(\d+)"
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


def load_fuzz_target_names() -> list[str]:
    fuzz_src = ROOT / "fuzz" / "iroh_fuzz.goose"
    if not fuzz_src.is_file():
        return []
    text = fuzz_src.read_text(encoding="utf-8", errors="replace")
    match = re.search(r"IROH_FUZZ_TARGET_NAMES\s*:[^=]*=\s*\[(.*?)\];", text, re.S)
    if not match:
        return []
    return re.findall(r'"([^"]+)"', match.group(1))


def resolve_target_id(raw_target: str) -> str:
    stripped = raw_target.strip()
    if not stripped or stripped == "all":
        return "-1"
    if re.fullmatch(r"-?\d+", stripped):
        return stripped
    names = load_fuzz_target_names()
    if stripped in names:
        return str(names.index(stripped))
    raise ValueError(f"unknown fuzz target {raw_target!r} (known: {', '.join(names)})")


def _encode_base32_nopad_lower(raw: bytes) -> bytes:
    return base64.b32encode(raw).rstrip(b"=").lower()


def _encode_dns_name(labels: list[bytes]) -> bytes:
    return b"".join(bytes([len(lbl)]) + lbl for lbl in labels) + b"\x00"


def _build_txt_dns_seed(z32_id: bytes) -> bytes:
    qname = _encode_dns_name([b"_iroh", z32_id, b"dns", b"iroh", b"link"])
    hdr = struct.pack(">HHHHHH", 1, 0x8400, 0, 2, 0, 0)
    txt1 = b"addr=127.0.0.1:4433"
    rr1 = qname + struct.pack(">HHIH", 16, 1, 300, 1 + len(txt1)) + bytes([len(txt1)]) + txt1
    txt2 = b"relay=https://relay.iroh.network/"
    rr2 = b"\xc0\x0c" + struct.pack(">HHIH", 16, 1, 300, 1 + len(txt2)) + bytes([len(txt2)]) + txt2
    return hdr + rr1 + rr2


def _build_mdns_announce_seed(z32_id: bytes) -> bytes:
    svc = _encode_dns_name([b"_iroh", b"_udp", b"local"])
    inst = _encode_dns_name([z32_id, b"_iroh", b"_udp", b"local"])
    host = _encode_dns_name([z32_id, b"local"])
    hdr = struct.pack(">HHHHHH", 0, 0x8400, 0, 4, 0, 0)
    ptr_rr = svc + struct.pack(">HHIH", 12, 1, 120, len(inst)) + inst
    srv_rdata = struct.pack(">HHH", 0, 0, 4433) + host
    srv_rr = inst + struct.pack(">HHIH", 33, 1, 120, len(srv_rdata)) + srv_rdata
    txt1 = b"id=" + z32_id
    txt2 = b"port=4433"
    txt_rdata = bytes([len(txt1)]) + txt1 + bytes([len(txt2)]) + txt2
    txt_rr = inst + struct.pack(">HHIH", 16, 1, 120, len(txt_rdata)) + txt_rdata
    a_rr = host + struct.pack(">HHIH", 1, 1, 120, 4) + b"\x7f\x00\x00\x01"
    return hdr + ptr_rr + srv_rr + txt_rr + a_rr


def _build_seed_map() -> dict[int, list[bytes]]:
    # Genuine Ed25519 public key for seed=[0; 32], matching `base/endpoint_id.goose`.
    valid_pk = bytes.fromhex("3b6a27bcceb6a42d62a3a8d02a6f0d73653215771de243a63ac048a18b59da29")
    z32_id = b"8pinxxgqs41n4aididenw5apqp1urfmzdztr8jt4abrkdn435ewo"
    b32hex_id = b"7dl2ff6emqi2qol3l382krodedij45bn3nh479hqo14a32qpr8kg"
    zero_sig = b"\x00" * 64
    blob_hash = b"\x22" * 32

    ekm_raw = valid_pk + b"\x40" + zero_sig + (b"\xbb" * 16)
    ekm_b64 = base64.urlsafe_b64encode(ekm_raw).rstrip(b"=")

    # Postcard EndpointAddr V0: ver(0) + pk(32) + count(1) + Ip(1) + V4(0) + 127.0.0.1 + port(4433 = 0xd1 0x22)
    ep_addr_wire = valid_pk + b"\x01\x01\x00\x7f\x00\x00\x01\xd1\x22"
    blob_ticket = b"blob" + _encode_base32_nopad_lower(b"\x00" + ep_addr_wire + b"\x00" + blob_hash)
    endpoint_ticket = b"endpoint" + _encode_base32_nopad_lower(b"\x00" + ep_addr_wire)

    # Gossip Join frame: len(u32 BE) + magic('G'=0x47), ver(1), tag(1=Join), topic(32), sender(32), has_addr(1), ip_len(9), ip, port
    gossip_join_body = (
        b"\x47\x01\x01" + (b"\x11" * 32) + valid_pk + b"\x01\x09127.0.0.1" + struct.pack(">H", 4433)
    )
    gossip_join = struct.pack(">I", len(gossip_join_body)) + gossip_join_body
    gossip_prune_body = b"\x47\x01\x09" + (b"\x11" * 32) + valid_pk
    gossip_prune = struct.pack(">I", len(gossip_prune_body)) + gossip_prune_body

    # AgentRpc InvokeReq frame: magic('A'=0x41), ver(1), tag(1), req_id(8), seq(4), is_final(1), meth_len(2), meth, cap_len(2), pay_len(4), pay, has_tkt(1)
    agent_body = (
        b"\x41\x01\x01"
        + struct.pack(">QIBH", 7, 1, 1, 10)
        + b"agent.ping"
        + struct.pack(">HI", 0, 2)
        + b"ok"
        + b"\x00"
    )
    agent_frame = struct.pack(">I", len(agent_body)) + agent_body

    # PeerCapToken IRCT v1 payload (137 B) and framed (2B len + 137B)
    irct_payload = (
        b"IRCT\x01"
        + valid_pk
        + valid_pk
        + struct.pack(">QQI", 10, 2000, 0x01)
        + (b"\x33" * 16)
        + (b"\x44" * 32)
    )
    irct_framed = struct.pack(">H", len(irct_payload)) + irct_payload

    # DiskBlob collection wire ("ICOL")
    col_wire = (
        b"ICOL\x01\x00\x01"
        + struct.pack(">H", 5)
        + b"a.bin"
        + blob_hash
        + struct.pack(">II", 0, 1024)
    )

    dns_txt_seed = _build_txt_dns_seed(z32_id)
    pkarr_seed = valid_pk + zero_sig + struct.pack(">Q", 1000) + dns_txt_seed

    return {
        0: [
            b"\x04" + valid_pk + b"\x01hello-relay",
            b"\x05" + valid_pk + b"\x01\x00\x05hello",
            b"\x06" + valid_pk + b"\x00from-relay",
            b"\x08" + valid_pk,
            b"\x09********",
            b"\x0a12345678",
            b"\x0bHello? Yes this is dog.",
            b"\x0c\x00\x00\x00\x0a\x00\x00\x00\x14",
            b"\x0d\x02",
            b"iroh-relay-v3",
            b"https://relay.iroh.network/",
        ],
        1: [
            b"\x00" + (b"\xaa" * 16),
            b"\x01" + valid_pk + b"\x40" + zero_sig,
            b"\x02",
            b"\x03\x06denied",
            ekm_b64,
            b"\x80\x80\x01",
        ],
        2: [
            b"_iroh." + z32_id + b".dns.iroh.link.",
            b"addr=127.0.0.1:4433",
            b"addr=[::1]:4433",
            b"relay=https://relay.iroh.network/",
            b"user-data=node-1",
            dns_txt_seed,
            pkarr_seed,
        ],
        3: [
            z32_id + b"._iroh._udp.local.",
            b"_iroh._udp.local.",
            b"port=4433",
            b"load=2/8",
            _build_mdns_announce_seed(z32_id),
        ],
        4: [
            blob_ticket,
            endpoint_ticket,
            ep_addr_wire,
            b"22" * 32,
            _encode_base32_nopad_lower(b"hello-ticket"),
        ],
        5: [
            b"\x00\x00" + blob_hash,
            b"bao-roundtrip-payload",
            (b"\x00" * 32) + struct.pack("<Q", 5) + b"hello",
        ],
        6: [
            gossip_join,
            gossip_prune,
            gossip_join_body,
            b"\x05",
        ],
        7: [
            agent_frame,
            agent_body,
            b"agent.tool_call",
            b"browser.a11y_snapshot",
        ],
        8: [
            valid_pk,
            z32_id,
            b32hex_id,
            b32hex_id + b".iroh.invalid",
            bytes.fromhex("302a300506032b6570032100") + valid_pk,
            b"https://relay.iroh.network/",
        ],
        9: [
            irct_framed,
            irct_payload,
        ],
        10: [
            b"\x00\x80\x00\x00\x00\x00\x00\x01\x7f\x00\x00\x01",
            b"\x00\x81\x00\x00\x00\x00\x00\x01\x11\x51\x11\x51\x00\x00\x0e\x10",
            b"\x02\x81\x00\x00\x00\x00\x0e\x10\x00\x00\x00\x2a" + bytes(12),
            (
                b"\x02\x81\x00\x00\x00\x00\x0e\x10\x00\x00\x00\x2a"
                + bytes(12)
                + (b"\x11" * 12)
                + struct.pack(">BBHHH", 17, 0, 0, 4433, 4433)
                + (b"\x00" * 10)
                + b"\xff\xff\x7f\x00\x00\x01"
            ),
            (
                b"HTTP/1.1 200 OK\r\n"
                b"LOCATION: http://192.168.1.1:5000/root.xml\r\n"
                b"ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n"
            ),
            b"\x06nr_abcresponse nr_abc",
        ],
        11: [
            b"\x01\x00\x05hello",
            b"\x02\x00\x09telemetry",
            b"\x03\x00\x06cursor",
            b"192.0.2.1",
            b"fd7a:115c:a1e0::1",
        ],
        12: [
            b"IDBT\x01\x01" + blob_hash + struct.pack(">Q", 0),
            b"IDBT\x01\x02" + blob_hash + struct.pack(">QQ", 0, 2),
            b"IDBT\x01\x03" + blob_hash,
            b"\x00" + struct.pack(">QQQ", 1024, 0, 1),
            b"\x01",
            col_wire,
            b"IPIN\x01\x00" + (b"\x44" * 32),
            (b"00" * 32) + b".blob",
            b"weights/layer0.bin",
        ],
        13: [
            b"iroh-ai=v=1;role=inference;models=llama3,qwen3;tools=bash;load=10;cap=64;ready=1",
            b"iroh-ai=v=1;role=browser-runner;load=0;cap=4;ready=1",
            b"tool-worker",
            b"llama3,qwen3",
        ],
        14: [
            b"GET /dns-query?dns=AAAB HTTP/1.1\r\nHost: localhost\r\n\r\n",
            b"PUT /pkarr/" + z32_id + b" HTTP/1.1\r\nContent-Length: 104\r\n\r\n",
            b"POST /pkarr/" + z32_id + b" HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n",
            (
                b"GET /relay HTTP/1.1\r\n"
                b"Host: relay.iroh.network\r\n"
                b"Upgrade: websocket\r\n"
                b"Connection: Upgrade\r\n"
                b"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                b"Sec-WebSocket-Version: 13\r\n"
                b"Sec-WebSocket-Protocol: iroh-relay-v3\r\n"
                b"Authorization: Bearer fuzz-token\r\n\r\n"
            ),
            b"https://relay.iroh.network/",
        ],
        15: [
            b"\x07\x00\x05hello",
            b"\x08\x00\x05hello\x00",
            b"\x08\x00\x05abort\x01",
            b"\x00",
            b"\x80\x80\x80\x80\x80\x80\x80\x80\x80\x02",
        ],
    }


def build_seed_corpus_files(seed_dir: Path, target_id: str = "-1") -> list[Path]:
    """Write deterministic protocol seed files for all targets or one target."""
    seed_dir.mkdir(parents=True, exist_ok=True)
    raw_seeds = _build_seed_map()
    prefix_target = target_id == "-1"
    selected_tids = sorted(raw_seeds) if prefix_target else [int(target_id)]

    expected_names: set[str] = set()
    written: list[Path] = []
    for tid in selected_tids:
        for idx, payload in enumerate(raw_seeds.get(tid, ())):
            name = f"seed_t{tid:02d}_{idx:02d}.bin"
            expected_names.add(name)
            p = seed_dir / name
            data = (bytes([tid & 0xFF]) + payload) if prefix_target else payload
            if not p.is_file() or p.read_bytes() != data:
                p.write_bytes(data)
            written.append(p)

    for existing in seed_dir.glob("seed_t*.bin"):
        if existing.name not in expected_names:
            existing.unlink(missing_ok=True)
    return written


def collect_corpus_paths(
    seed_files: list[Path],
    evolved_dir: Path | None,
    extra_corpora: list[str],
    max_evolved: int = 2048,
) -> list[Path]:
    entries: list[Path] = list(seed_files)
    if evolved_dir and evolved_dir.is_dir():
        evolved = sorted(
            (p for p in evolved_dir.iterdir() if p.is_file()),
            key=lambda p: p.stat().st_mtime,
            reverse=True,
        )
        if len(evolved) > max_evolved:
            head = evolved[: max_evolved // 2]
            tail = random.sample(evolved[max_evolved // 2 :], max_evolved - len(head))
            evolved = head + tail
        entries.extend(evolved)

    for raw_item in extra_corpora:
        item = raw_item.lstrip("@")
        p = Path(item)
        if not p.is_absolute():
            p = ROOT / p
        if raw_item.startswith("@") and p.is_file():
            for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
                s = line.strip()
                if s:
                    entries.append(Path(s))
        elif p.is_dir():
            entries.extend(sorted(x for x in p.rglob("*") if x.is_file()))
        elif p.is_file():
            entries.append(p)
    return entries


def write_corpus_manifest(manifest_path: Path, files: list[Path]) -> str:
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    seen: set[str] = set()
    lines: list[str] = []
    for path in files:
        resolved = str(path.resolve())
        if resolved not in seen:
            seen.add(resolved)
            lines.append(resolved)
    manifest_path.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    return f"@{manifest_path}"


def append_shim_flags(cmd: list[str], shim_dir: Path) -> None:
    for name in WING_SHIM_FILES:
        cmd.extend(["--extra-c", str(shim_dir / name)])
    libs = ("ws2_32", "mswsock") if platform.system() == "Windows" else ("pthread", "m", "dl")
    for lib in libs:
        cmd.extend(["--extra-lib", lib])


def build_goose_lit_cmd(
    args: argparse.Namespace,
    shim_dir: Path,
    target_id: str,
    runs_val: int,
    build_only: bool,
    manifest_arg: str = "",
) -> list[str]:
    cmd = ["goose-lit", "fuzz", args.entry, "--target", target_id, "--runs", str(runs_val)]
    if args.seconds > 0 and not build_only:
        cmd.extend(["--seconds", str(args.seconds)])
    if args.seed is not None:
        cmd.extend(["--seed", str(args.seed)])
    if args.evolved_dir:
        cmd.extend(["--evolved", args.evolved_dir])
    if args.max_rss_kb is not None:
        cmd.extend(["--max-rss-kb", str(args.max_rss_kb)])
    if args.max_ms is not None:
        cmd.extend(["--max-ms", str(args.max_ms)])
    if args.cc:
        cmd.extend(["--cc", args.cc])
    if args.opt:
        cmd.extend(["--opt", args.opt])
    if args.debug:
        cmd.append("--debug")
    if args.libfuzzer:
        cmd.append("--libfuzzer")
    if args.check_complexity and not build_only:
        cmd.append("--check-complexity")
    if build_only:
        cmd.append("--build-only")
    for c_file in args.extra_c:
        cmd.extend(["--extra-c", c_file])
    for lib in args.extra_lib:
        cmd.extend(["--extra-lib", lib])
    append_shim_flags(cmd, shim_dir)
    if manifest_arg and not build_only:
        cmd.extend(["--corpus", manifest_arg])
    return cmd


def compile_fuzzer_binary(
    args: argparse.Namespace, shim_dir: Path, target_id: str
) -> tuple[int, Path | None]:
    cmd = build_goose_lit_cmd(args, shim_dir, target_id, runs_val=1, build_only=True)
    proc = subprocess.run(
        cmd,
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if proc.returncode != 0:
        if proc.stdout:
            sys.stdout.write(proc.stdout)
            sys.stdout.flush()
        if proc.stderr:
            sys.stderr.write(proc.stderr)
            sys.stderr.flush()
        return proc.returncode, None

    exe_line = ""
    for line in proc.stdout.splitlines():
        stripped = line.strip()
        if stripped:
            exe_line = stripped
    fallback = (
        ROOT
        / ".lit"
        / "cache"
        / "fuzz"
        / ("sancov_fuzzer.exe" if platform.system() == "Windows" else "sancov_fuzzer")
    )
    exe_path = Path(exe_line) if exe_line else fallback
    if not exe_path.is_absolute():
        exe_path = ROOT / exe_path
    if not exe_path.is_file() and fallback.is_file():
        exe_path = fallback
    if not exe_path.is_file():
        sys.stderr.write(f"ERROR: built fuzz binary not found (output: {proc.stdout!r})\n")
        sys.stderr.flush()
        return 1, None
    return 0, exe_path


def save_crash_hex_if_present(output_text: str, batch: int) -> None:
    match = re.search(r"\bhex=([0-9a-fA-F]+)", output_text)
    if not match:
        return
    try:
        raw = bytes.fromhex(match.group(1))
    except ValueError:
        return
    crash_env = os.environ.get("LAPTOP_CRASH_DIR", "").strip()
    crash_dir = Path(crash_env) if crash_env else (ROOT / ".lit" / "cache" / "fuzz" / "crashes")
    crash_dir.mkdir(parents=True, exist_ok=True)
    crash_file = crash_dir / f"crash-batch-{batch}-{int(time.time())}.bin"
    crash_file.write_bytes(raw)
    print(f"[fuzz-cont] saved crash sample to {crash_file}", file=sys.stderr, flush=True)


def run_continuous_batches(args: argparse.Namespace, shim_dir: Path, target_id: str) -> int:
    rc, exe_path = compile_fuzzer_binary(args, shim_dir, target_id)
    if rc != 0 or exe_path is None:
        return rc or 1

    cache_fuzz = ROOT / ".lit" / "cache" / "fuzz"
    evolved_dir = Path(args.evolved_dir) if args.evolved_dir else (cache_fuzz / "evolved")
    if not evolved_dir.is_absolute():
        evolved_dir = ROOT / evolved_dir
    evolved_dir.mkdir(parents=True, exist_ok=True)

    seed_subdir = "seeds" if target_id == "-1" else f"seeds_t{target_id}"
    seed_dir = cache_fuzz / seed_subdir
    seed_files = build_seed_corpus_files(seed_dir, target_id)
    manifest_path = cache_fuzz / "batch_corpus.manifest"

    base_seed = args.seed if args.seed is not None else (int(time.time_ns()) & 0x7FFFFFFFFFFFFFFF)
    start_mono = time.monotonic()
    deadline_mono = start_mono + args.seconds if args.seconds > 0 else None
    batch = 0
    total_execs = 0
    last_edges = 0
    last_corpus = 0

    try:
        while True:
            if args.max_batches > 0 and batch >= args.max_batches:
                break
            rem_seconds: int | None = None
            if deadline_mono is not None:
                rem = deadline_mono - time.monotonic()
                if rem <= 0:
                    break
                rem_seconds = max(1, int(rem))

            batch += 1
            corpus_files = collect_corpus_paths(seed_files, evolved_dir, args.corpus)
            manifest_arg = (
                write_corpus_manifest(manifest_path, corpus_files) if corpus_files else ""
            )

            if args.libfuzzer:
                batch_cmd = [
                    str(exe_path),
                    f"-runs={args.batch_runs}",
                    str(evolved_dir),
                    str(seed_dir),
                ]
            else:
                batch_seed = ((base_seed + batch - 1) & 0xFFFFFFFFFFFFFFFF) or 1
                batch_cmd = [
                    str(exe_path),
                    target_id,
                    str(args.batch_runs),
                    "--corpus-out",
                    str(evolved_dir),
                    "--seed",
                    str(batch_seed),
                ]
                if rem_seconds is not None:
                    batch_cmd.extend(["--seconds", str(rem_seconds)])
                if args.max_rss_kb is not None:
                    batch_cmd.extend(["--max-rss-drift-kb", str(args.max_rss_kb)])
                if args.max_ms is not None:
                    batch_cmd.extend(["--max-input-ms", str(args.max_ms)])
                if args.check_complexity and batch == 1:
                    batch_cmd.append("--check-complexity")
                if manifest_arg:
                    batch_cmd.append(manifest_arg)

            t_batch = time.monotonic()
            timeout_arg = args.batch_timeout_s if args.batch_timeout_s > 0 else None
            try:
                proc = subprocess.run(
                    batch_cmd,
                    cwd=str(ROOT),
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=timeout_arg,
                    check=False,
                )
            except subprocess.TimeoutExpired as exc:
                elapsed = time.monotonic() - start_mono
                print(
                    f"[fuzz-cont] TIMEOUT batch={batch} timeout_s={args.batch_timeout_s} "
                    f"total_execs={total_execs} elapsed_s={elapsed:.2f}",
                    file=sys.stderr,
                    flush=True,
                )
                if exc.stdout:
                    sys.stdout.write(str(exc.stdout))
                    sys.stdout.flush()
                if exc.stderr:
                    sys.stderr.write(str(exc.stderr))
                    sys.stderr.flush()
                return 124

            batch_dt = time.monotonic() - t_batch
            if proc.stdout:
                sys.stdout.write(proc.stdout)
                sys.stdout.flush()
            if proc.stderr:
                sys.stderr.write(proc.stderr)
                sys.stderr.flush()

            if proc.returncode != 0:
                elapsed = time.monotonic() - start_mono
                save_crash_hex_if_present((proc.stderr or "") + "\n" + (proc.stdout or ""), batch)
                print(
                    f"[fuzz-cont] CRASH_OR_FAIL batch={batch} rc={proc.returncode} "
                    f"total_execs={total_execs} elapsed_s={elapsed:.2f}",
                    file=sys.stderr,
                    flush=True,
                )
                return proc.returncode

            batch_execs = args.batch_runs
            new_cov = 0
            saved = 0
            m = _SANCOV_METRIC_RE.search(proc.stdout or "")
            if m:
                batch_execs = int(m.group(1))
                last_corpus = int(m.group(3))
                last_edges = int(m.group(5))
                new_cov = int(m.group(6))
                saved = int(m.group(9))

            total_execs += batch_execs
            elapsed = time.monotonic() - start_mono
            max_suffix = f"/{args.max_batches}" if args.max_batches > 0 else ""
            print(
                f"[fuzz-cont] batch={batch}{max_suffix} batch_execs={batch_execs} "
                f"total_execs={total_execs} edges={last_edges} corpus={last_corpus} "
                f"new_cov={new_cov} saved={saved} batch_s={batch_dt:.2f} elapsed_s={elapsed:.2f}",
                flush=True,
            )
    except KeyboardInterrupt:
        elapsed = time.monotonic() - start_mono
        print(
            f"[fuzz-cont] interrupted after batch={batch} total_execs={total_execs} "
            f"edges={last_edges} elapsed_s={elapsed:.2f}",
            flush=True,
        )
        return 130

    total_elapsed = time.monotonic() - start_mono
    print(
        f"OK CONTINUOUS_FUZZ batches={batch} total_execs={total_execs} "
        f"edges={last_edges} corpus={last_corpus} elapsed_s={total_elapsed:.2f}",
        flush=True,
    )
    return 0


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run goose-lit fuzz single-shot (--runs > 0) or continuously (--runs 0)."
    )
    parser.add_argument(
        "entry",
        nargs="?",
        default="fuzz/c_fuzz_entry.goose",
        help="Goose fuzz entrypoint file (default: fuzz/c_fuzz_entry.goose)",
    )
    parser.add_argument(
        "--runs",
        "--execs",
        dest="runs",
        type=int,
        default=1000,
        help="Iterations per single-shot run, or 0 for continuous batch fuzzing (default: 1000)",
    )
    parser.add_argument(
        "--batch-runs",
        type=int,
        default=25000,
        help="Iterations per batch when --runs 0 (default: 25000)",
    )
    parser.add_argument(
        "--max-batches",
        type=int,
        default=0,
        help="Stop after N batches when --runs 0; 0 runs continuously (default: 0)",
    )
    parser.add_argument(
        "--batch-timeout-s",
        type=float,
        default=0.0,
        help="Optional per-batch wall-clock timeout in seconds (0 disables; default: 0)",
    )
    parser.add_argument("--target", default="-1", help="Target ID or name (default: -1 for all)")
    parser.add_argument("--seconds", type=int, default=0, help="Optional time limit in seconds")
    parser.add_argument("--seed", type=int, default=None, help="Optional 64-bit PRNG seed")
    parser.add_argument(
        "--evolved",
        "--corpus-out",
        dest="evolved_dir",
        default="",
        help="Directory to persist coverage-expanding inputs",
    )
    parser.add_argument(
        "--corpus",
        action="append",
        default=[],
        help="Extra seed file, directory, or @manifest (repeatable)",
    )
    parser.add_argument(
        "--max-rss-kb",
        "--max-rss-drift-kb",
        dest="max_rss_kb",
        type=int,
        default=None,
        help="Max RSS drift limit in KB",
    )
    parser.add_argument(
        "--max-ms",
        "--max-input-ms",
        dest="max_ms",
        type=int,
        default=None,
        help="Max per-input duration in milliseconds",
    )
    parser.add_argument("--cc", default="", help="C compiler override passed to goose-lit fuzz")
    parser.add_argument("--opt", default="", help="Optimization flag passed to goose-lit fuzz")
    parser.add_argument(
        "--debug", action="store_true", help="Compile without BCE (--debug --no-bce)"
    )
    parser.add_argument("--libfuzzer", action="store_true", help="Use Clang libFuzzer mode")
    parser.add_argument(
        "--check-complexity",
        action="store_true",
        help="Run O(n) adversarial complexity gate",
    )
    parser.add_argument("--build-only", action="store_true", help="Build fuzz binary and exit")
    parser.add_argument("--extra-c", action="append", default=[], help="Additional C source files")
    parser.add_argument(
        "--extra-lib", action="append", default=[], help="Additional linker libraries"
    )
    args = parser.parse_args(argv)
    if args.runs < 0:
        parser.error("--runs must be >= 0")
    if args.batch_runs <= 0:
        parser.error("--batch-runs must be > 0")
    if args.max_batches < 0:
        parser.error("--max-batches must be >= 0")
    if args.batch_timeout_s < 0:
        parser.error("--batch-timeout-s must be >= 0")
    return args


def main() -> int:
    args = parse_args(sys.argv[1:])
    shim_dir = find_wing_shim_dir()
    target_id = resolve_target_id(args.target)

    if args.runs == 0 and not args.build_only:
        return run_continuous_batches(args, shim_dir, target_id)

    cache_fuzz = ROOT / ".lit" / "cache" / "fuzz"
    seed_subdir = "seeds" if target_id == "-1" else f"seeds_t{target_id}"
    seed_files = build_seed_corpus_files(cache_fuzz / seed_subdir, target_id)
    evolved_dir = Path(args.evolved_dir) if args.evolved_dir else None
    if evolved_dir and not evolved_dir.is_absolute():
        evolved_dir = ROOT / evolved_dir
    corpus_files = collect_corpus_paths(seed_files, evolved_dir, args.corpus)
    manifest_arg = ""
    if corpus_files and not args.build_only:
        manifest_arg = write_corpus_manifest(cache_fuzz / "single_corpus.manifest", corpus_files)

    cmd = build_goose_lit_cmd(
        args,
        shim_dir,
        target_id,
        runs_val=args.runs,
        build_only=args.build_only,
        manifest_arg=manifest_arg,
    )
    return subprocess.run(cmd, cwd=str(ROOT), check=False).returncode


if __name__ == "__main__":
    sys.exit(main())

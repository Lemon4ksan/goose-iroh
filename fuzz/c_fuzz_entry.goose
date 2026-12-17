// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// C-callable fuzzing entrypoints for `goose-lit fuzz` SanCov and libFuzzer harnesses.
// Build C library via:
//   goose --standalone --header .lit/cache/fuzz/lit_fuzz_entry.h \
//     -o .lit/cache/fuzz/lit_fuzz_entry.c fuzz/c_fuzz_entry.goose

import std;
import crypto from "SorinS/goose-crypto@v0.9.9";
import wing from "github.com/Lemon4ksan/goose-wing@v0.4.0";
import iroh from "..";
import .iroh_fuzz;

// Returns the number of registered `iroh` protocol fuzz targets (`0..count-1`).
export fn lit_fuzz_target_count() -> i32 {
    return IROH_FUZZ_TARGET_COUNT;
}

// Copies the canonical name of `target_id` into `dst` and returns bytes written.
export fn lit_fuzz_target_name(target_id: i32, dst: u8[:]) -> i32 {
    guard target_id >= 0 && target_id < IROH_FUZZ_TARGET_COUNT && dst.len > 0 else {
        return 0;
    }
    let name = IROH_FUZZ_TARGET_NAMES[target_id as i64];
    let n = min(name.len, dst.len);
    for i in n {
        dst[i] = name[i];
    }
    return n as i32;
}

// Runs a single fuzz input slice against `target_id` (or all targets if `< 0`).
//
// Example:
//   target_id = 0, raw = "\x09\x2a\x2a\x2a\x2a\x2a\x2a\x2a\x2a"
//   returns: non-zero 64-bit state signature
export fn lit_fuzz_test_one(target_id: i32, raw: const u8[:]) -> u64 {
    let capped_len = max(0, min(raw.len, 16384));
    let payload = raw[..capped_len];
    if payload.len == 0 {
        return 0;
    }
    return iroh_fuzz_run_target_id(target_id, payload);
}

fn main() {
    // Runtime initialization hook invoked once by C host `goose_init(argc, argv)`.
}

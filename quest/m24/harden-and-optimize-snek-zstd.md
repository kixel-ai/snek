# [S] Measure and verify x86-64 native mir2llvm and mir2rs throughput for snek_zstd

## Goal

Complete the remaining x86-64 native performance verification for [`rattle/snek_zstd`](/rattle/snek_zstd) left open after [PR #1024](https://github.com/kixel-ai/snek/pull/1024) landed Steps 1, 2, 3 (ARM64), and 4 (`#![total]`, locked `proofs/Guarantee.antt`, Huffman literals + 1 MiB cross-block sliding window with caller scratch, ARM64 decode hot-path optimization to **1.361× C** on `stdlib.tar.zst`, `snek js`/`wasm32` + `mir2llvm-tv` `web = true` + `test-32bit = true`):

1. **Measure native `mir2llvm` and updated `mir2rs` throughput on x86-64 Linux:** run the 5-run alternating [`generated/snek_zstd/benches/mir2llvm.c`](/generated/snek_zstd/benches/mir2llvm.c) (`--target linux-x64 --facts all`) and Swole [`generated/snek_zstd/benches/bundle.rs`](/generated/snek_zstd/benches/bundle.rs) benchmarks against C `libzstd` 1.6.0 on `rattle.hosted.json` and `stdlib.tar.zst` on an x86-64 Linux host (`azure-x64` was blocked on `quest gate` memory headroom during PR #1024).
2. **Verify x86-64 decode beats the 2× C threshold (and tune if register pressure on x86-64's 15 GPRs regresses):** if `Tree::streams` (4-stream unrolled Huffman) or `decode_sequences_fast` spills registers on x86-64 enough to exceed 2× C on `stdlib.tar.zst`, profile and tune the pure-Rattle hot loops while keeping ARM64 (`1.361× C` / `1,671.7 MiB/s`) intact, re-proving with `#![total]` + `Guarantee.antt` and re-validating `mir2llvm-tv`.
3. **Record x86-64 results in [`rattle/snek_zstd/README.md`](/rattle/snek_zstd/README.md) and close `#939`:** replace the historical pre-hardening `mir2rs` table with the measured x86-64 `mir2llvm` and `mir2rs` medians, spreads, and ratios against C `libzstd`.

Non-goals: weakening `#![total]`, `no_more`, `Guarantee.antt`, `Error::Dictionary` refusal, or 128 MiB window limits; adding C/FFI paths inside `rattle/snek_zstd`.

## Plan

Completed in [PR #1024](https://github.com/kixel-ai/snek/pull/1024):
- `#![total]` + loop termination measures (`rattle/snek_zstd/proofs/Invariants.antt`) + locked `Guarantee.antt` (`allowances ≡ [("", no_more)]`, `never_panics`, `total_if`).
- Canonical 1-/4-stream Huffman literal encoding (`src/huf_enc.rt`) + 128 KiB blocks + cross-block LZ77 hash table over a dynamic window up to 1 MiB with caller-owned `scratch` (`encode_scratch_size`, `encode_bound`, `decoder_scratch_size`, 128 MiB `MAX_WINDOW` refusal). Encoded sizes dropped to **30,625,329 B** (1.417× C, −12.2 MB) on `rattle.hosted.json` and **559,558,395 B** (1.186× C, −323.8 MB) on `stdlib.tar.zst`.
- ARM64 `mir2llvm` decode reached **127.10 ms** `[127.08..127.30]` (**1.438× C**, 1.72× faster than base) on `rattle.hosted.json` and **1,835.03 ms** `[1,826.10..2,215.84]` (**1.361× C**, 2.08× faster than base) on `stdlib.tar.zst` (Neoverse-V3, 5 alternating runs). Key ARM64 lesson: making `Tree::streams` and `decode_sequences_fast` 100% call-free leaf loops with parallel prefix-sum shift extraction eliminated callee-saved spills; check LLVM's x86-64 register allocation on those two functions first if x86-64 trails.
- `mir2llvm-tv` (`linux-x64` + all 10 native targets + `wasm32` with `web = true`), `mir2llvm/tests/web.rs` (`snek js` Node/Bun/Chromium roundtrips + negative controls), `test-32bit = true` with 64-bit/non-Miri `zstd` dev-dep gating, and 11 interpreter cases in `rattle/snek_zstd/mir/cases.txt`.

Remaining steps on x86-64 Linux:
1. Run the native `mir2llvm` reproduction commands (`TARGET=linux-x64`) and `mir2rs` Swole commands in [`rattle/snek_zstd/README.md#reproduce`](/rattle/snek_zstd/README.md#reproduce) via `quest gate` (5 alternating runs on `rattle.hosted.json` and `stdlib.tar.zst`).
2. If x86-64 `stdlib.tar.zst` decode is ≥ 2× C (or shows register-spill regressions in `Tree::streams` / `decode_sequences_fast` on 15 GPRs), inspect the `llc -O3` x86-64 assembly, optimize keeping only measured gains on both x86-64 and ARM64, re-prove (`just mir --upload snek_zstd`), and re-run `mir2llvm-tv`.
3. Update [`rattle/snek_zstd/README.md`](/rattle/snek_zstd/README.md) with the x86-64 `mir2llvm` and `mir2rs` medians, spreads, and ratios, delete this quest file, run `just fix`, `just docs`, and `nix develop --command just ci`, and close `#939`.

## Closes

- [Provide a shared proven pure-Rattle RFC 8878 Zstandard codec crate (retiring libzstd FFI)](https://github.com/kixel-ai/snek/issues/939)

## Related

- [PR #1024](https://github.com/kixel-ai/snek/pull/1024) - landed `#![total]`, `Guarantee.antt`, Huffman/cross-block encoder, ARM64 decode speedups, and `wasm32`/`snek js` coverage
- [PR #981](https://github.com/kixel-ai/snek/pull/981) - landed initial `rattle/snek_zstd` and `rattle/snek_archive`
- [PR #1015](https://github.com/kixel-ai/snek/pull/1015) - sibling Wave 1 hardening PR (`snek_json` and `snek_toml`)

## Hosts

- linux - benchmarks native `mir2llvm` x86-64 and `mir2rs` Swole throughput, verifies `< 2× C` on `stdlib.tar.zst`, and runs `just ci`
- x86_64

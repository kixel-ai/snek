# Bounded zstd frames

<!-- proven -->
| Claim | How we know |
|---|---|
| `snek_zstd` is memory-safe, panic-free, and terminating (`#![total]`), with no system calls, heap allocation, waits or wakes. On success `decode` returns a length bounded by both `max_output_bytes` and the destination length. | **Proven** by Rattle for 64-bit MIR with [no allowances](specs/Allows.antt) and [locked confinement, panic-freedom, and totality proofs](proofs/Guarantee.antt) |
| The covered functions translate to equivalent pre-`opt` LLVM IR for all configured native targets and `wasm32` (including `snek js` web wrappers). | **Validated** by `mir2llvm-tv` with SMT, subject to the [coverage list](../../mir2llvm-tv/coverage.toml) |
| Frame semantics, checksums, output and window limits, nonzero dictionary ID refusal, C `libzstd`/`ruzstd` interoperability, `wasm32`/`snek js` roundtrips, and interpreter agreement | **Tested** by [differential comparisons](../../generated/snek_zstd/tests/), [`snek js` web tests](../../mir2llvm/tests/web.rs), and [interpreter cases](mir/cases.txt) |
<!-- /proven -->

[Decode](src/decode.rt) accepts RFC 8878 raw, RLE and compressed blocks including 1- and 4-stream Huffman literals, FSE tables and repeat offsets. It checks the frame size, window distances, optional low 32 bits of XXH64 (hashed incrementally in 32-byte stripes while each block is hot in cache), and refuses windows above 128 MiB (`Error::Limit`). The caller provides one output buffer and a total byte limit across concatenated and skippable frames. No allocation depends on the frame header. Nonzero dictionary IDs (1-, 2-, or 4-byte) are refused fail-closed (`Error::Dictionary`).

For incremental input, call `Decoder::start` with a header and then `block` with each complete block, including any checksum on the last one. Both advance the input slice. On `Truncated` supply more input from the same cursor. The new bytes occupy `buffered_before..buffered_after`. Stage them in a private sink, then call `compact` when space is needed. It hashes any remaining complete XXH64 stripes before discarding them and retains the match window plus at most 31 bytes. Call `decoder_scratch_size(window)` (`window + 31 + min(window, 131072)` with checked arithmetic, capped at the total output limit) before allocating: 65,567 bytes for a 32 KiB window, or 1,179,679 bytes (~1.125 MiB) for a 1 MiB window. `Ok(Some(length))` gives the total frame length. Discard all staged output on failure and charge each completed frame against the remaining budget.

[Encode](src/encode.rt) writes a single checksummed frame into caller memory using a caller-owned `scratch` slice sized by `encode_scratch_size(input_len, level)` (up to 1,048,592 bytes at level 3 for inputs > 128 KiB) and an output buffer sized by `encode_bound(input_len)` (`input_len + 18 + 3 * blocks` for 128 KiB blocks, using checked arithmetic). Levels 1–3 vary the LZ77 hash table size, search stride, and insertions over a dynamic cross-block sliding window up to 1 MiB (32 KiB to 1 MiB, window descriptor byte `40` to `80`). Each 128 KiB block chooses the smallest of RLE, raw, treeless Huffman reuse, and fresh 1-/4-stream canonical Huffman literals ([`huf_enc.rt`](src/huf_enc.rt), with FSE-compressed or direct 4-bit weights) alongside predefined sequence tables, falling back to a raw or RLE block when smaller (never emitting RLE on block 0 for compatibility with zstd CLI ≤ v1.4.3). Both directions also require bounded stack space for fixed scratch arrays (`lit_scratch` is 128 KiB in `decode`, keeping `Decoder` ~16.6 KiB; `Decoder::block` only allocates `lit_scratch` for complete compressed blocks). The proof covers neither machine stack capacity, compression ratio, round trips, C interoperability, nor LLVM lowering.

For browser and JS runtimes (`snek js snek_zstd`), the `-Oz` bundle is 59,752 bytes raw (22,489 bytes gzipped) for `index.wasm`, 32,125 bytes (8,397 gzipped) for `index.mjs`, and 5,006 bytes (1,706 gzipped) for `shared.mjs` (32,592 bytes loaded gzipped).

## Bundle benchmark

### Native `mir2llvm` on ARM64 Linux (current)

Measured on a shared ARM64 Linux host (`azure-arm`, Neoverse-V3) via `mir2llvm` (`--target linux-arm64 --facts all`, `opt -passes="default<O3>"`, `llc -O3`) using [`generated/snek_zstd/benches/mir2llvm.c`](../../generated/snek_zstd/benches/mir2llvm.c) against C `libzstd` 1.6.0 across 5 alternating runs inside `quest gate`, verifying exact decoded bytes and C `libzstd` decoding our encoded frames through EOF outside timing. Spread shows `[min..max]` across the 5 runs on the shared host.

| Input | Codec | Decode median (spread) ms | Decode MiB/s | vs C | Encode median (spread) ms | Encode MiB/s | Encoded bytes | Size vs C |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| Compiler (`rattle.hosted.json`) | `mir2llvm` (baseline decode) | 219.06 `[216.89..220.22]` | 727.8 | 2.434× | — | — | 42,816,799 (pre-Huffman) | 1.982× |
| Compiler (`rattle.hosted.json`) | `mir2llvm` (current, lvl 3) | **127.10** `[127.08..127.30]` | 1,254.3 | **1.438×** | 799.71 `[798.47..800.93]` | 199.3 | **30,625,329** | **1.417×** |
| Compiler (`rattle.hosted.json`) | C `libzstd` 1.6.0 (lvl 3) | 88.40 `[88.16..105.90]` | 1,803.4 | 1.000× | 268.16 `[267.08..276.98]` | 594.5 | 21,608,191 | 1.000× |
| stdlib (`stdlib.tar.zst`) | `mir2llvm` (baseline decode) | 3,812.19 `[3,800.42..3,842.08]` | 804.7 | 2.828× | — | — | 883,383,619 (pre-Huffman) | 1.872× |
| stdlib (`stdlib.tar.zst`) | `mir2llvm` (current, lvl 3) | **1,835.03** `[1,826.10..2,215.84]` | 1,671.7 | **1.361×** | 12,195.20 `[12,163.39..12,730.45]` | 251.5 | **559,558,395** | **1.186×** |
| stdlib (`stdlib.tar.zst`) | C `libzstd` 1.6.0 (lvl 3) | 1,348.34 `[1,335.98..2,015.19]` | 2,275.1 | 1.000× | 5,042.26 `[4,957.53..5,861.65]` | 608.4 | 471,822,021 | 1.000× |

On ARM64 `mir2llvm`, decode improved **1.72×** on `rattle.hosted.json` (219.06 → 127.10 ms, **1.438× C**) and **2.08×** on `stdlib.tar.zst` (3,812.19 → 1,835.03 ms, **1.361× C**), well below the 2× threshold. Huffman literals and 1 MiB cross-block matching cut encoded size by **12.2 MB (−28.5%)** on `rattle.hosted.json` and **323.8 MB (−36.7%)** on `stdlib.tar.zst` (1.186× C). Native `mir2llvm` and updated `mir2rs` benchmarks on x86-64 Linux are tracked in [`quest/m24/harden-and-optimize-snek-zstd.md`](../../quest/m24/harden-and-optimize-snek-zstd.md); `linux-x64` IR emission and `mir2llvm-tv` SMT validation (325 validated, 1 unreached, 0 failed) pass.

### Historical `mir2rs` Swole baseline on x86-64 Linux (pre-hardening)

Before Huffman literals, cross-block matching, and decode hot-path optimization, the [Swole benchmark](../../generated/snek_zstd/benches/bundle.rs) compared release-mode `mir2rs` against C `libzstd` 1.6.0 and `ruzstd` 0.9.1 on x86-64 Linux (AMD Ryzen 9 9950X, 9 decode samples on stdlib, 3 samples elsewhere):

| Input | Codec | Decode ms | Encode ms | Encoded bytes |
|---|---|---:|---:|---:|
| Compiler | Rattle (`mir2rs`, pre-opt) | 233.4 | 594.2 | 42,816,799 |
| Compiler | libzstd | 134.8 | 298.3 | 21,797,409 |
| Compiler | ruzstd | 284.7 | 1,033.8 | 38,387,937 |
| stdlib | Rattle (`mir2rs`, pre-opt) | 2,943 | 7,148 | 883,383,619 |
| stdlib | libzstd | 1,410 | 4,183 | 476,825,229 |
| stdlib | ruzstd | 3,363 | 15,159 | 812,395,835 |

### Reproduce

- `just packages` exports the pinned compiler CLI MIR to `.tmp/packages/rattle.hosted.json` (167,163,357 bytes, SHA-256 `c1e73d2642b2192421aeb97717d4860b11ed186e67105ebe9580306598277a0f`). Setup packs it like [the store](../../snek/src/mir.rs), using `libzstd` at level 3. This is a hosted export with no compiler proof.
- Download the [pinned stdlib](https://mir.moq.dev/stdlib-852cb01cb44b8a28d4e028cf26ba80158e66c068c591477698773abb26357c47.tar.zst) as `.tmp/stdlib.tar.zst` and verify its SHA-256 against the filename before running. It expands from 476,784,419 to 3,216,670,720 bytes.

#### Native `mir2llvm` (5 alternating runs vs C `libzstd`)

Set `TARGET=linux-arm64` (ARM64 Linux) or `TARGET=linux-x64` (x86-64 Linux):

```bash
TARGET=linux-arm64
mkdir -p .tmp/zstd_bench
nix develop --command cargo run --release -p mir2llvm --example emit -- \
  rattle/snek_zstd --target "$TARGET" --facts all > .tmp/zstd_bench/snek_zstd.ll
ZSTD_DEV=$(nix eval --raw nixpkgs#zstd.dev) ZSTD_OUT=$(nix eval --raw nixpkgs#zstd.out) \
nix develop .#llvm --command quest gate --cpus 1 --memory 6G bash -euc '
  opt -passes="default<O3>" .tmp/zstd_bench/snek_zstd.ll -o .tmp/zstd_bench/snek_zstd.bc
  llc -O3 -filetype=obj .tmp/zstd_bench/snek_zstd.bc -o .tmp/zstd_bench/snek_zstd.o
  clang -O3 -c mir2llvm/src/runtime.c -o .tmp/zstd_bench/runtime.o
  clang -O3 -I"$ZSTD_DEV/include" \
    generated/snek_zstd/benches/mir2llvm.c .tmp/zstd_bench/snek_zstd.o .tmp/zstd_bench/runtime.o \
    -L"$ZSTD_OUT/lib" -Wl,-rpath,"$ZSTD_OUT/lib" -lzstd -o .tmp/zstd_bench/bench
  .tmp/zstd_bench/bench plain .tmp/packages/rattle.hosted.json 5
  .tmp/zstd_bench/bench zst .tmp/stdlib.tar.zst 5 3216670720
'
```

#### `mir2rs` Swole benchmark

From the repository root in `nix develop .#bench` use Swole's sample protocol (setup and reference comparison run outside each sample):

```bash
binary=$(quest gate cargo bench -p snek_zstd --bench bundle --no-run --message-format=json |
  jq -r 'select(.executable != null) | .executable')
samples() {
  for name in rattle_decode c_decode rust_decode rattle_encode c_encode rust_encode; do
    echo "$name"
    iterations=5
    printf '1\n%.0s' $(seq "$iterations") | SWOLE_VERSION=0.2.0 SWOLE_TIME=1 \
      SWOLE_BENCH="generated/snek_zstd/benches/bundle.rs::$name" "$binary" || return 1
  done
}
export -f samples
export binary
quest gate --cpus 1 --memory 1G env SNEK_ZSTD_PACKAGE="$PWD/.tmp/packages/rattle.hosted.json" bash -c samples
quest gate --cpus 1 --memory 10G env SNEK_ZSTD_FRAME="$PWD/.tmp/stdlib.tar.zst" SNEK_ZSTD_SIZE=3216670720 bash -c samples
```

#!/usr/bin/env bash
# nix_mir.sh [SNEK]
#
# Tests flake.nix's offline Nix MIR helpers (`lib.readMirHash`, `lib.readMirUrl`,
# `lib.fetchMir`, `lib.mkMirCache`, `lib.emitRust`) and an offline consumer Cargo
# build inside network-disabled Nix derivations, with fail-closed negative controls.
#
# Rattle proves the 64-bit MIR; this script tests the Nix helpers, `mir2rs`, and
# Cargo/rustc integration only.
set -euo pipefail

cd "$(dirname "$0")/../.."
ours=$PWD
snek_bin=${1:-${CARGO_TARGET_DIR:-target}/debug/snek}
snek_bin=$(cd "$(dirname "$snek_bin")" && printf '%s/%s\n' "$PWD" "$(basename "$snek_bin")")
[ -x "$snek_bin" ] || {
	echo "FAIL: snek binary not found or not executable: $snek_bin" >&2
	exit 1
}

work=$(mktemp -d)
trap 'chmod -R u+w "$work" && rm -rf "$work"' EXIT

fail() {
	echo "FAIL: $*" >&2
	[ ! -f "$work/log" ] || tail -n 80 "$work/log" >&2
	exit 1
}

system=$(nix eval --raw --impure --expr builtins.currentSystem)
hash=$(awk '$2 == "rpkg.json" { print $1 }' rattle/kodecs_h264/mir/rpkg.sha256)
[ "${#hash}" -eq 64 ] || fail "could not read kodecs_h264 MIR hash"

cache_root="${XDG_CACHE_HOME:-$HOME/.cache}"
mir_src="$cache_root/snek/mir/${hash}.rpkg.zst"
[ -f "$mir_src" ] || fail "host lacks cached MIR $mir_src (run 'just fetch kodecs_h264')"

# Stage a clean non-Git consumer repository with zero checked-in mir.rs or src/generated.
consumer="$work/consumer"
mkdir -p "$consumer/rattle/corpus" "$consumer/rattle/kodecs_h264/tests"
cp snek.toml "$consumer/snek.toml"
for part in mir proofs snek.toml specs src; do
	cp -R "rattle/kodecs_h264/$part" "$consumer/rattle/kodecs_h264/$part"
done
cp snek/tests/consumer/build.rs "$consumer/rattle/kodecs_h264/build.rs"
cp snek/tests/consumer/src/lib.rs "$consumer/rattle/kodecs_h264/src/lib.rs"
sed 's/"consumer"/"kodecs_h264"/' snek/tests/consumer/Cargo.toml >"$consumer/rattle/kodecs_h264/Cargo.toml"
cat >"$consumer/rattle/kodecs_h264/tests/answers.rs" <<'RS'
#[test]
fn answers() {
    let folder = std::path::PathBuf::from(std::env::var_os("ANSWERS").unwrap());
    let cases = std::fs::read_to_string(folder.join("cases.txt")).unwrap();
    let mut count = 0;
    for line in cases.lines() {
        let mut parts = line.split(' ');
        if parts.next() != Some("stream_cases") {
            continue;
        }
        let (case, answer) = (parts.next().unwrap(), parts.next().unwrap());
        let digit = |it: usize| u8::from_str_radix(&case[2 * it..2 * it + 2], 16).unwrap();
        let bytes: Box<[u8]> = (0..case.len() / 2).map(digit).collect();
        assert_eq!(kodecs_h264::stream_cases(&bytes).to_string(), answer, "{line}");
        count += 1;
    }
    assert!(count > 0, "stream_cases has no cases");
}
RS

# Stage local MIR stores for hermetic FOD testing (positive + corrupted negative control).
mkdir -p "$work/mir-store" "$work/bad-mir-store" "$work/bad-eval"
cp "$mir_src" "$work/mir-store/${hash}.rpkg.zst"
printf '{"corrupted":true}\n' | zstd -q -3 -T1 >"$work/bad-mir-store/${hash}.rpkg.zst"
printf '{"corrupted":true}\n' >"$work/bad-rpkg.json"

# Stage tampered consumer trees for offline sandbox negative controls.
cp -R "$consumer" "$work/tampered-rpkg"
other_hash=$(printf '%064d' 0 | tr '0' 'a')
sed "s/^${hash}  rpkg\\.json$/${other_hash}  rpkg.json/" \
	"$work/tampered-rpkg/rattle/kodecs_h264/mir/rpkg.sha256" >"$work/rpkg.tmp"
mv "$work/rpkg.tmp" "$work/tampered-rpkg/rattle/kodecs_h264/mir/rpkg.sha256"

cp -R "$consumer" "$work/tampered-sibling"
printf '\n# tampered\n' >>"$work/tampered-sibling/rattle/kodecs_h264/mir/cases.txt"

cp -R "$consumer" "$work/stale-source"
printf '\n// stale edit\n' >>"$work/stale-source/rattle/kodecs_h264/src/lib.rt"

# Stage invalid metadata fixtures for eval-time negative controls.
printf '%s  other.txt\n' "$hash" >"$work/bad-eval/missing-rpkg.sha256"
printf '%s  rpkg.json\n' "$(printf '%s' "$hash" | tr 'a-f' 'A-F')" >"$work/bad-eval/uppercase.sha256"
printf '%s  rpkg.json\n%s  rpkg.json\n' "$hash" "$hash" >"$work/bad-eval/duplicate.sha256"
printf 'repository = "kixel-ai/snek"\n' >"$work/bad-eval/no-mir-url.toml"

# Stage a minimal flake root (flake.nix, flake.lock, nix/, rust-toolchain.toml) so Nix
# never hashes or copies untracked build trees (such as .tmp/targets) into /nix/store.
mkdir -p "$work/flake"
cp flake.nix flake.lock rust-toolchain.toml "$work/flake/"
cp -R nix "$work/flake/nix"

# Copy the already-built snek binary so Nix does not run a cold buildRustPackage.
cp "$snek_bin" "$work/snek-bin"
chmod +x "$work/snek-bin"

nix_args=(
	--impure
	-f "$ours/snek/tests/nix_mir.nix"
	--arg flakeRoot "$work/flake"
	--arg work "$work"
	--arg consumer "$consumer"
	--argstr hash "$hash"
)

# 1. Pure evaluator positive + negative controls.
for attr in readHashDir readHashFile; do
	got=$(nix eval --raw "${nix_args[@]}" "$attr" 2>"$work/log") || fail "eval $attr"
	[ "$got" = "$hash" ] || fail "$attr returned $got, expected $hash"
done
got_url=$(nix eval --raw "${nix_args[@]}" readUrl 2>"$work/log") || fail "eval readUrl"
[ "$got_url" = "https://mir.moq.dev" ] || fail "readUrl returned $got_url"

for bad_attr in badMissingRpkg badUppercase badDuplicate badNoUrl badEmptyCache badBothMirArgs badRelativeCratePath; do
	if nix eval "${nix_args[@]}" "$bad_attr" >"$work/log" 2>&1; then
		fail "$bad_attr should have failed closed at eval time"
	fi
done

# 2. Fixed-output MIR fetch (positive + both cratePath forms + corrupted negative control).
fetched=$(nix build --no-link --print-out-paths "${nix_args[@]}" fetchedMir 2>"$work/log") || fail "fetchMir failed"
printf '%s  %s\n' "$hash" "$fetched" | sha256sum -c --quiet - || fail "fetchedMir digest mismatch"

fetched_rel=$(nix build --no-link --print-out-paths "${nix_args[@]}" fetchedMirRelative 2>"$work/log") || fail "fetchMir with relative cratePath failed"
[ "$fetched_rel" = "$fetched" ] || fail "fetchMir relative cratePath produced different output"

fetched_abs=$(nix build --no-link --print-out-paths "${nix_args[@]}" fetchedMirAbsolute 2>"$work/log") || fail "fetchMir with Nix path cratePath failed"
[ "$fetched_abs" = "$fetched" ] || fail "fetchMir Nix path cratePath produced different output"

if nix build --no-link "${nix_args[@]}" badFetchedMir >"$work/log" 2>&1; then
	fail "badFetchedMir must fail Nix FOD outputHash verification"
fi
grep -qiE "hash mismatch|fixed-output" "$work/log" || fail "badFetchedMir failed for unexpected reason"

# 3. Offline mkMirCache + emitRust (default omits mir.map, auto-fetch & both cratePath forms match, --map writes it, --size differs).
out_default=$(nix build --no-link --print-out-paths "${nix_args[@]}" emittedDefault 2>"$work/log") || fail "emitRust default failed"
for name in api.rs lib.rs mir.rs rt.rs simd.rs; do
	[ -f "$out_default/$name" ] || fail "emitRust default missing $name"
done
[ ! -e "$out_default/mir.map" ] || fail "emitRust default must omit mir.map"

for attr in emittedAuto emittedRelativePath emittedAbsolutePath; do
	out_variant=$(nix build --no-link --print-out-paths "${nix_args[@]}" "$attr" 2>"$work/log") || fail "$attr failed"
	diff -ru "$out_default" "$out_variant" >"$work/log" 2>&1 || fail "$attr differed from explicit mirCache"
done

out_map=$(nix build --no-link --print-out-paths "${nix_args[@]}" emittedMap 2>"$work/log") || fail "emitRust --map failed"
[ -s "$out_map/mir.map" ] || fail "emitRust map=true must write mir.map"

out_size=$(nix build --no-link --print-out-paths "${nix_args[@]}" emittedSize 2>"$work/log") || fail "emitRust --size failed"
if cmp -s "$out_default/mir.rs" "$out_size/mir.rs"; then
	fail "emitRust size=true produced identical mir.rs to speed"
fi

# 4. Offline consumer Cargo build & test (zero checked-in mir.rs, zero .git, network-disabled sandbox).
nix build --no-link "${nix_args[@]}" consumerOk >"$work/log" 2>&1 || fail "offline consumer Cargo test failed"

# 5. Fail-closed negative controls inside the offline sandbox (verify each fails for the expected reason).
expect_fail() {
	local attr=$1 expected=$2
	if nix build --no-link -L "${nix_args[@]}" "$attr" >"$work/log" 2>&1; then
		fail "$attr should have failed closed inside offline Nix sandbox"
	fi
	grep -qF -- "$expected" "$work/log" || fail "$attr failed without expected message: $expected"
}
expect_fail badMirCache "FAILED"
expect_fail emitTamperedRpkg "this host lacks the MIR of kodecs_h264"
expect_fail emitTamperedSibling "cases.txt"
expect_fail emitStaleSource "other sources than these"
expect_fail consumerTamperedRpkg "this host lacks the MIR of kodecs_h264"
expect_fail consumerStaleSource "other sources than these"

echo "nix_mir: all positive and negative controls passed on $system (tested only)"

# Offline Nix MIR helper test harness invoked by `snek/tests/nix_mir.sh`.
{
  flakeRoot,
  work,
  consumer,
  hash,
}:
let
  flake = builtins.getFlake ("path:" + toString flakeRoot);
  system = builtins.currentSystem;
  pkgs = import flake.inputs.nixpkgs { inherit system; };
  rustOverlay = import flake.inputs.quest.inputs.rust-overlay;
  pkgsRust = import flake.inputs.nixpkgs {
    inherit system;
    overlays = [ rustOverlay ];
  };
  toolchainSpec =
    (builtins.fromTOML (builtins.readFile (flakeRoot + "/rust-toolchain.toml"))).toolchain;
  rustToolchain = pkgsRust.rust-bin.fromRustupToolchain (toolchainSpec // { profile = "minimal"; });
  snekBinPath = builtins.path {
    path = work + "/snek-bin";
    name = "snek-bin";
  };
  snekPkg =
    pkgs.runCommand "snek-test-bin"
      {
        nativeBuildInputs = pkgs.lib.optionals pkgs.stdenv.hostPlatform.isLinux [ pkgs.patchelf ];
      }
      ''
        mkdir -p "$out/bin"
        cp ${snekBinPath} "$out/bin/snek"
        chmod 0755 "$out/bin/snek"
        ${pkgs.lib.optionalString pkgs.stdenv.hostPlatform.isLinux ''
          patchelf \
            --set-interpreter "$(cat "${pkgs.stdenv.cc}/nix-support/dynamic-linker")" \
            --set-rpath "${pkgs.stdenv.cc.cc.lib}/lib:${pkgs.glibc}/lib" \
            "$out/bin/snek"
        ''}
      '';
  consumerSrc = builtins.path {
    path = consumer;
    name = "snek-consumer-src";
  };
  tamperedRpkgSrc = builtins.path {
    path = work + "/tampered-rpkg";
    name = "snek-consumer-tampered-rpkg";
  };
  tamperedSiblingSrc = builtins.path {
    path = work + "/tampered-sibling";
    name = "snek-consumer-tampered-sibling";
  };
  staleSourceSrc = builtins.path {
    path = work + "/stale-source";
    name = "snek-consumer-stale-source";
  };
  mirStore = builtins.path {
    path = work + "/mir-store";
    name = "snek-mir-store";
  };
  badMirStore = builtins.path {
    path = work + "/bad-mir-store";
    name = "snek-bad-mir-store";
  };
  fetchedMir = flake.lib.fetchMir {
    inherit pkgs;
    src = consumerSrc;
    crate = "kodecs_h264";
    mirUrl = "file://${mirStore}";
  };
  fetchedMirRelative = flake.lib.fetchMir {
    inherit pkgs;
    src = consumerSrc;
    cratePath = "rattle/kodecs_h264";
    mirUrl = "file://${mirStore}";
  };
  fetchedMirAbsolute = flake.lib.fetchMir {
    inherit pkgs;
    cratePath = consumer + "/rattle/kodecs_h264";
    mirUrl = "file://${mirStore}";
  };
  badFetchedMir = flake.lib.fetchMir {
    inherit pkgs;
    src = consumerSrc;
    crate = "kodecs_h264";
    mirUrl = "file://${badMirStore}";
    name = "snek-bad-mir-test.rpkg.json";
  };
  mirCache = flake.lib.mkMirCache {
    inherit pkgs;
    mirs = [ fetchedMir ];
  };
  badMirCache = flake.lib.mkMirCache {
    inherit pkgs;
    mirs = [
      {
        sha256 = hash;
        path = builtins.path {
          path = work + "/bad-rpkg.json";
          name = "bad-rpkg.json";
        };
      }
    ];
  };
  emittedDefault = flake.lib.emitRust {
    inherit pkgs mirCache;
    snek = snekPkg;
    src = consumerSrc;
    crate = "kodecs_h264";
  };
  emittedAuto = flake.lib.emitRust {
    inherit pkgs;
    snek = snekPkg;
    src = consumerSrc;
    crate = "kodecs_h264";
    mirUrl = "file://${mirStore}";
    name = "snek-rs-kodecs_h264-auto";
  };
  emittedRelativePath = flake.lib.emitRust {
    inherit pkgs;
    snek = snekPkg;
    src = consumerSrc;
    crate = "kodecs_h264";
    cratePath = "rattle/kodecs_h264";
    mirUrl = "file://${mirStore}";
    name = "snek-rs-kodecs_h264-relpath";
  };
  emittedAbsolutePath = flake.lib.emitRust {
    inherit pkgs;
    snek = snekPkg;
    src = consumerSrc;
    crate = "kodecs_h264";
    cratePath = consumer + "/rattle/kodecs_h264";
    mirUrl = "file://${mirStore}";
    name = "snek-rs-kodecs_h264-abspath";
  };
  emittedMap = flake.lib.emitRust {
    inherit pkgs mirCache;
    snek = snekPkg;
    src = consumerSrc;
    crate = "kodecs_h264";
    map = true;
  };
  emittedSize = flake.lib.emitRust {
    inherit pkgs mirCache;
    snek = snekPkg;
    src = consumerSrc;
    crate = "kodecs_h264";
    size = true;
  };
  emitTamperedRpkg = flake.lib.emitRust {
    inherit pkgs mirCache;
    snek = snekPkg;
    src = tamperedRpkgSrc;
    crate = "kodecs_h264";
    name = "snek-rs-tampered-rpkg";
  };
  emitTamperedSibling = flake.lib.emitRust {
    inherit pkgs mirCache;
    snek = snekPkg;
    src = tamperedSiblingSrc;
    crate = "kodecs_h264";
    name = "snek-rs-tampered-sibling";
  };
  emitStaleSource = flake.lib.emitRust {
    inherit pkgs mirCache;
    snek = snekPkg;
    src = staleSourceSrc;
    crate = "kodecs_h264";
    name = "snek-rs-stale-source";
  };
  mkConsumerTest =
    name: src:
    pkgs.stdenv.mkDerivation {
      inherit name src;
      nativeBuildInputs = [
        rustToolchain
        snekPkg
        mirCache
      ];
      dontConfigure = true;
      buildPhase = ''
        runHook preBuild
        cd rattle/kodecs_h264
        test ! -e src/generated
        test ! -e .git
        if ! ANSWERS="$PWD/mir" CARGO_TARGET_DIR="$TMPDIR/target" cargo test --offline > "$TMPDIR/test.log" 2>&1; then
          cat "$TMPDIR/test.log" >&2
          exit 1
        fi
        grep -qF "test answers ... ok" "$TMPDIR/test.log"
        test ! -e src/generated
        out_gen=$(find "$TMPDIR/target/debug/build" -type d -name generated | head -n 1)
        test -n "$out_gen"
        test -f "$out_gen/mir.rs"
        test ! -e "$out_gen/mir.map"
        runHook postBuild
      '';
      installPhase = ''
        cp "$TMPDIR/test.log" "$out"
      '';
    };
in
{
  inherit
    flake
    fetchedMir
    fetchedMirRelative
    fetchedMirAbsolute
    badFetchedMir
    mirCache
    badMirCache
    emittedDefault
    emittedAuto
    emittedRelativePath
    emittedAbsolutePath
    emittedMap
    emittedSize
    emitTamperedRpkg
    emitTamperedSibling
    emitStaleSource
    ;
  consumerOk = mkConsumerTest "snek-consumer-offline-ok" consumerSrc;
  consumerTamperedRpkg = mkConsumerTest "snek-consumer-tampered-rpkg" tamperedRpkgSrc;
  consumerStaleSource = mkConsumerTest "snek-consumer-stale-source" staleSourceSrc;
  readHashDir = flake.lib.readMirHash (consumer + "/rattle/kodecs_h264");
  readHashFile = flake.lib.readMirHash (consumer + "/rattle/kodecs_h264/mir/rpkg.sha256");
  readUrl = flake.lib.readMirUrl consumer;
  badMissingRpkg = flake.lib.readMirHash (work + "/bad-eval/missing-rpkg.sha256");
  badUppercase = flake.lib.readMirHash (work + "/bad-eval/uppercase.sha256");
  badDuplicate = flake.lib.readMirHash (work + "/bad-eval/duplicate.sha256");
  badNoUrl = flake.lib.readMirUrl (work + "/bad-eval/no-mir-url.toml");
  badEmptyCache = flake.lib.mkMirCache { inherit pkgs; };
  badBothMirArgs = flake.lib.emitRust {
    inherit pkgs mirCache;
    snek = snekPkg;
    src = consumerSrc;
    crate = "kodecs_h264";
    mir = fetchedMir;
  };
  badRelativeCratePath = flake.lib.fetchMir {
    inherit pkgs;
    cratePath = "rattle/kodecs_h264";
    mirUrl = "file://${mirStore}";
  };
}

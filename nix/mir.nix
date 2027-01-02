# Reproducible offline Nix MIR fetching and `snek rs emit` helpers.
#
# Rattle proves 64-bit MIR; these Nix helpers, `mir2rs`, and Cargo/rustc builds
# are tested only and never extend the proof claim beyond that MIR.
#
# `mir/rpkg.sha256` hashes the decompressed `rpkg.json`, not the `.rpkg.zst`
# archive. `fetchMir` therefore downloads `<hash>.rpkg.zst`, decompresses it,
# and outputs `rpkg.json` as a flat fixed-output derivation whose `outputHash`
# equals `mir/rpkg.sha256` identically regardless of zstd compression settings.
{ self, lib }:
let
  isHex64 = s: builtins.isString s && builtins.match "[0-9a-f]{64}" s != null;

  isAbsoluteOrPath = p: builtins.isPath p || (builtins.isString p && lib.hasPrefix "/" p);

  joinPath =
    base: rel:
    if rel == "" then
      base
    else if builtins.isPath base then
      base + "/${rel}"
    else
      "${base}/${rel}";

  # Resolve an explicit `cratePath` to an absolute/Nix path, accepting either a
  # Nix/store path or a `src`-relative string (failing closed without `src`).
  resolveExplicitCratePath =
    src: cratePath:
    if isAbsoluteOrPath cratePath then
      cratePath
    else if builtins.isString cratePath then
      if src == null then
        throw "snek.lib: relative cratePath `${cratePath}` requires `src`"
      else
        joinPath src cratePath
    else
      throw "snek.lib: cratePath must be a path or relative string";

  # Read the lowercase 64-hex SHA-256 of `rpkg.json` from a crate directory or
  # a `mir/rpkg.sha256` file. Fails closed on missing, malformed, or duplicate entries.
  readMirHash =
    path:
    let
      file =
        if builtins.pathExists path && builtins.readFileType path == "directory" then
          joinPath path "mir/rpkg.sha256"
        else
          path;
      raw =
        if builtins.pathExists file then
          builtins.readFile file
        else
          throw "snek.lib.readMirHash: missing ${toString file}";
      lines = builtins.filter (line: line != "") (lib.splitString "\n" raw);
      parseLine =
        line:
        let
          m = builtins.match "^([0-9a-f]{64})  (.+)$" line;
        in
        if m == null then
          throw "snek.lib.readMirHash: invalid line in ${toString file}: ${line}"
        else
          {
            hash = builtins.elemAt m 0;
            name = builtins.elemAt m 1;
          };
      entries = map parseLine lines;
      rpkgEntries = builtins.filter (e: e.name == "rpkg.json") entries;
    in
    if builtins.length rpkgEntries != 1 then
      throw "snek.lib.readMirHash: expected exactly one rpkg.json entry in ${toString file}, found ${toString (builtins.length rpkgEntries)}"
    else
      (builtins.head rpkgEntries).hash;

  # Read `mir-url` from a repository root directory or a root `snek.toml` file.
  readMirUrl =
    path:
    let
      file =
        if builtins.pathExists path && builtins.readFileType path == "directory" then
          joinPath path "snek.toml"
        else
          path;
      manifest =
        if builtins.pathExists file then
          builtins.fromTOML (builtins.readFile file)
        else
          throw "snek.lib.readMirUrl: missing ${toString file}";
      url = lib.removeSuffix "/" (manifest.mir-url or "");
    in
    if url == "" then throw "snek.lib.readMirUrl: ${toString file} does not set mir-url" else url;

  # Check whether a crate directory's `snek.toml` selects `crate` via `[rs].package`.
  matchesRsPackage =
    dir: crate:
    let
      manifestFile = joinPath dir "snek.toml";
    in
    builtins.pathExists manifestFile
    && ((builtins.fromTOML (builtins.readFile manifestFile)).rs.package or null) == crate;

  # Resolve a crate name or relative folder (including `library.toml` folders)
  # under repository `src`. Matches crate directories by `snek.toml` so
  # `library.toml` members without their own `mir/rpkg.sha256` still resolve.
  resolveCratePath =
    src: crate:
    let
      isCrateDir = dir: builtins.pathExists (joinPath dir "snek.toml");
      directLibrary = joinPath src "${crate}/library.toml";
      directCrate = joinPath src "${crate}/snek.toml";
      rattleCrate = joinPath src "rattle/${crate}/snek.toml";
    in
    if builtins.pathExists directLibrary || builtins.pathExists directCrate then
      crate
    else if builtins.pathExists rattleCrate then
      "rattle/${crate}"
    else
      let
        rootManifestFile = joinPath src "snek.toml";
        patterns =
          if builtins.pathExists rootManifestFile then
            (builtins.fromTOML (builtins.readFile rootManifestFile)).crates or [ "rattle/*" ]
          else
            [ "rattle/*" ];
        fromPattern =
          pattern:
          if pattern == "." then
            lib.optional (isCrateDir src && matchesRsPackage src crate) ""
          else if lib.hasSuffix "/*" pattern then
            let
              parent = lib.removeSuffix "/*" pattern;
              parentPath = joinPath src parent;
            in
            if builtins.pathExists (joinPath src "${parent}/${crate}/snek.toml") then
              [ "${parent}/${crate}" ]
            else if builtins.pathExists parentPath && builtins.readFileType parentPath == "directory" then
              let
                entries = builtins.readDir parentPath;
                subdirs = lib.filterAttrs (_: kind: kind == "directory") entries;
                matched = lib.filterAttrs (
                  name: _:
                  let
                    dir = joinPath parentPath name;
                  in
                  isCrateDir dir && matchesRsPackage dir crate
                ) subdirs;
              in
              map (name: "${parent}/${name}") (builtins.attrNames matched)
            else
              [ ]
          else
            let
              dir = joinPath src pattern;
            in
            lib.optional (
              isCrateDir dir && (baseNameOf pattern == crate || matchesRsPackage dir crate)
            ) pattern;
        matches = lib.unique (lib.concatMap fromPattern patterns);
      in
      if builtins.length matches == 1 then
        builtins.head matches
      else if builtins.length matches > 1 then
        throw "snek.lib: ambiguous crate `${crate}` under ${toString src}: ${lib.concatStringsSep ", " matches}; pass cratePath explicitly"
      else
        throw "snek.lib: could not locate crate `${crate}` under ${toString src}; pass cratePath explicitly";

  # Shared fixed-output derivation primitive: downloads `<hash>.rpkg.zst`,
  # decompresses it with zstd, and outputs `rpkg.json` verified against `hash`.
  fetchMir =
    {
      pkgs,
      sha256 ? null,
      cratePath ? null,
      src ? null,
      crate ? null,
      mirUrl ? null,
      name ? null,
    }:
    let
      sourcesCount =
        (if sha256 != null then 1 else 0)
        + (if cratePath != null then 1 else 0)
        + (if crate != null then 1 else 0);
      _validSource =
        if sourcesCount != 1 then
          throw "snek.lib.fetchMir: specify exactly one of `sha256`, `cratePath`, or `crate` (with `src`)"
        else if crate != null && src == null then
          throw "snek.lib.fetchMir: `crate` requires `src`"
        else
          null;
      hash = builtins.seq _validSource (
        if sha256 != null then
          sha256
        else if cratePath != null then
          readMirHash (resolveExplicitCratePath src cratePath)
        else
          readMirHash (joinPath src (resolveCratePath src crate))
      );
      _validHash =
        if !isHex64 hash then
          throw "snek.lib.fetchMir: sha256 must be 64 lowercase hex characters, got `${toString hash}`"
        else
          null;
      baseUrl =
        if mirUrl != null then
          let
            trimmed = lib.removeSuffix "/" mirUrl;
          in
          if trimmed == "" then throw "snek.lib.fetchMir: `mirUrl` must not be empty" else trimmed
        else if src != null then
          readMirUrl src
        else
          throw "snek.lib.fetchMir: pass `mirUrl` or `src` containing root `snek.toml` with `mir-url`";
      url = "${baseUrl}/${hash}.rpkg.zst";
      drvName = if name != null then name else "snek-mir-${builtins.substring 0 12 hash}.rpkg.json";
    in
    builtins.seq _validHash (
      pkgs.stdenvNoCC.mkDerivation {
        name = drvName;
        outputHashAlgo = "sha256";
        outputHashMode = "flat";
        outputHash = hash;
        nativeBuildInputs = [
          pkgs.curl
          pkgs.zstd
          pkgs.cacert
        ];
        SSL_CERT_FILE = "${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt";
        impureEnvVars = lib.fetchers.proxyImpureEnvVars;
        preferLocalBuild = true;
        dontUnpack = true;
        dontConfigure = true;
        dontFixup = true;
        buildPhase = ''
          runHook preBuild
          curl --fail --location --silent --show-error --retry 3 --retry-delay 1 \
            ${lib.escapeShellArg url} \
            -o "$TMPDIR/package.rpkg.zst"
          zstd -d --stdout "$TMPDIR/package.rpkg.zst" > "$TMPDIR/rpkg.json"
          runHook postBuild
        '';
        installPhase = ''
          runHook preInstall
          cp "$TMPDIR/rpkg.json" "$out"
          runHook postInstall
        '';
        passthru = {
          sha256 = hash;
          inherit url;
        };
      }
    );

  # Collect the fetched MIR derivations for one crate or `library.toml` folder.
  # Accepts either a Nix/absolute path or a crate name / `src`-relative path.
  fetchCrateMirs =
    {
      pkgs,
      src ? null,
      crate,
      mirUrl ? null,
    }:
    let
      folder =
        if isAbsoluteOrPath crate then
          crate
        else if src == null then
          throw "snek.lib.mkMirCache: relative crate `${toString crate}` requires `src`"
        else
          joinPath src (resolveCratePath src crate);
      libraryFile = joinPath folder "library.toml";
    in
    if builtins.pathExists libraryFile then
      let
        manifest = builtins.fromTOML (builtins.readFile libraryFile);
        listed = manifest.crates or [ ];
        forEntry =
          entry:
          let
            memberDir =
              if src == null then
                throw "snek.lib.mkMirCache: library `${toString folder}` requires `src` to resolve member `${entry.crate}`"
              else
                joinPath src (resolveCratePath src entry.crate);
            hashFile = joinPath memberDir "mir/rpkg.sha256";
          in
          lib.optional (builtins.pathExists hashFile) (fetchMir {
            inherit pkgs src mirUrl;
            cratePath = memberDir;
          });
        fetched = lib.concatMap forEntry listed;
      in
      if fetched == [ ] then
        throw "snek.lib.mkMirCache: library `${toString folder}` has no listed crate with mir/rpkg.sha256"
      else
        fetched
    else
      [
        (fetchMir {
          inherit pkgs src mirUrl;
          cratePath = folder;
        })
      ];

  # Normalize a `fetchMir` derivation or `{ sha256, path }` attrset.
  normalizeMirSpec =
    item:
    let
      hash =
        item.sha256
          or (throw "snek.lib.mkMirCache: MIR entry must be a fetchMir derivation or { sha256, path }");
      path = item.path or item;
    in
    if !isHex64 hash then
      throw "snek.lib.mkMirCache: invalid sha256 `${toString hash}`"
    else
      {
        sha256 = hash;
        inherit path;
      };

  # Offline derivation that recompresses verified `fetchMir` outputs into a
  # read-only `$out/snek/mir/<hash>.rpkg.zst` store with a stdenv setup hook
  # that seeds a writable `$TMPDIR/snek-cache` and exports `XDG_CACHE_HOME`
  # for offline `snek rs emit`, `buildRustPackage`, `crane`, and `crate2nix`.
  mkMirCache =
    {
      pkgs,
      mirs ? [ ],
      src ? null,
      crates ? [ ],
      mirUrl ? null,
      name ? "snek-mir-cache",
    }:
    let
      _valid =
        if crates != [ ] && src == null && !builtins.all isAbsoluteOrPath crates then
          throw "snek.lib.mkMirCache: relative entries in `crates` require `src`"
        else
          null;
      fromCrates = builtins.seq _valid (
        lib.concatMap (
          crate:
          fetchCrateMirs {
            inherit
              pkgs
              src
              crate
              mirUrl
              ;
          }
        ) crates
      );
      allSpecs = map normalizeMirSpec (mirs ++ fromCrates);
      # Deduplicate by sha256 so shared MIR objects are compressed once.
      byHash = builtins.foldl' (
        acc: spec: if acc ? ${spec.sha256} then acc else acc // { ${spec.sha256} = spec; }
      ) { } allSpecs;
      uniqueSpecs = builtins.attrValues byHash;
      verifyCommands = lib.concatMapStringsSep "\n" (spec: ''
        printf '%s  %s\n' ${lib.escapeShellArg spec.sha256} ${lib.escapeShellArg "${spec.path}"} | sha256sum -c --quiet -
      '') allSpecs;
      packCommands = lib.concatMapStringsSep "\n" (spec: ''
        zstd -q -3 -T1 --stdout ${lib.escapeShellArg "${spec.path}"} > "$out/snek/mir/${spec.sha256}.rpkg.zst"
      '') uniqueSpecs;
    in
    if uniqueSpecs == [ ] then
      throw "snek.lib.mkMirCache: provide at least one MIR via `mirs` or `crates`"
    else
      pkgs.runCommand name
        {
          nativeBuildInputs = [ pkgs.zstd ];
          passthru = {
            hashes = builtins.attrNames byHash;
          };
        }
        ''
          mkdir -p "$out/snek/mir" "$out/nix-support"
          ${verifyCommands}
          ${packCommands}
          cat > "$out/nix-support/setup-hook" <<EOF
          _snekSetupMirCache() {
            if [ -n "\''${IN_NIX_SHELL:-}" ]; then
              return 0
            fi
            local cache="\''${SNEK_NIX_CACHE_HOME:-\''${TMPDIR:-\''${NIX_BUILD_TOP:-/tmp}}/snek-cache}"
            mkdir -p "\$cache/snek/mir"
            for obj in "$out"/snek/mir/*.rpkg.zst; do
              [ -e "\$obj" ] || continue
              ln -sf "\$obj" "\$cache/snek/mir/\$(basename "\$obj")"
            done
            export XDG_CACHE_HOME="\$cache"
          }
          _snekSetupMirCache
          EOF
        '';

  # Offline derivation that runs `snek rs emit` inside a network-disabled Nix
  # sandbox with fail-closed `mir/rpkg.sha256` and `mir/sources.sha256` checks.
  # Accepts any `snek` package (including `packages.snek` or LLVM-free `snek-rs`).
  emitRust =
    {
      pkgs,
      snek ? self.packages.${pkgs.stdenv.buildPlatform.system}.snek,
      src,
      crate,
      cratePath ? null,
      mir ? null,
      mirCache ? null,
      mirUrl ? null,
      size ? false,
      map ? false,
      exports ? [ ],
      name ? null,
    }:
    let
      _valid =
        if mir != null && mirCache != null then
          throw "snek.lib.emitRust: pass either `mir` or `mirCache`, not both"
        else
          null;
      resolvedMirCache = builtins.seq _valid (
        if mirCache != null then
          mirCache
        else if mir != null then
          mkMirCache {
            inherit pkgs;
            mirs = if builtins.isList mir then mir else [ mir ];
          }
        else
          mkMirCache {
            inherit pkgs src mirUrl;
            crates = [
              (if cratePath != null then resolveExplicitCratePath src cratePath else crate)
            ];
          }
      );
      drvName = if name != null then name else "snek-rs-${lib.strings.sanitizeDerivationName crate}";
      exportFlags = lib.concatMapStringsSep " " (e: "--export ${lib.escapeShellArg e}") exports;
    in
    builtins.seq _valid (
      pkgs.runCommand drvName
        {
          nativeBuildInputs = [
            snek
            resolvedMirCache
          ];
          passthru = {
            mirCache = resolvedMirCache;
          };
        }
        ''
          out_tmp="$TMPDIR/emitted"
          (
            cd ${lib.escapeShellArg "${src}"}
            snek rs emit ${lib.escapeShellArg crate} \
              --out "$out_tmp" \
              ${lib.optionalString size "--size"} \
              ${lib.optionalString map "--map"} \
              ${exportFlags}
          )
          mkdir -p "$out"
          cp -a "$out_tmp"/. "$out/"
        ''
    );
in
{
  inherit
    readMirHash
    readMirUrl
    fetchMir
    mkMirCache
    emitRust
    ;
}

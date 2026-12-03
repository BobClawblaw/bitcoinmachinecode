{
  description = "Bitcoin Machine Code (bmc) - deterministic reproducible build flake";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-24.11";
  };

  outputs = { self, nixpkgs }:
    let
      supportedSystems = [ "x86_64-linux" "aarch64-darwin" ];
      forAllSystems = f: nixpkgs.lib.genAttrs supportedSystems (system: f system);
    in {
      packages = forAllSystems (system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
        in {
          default = pkgs.stdenv.mkDerivation {
            pname = "bmcbitcoind";
            version = "0.9.0-rc1";
            src = ./.;

            nativeBuildInputs = [
              pkgs.gnumake
              pkgs.python3
            ] ++ pkgs.lib.optionals (system == "x86_64-linux") [
              pkgs.nasm
            ];

            SOURCE_DATE_EPOCH = "0";
            TZ = "UTC";
            LC_ALL = "C";
            ZERO_AR_DATE = "1";

            buildPhase = if system == "x86_64-linux" then ''
              make -C asm -j''${NIX_BUILD_CORES:-4} runtime daemon/bmc_wallet_cli \
                EXTRA_CFLAGS="-ffile-prefix-map=$(pwd)=/bmc -DBMC_BUILD_DATE=\\\"reproducible\\\" -DBMC_BUILD_TIME=\\\"00:00:00\\\" -frandom-seed=bmc" \
                EXTRA_LDFLAGS="-Wl,--build-id=none"
            '' else ''
              BMC_REPRO=1 BMC_PREFIX_MAP=$(pwd) bash port/osx/build_daemon.sh
              BMC_REPRO=1 BMC_PREFIX_MAP=$(pwd) bash port/osx/build_wallet_cli.sh
              BMC_REPRO=1 BMC_PREFIX_MAP=$(pwd) bash port/osx/build_tools.sh
            '';

            installPhase = ''
              mkdir -p $out/bin
              if [ -f asm/daemon/bmcbitcoind ]; then
                cp asm/daemon/bmcbitcoind asm/daemon/bmc_cli asm/daemon/bmc_wallet_cli $out/bin/
                for h in $(make -C asm --no-print-directory print-runtime-helpers); do
                  cp "asm/daemon/$h" $out/bin/
                done
              else
                cp port/osx/daemon_out/bmcbitcoind port/osx/daemon_out/bmc_wallet_cli $out/bin/
                for b in asm/daemon/bmc_*; do
                  [ -f "$b" ] && [ -x "$b" ] && cp "$b" $out/bin/
                done
              fi
            '';
          };
        });

      devShells = forAllSystems (system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
        in {
          default = pkgs.mkShell {
            packages = [
              pkgs.gnumake
              pkgs.python3
              pkgs.gcc
            ] ++ pkgs.lib.optionals (system == "x86_64-linux") [
              pkgs.nasm
            ];
          };
        });
    };
}

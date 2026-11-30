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
            version = "0.3.0";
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

            buildPhase = if system == "x86_64-linux" then ''
              make -C asm daemon/bmcbitcoind \
                EXTRA_CFLAGS="-ffile-prefix-map=$(pwd)=/bmc -DBMC_BUILD_DATE=\\\"reproducible\\\" -DBMC_BUILD_TIME=\\\"00:00:00\\\" -frandom-seed=bmc" \
                EXTRA_LDFLAGS="-Wl,--build-id=none"
            '' else ''
              BMC_REPRO=1 bash port/osx/build_daemon.sh
            '';

            installPhase = ''
              mkdir -p $out/bin
              if [ -f asm/daemon/bmcbitcoind ]; then
                cp asm/daemon/bmcbitcoind $out/bin/bmcbitcoind
              else
                cp port/osx/daemon_out/bmcbitcoind $out/bin/bmcbitcoind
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

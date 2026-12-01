{
  description = "flowmon — watch many packet captures along a data path at once";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    flake-utils.url = "github:numtide/flake-utils";
  };

  outputs = { self, nixpkgs, flake-utils }:
    flake-utils.lib.eachDefaultSystem (system:
      let
        pkgs = nixpkgs.legacyPackages.${system};

        mkFlowmon = p: extra: p.rustPlatform.buildRustPackage ({
          pname = "flowmon";
          version = "0.1.0";
          src = pkgs.lib.cleanSource ./.;
          cargoLock.lockFile = ./Cargo.lock;
          # util-linux: `script` gives the TUI test a pseudo-terminal, and `setsid` is used
          # by the capture wrapper. procps: `pkill`, for the `flowmon reap` test.
          nativeCheckInputs = [ pkgs.util-linux pkgs.procps ];
          # Gated tests (real tcpdump, docker) only run when asked for via env vars,
          # so the sandboxed build runs just the hermetic suite.
          meta = {
            description = "Watch many packet captures along a data path at once";
            license = with pkgs.lib.licenses; [ mit asl20 ];
            mainProgram = "flowmon";
          };
        } // extra);

        flowmon = mkFlowmon pkgs { };
      in {
        packages = {
          default = flowmon;
        } // pkgs.lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
          # Release binaries: statically linked (musl), so they run on any Linux. The
          # tests run in the default build.
          static = mkFlowmon pkgs.pkgsStatic { doCheck = false; };
        } // pkgs.lib.optionalAttrs (system == "x86_64-linux") {
          static-aarch64 = mkFlowmon pkgs.pkgsCross.aarch64-multiplatform.pkgsStatic {
            doCheck = false;
          };
        };

        devShells.default = pkgs.mkShell {
          packages = with pkgs; [
            cargo rustc rustfmt clippy rust-analyzer
            cargo-deny
            just
            # Used by gated integration tests and for local experimenting.
            tcpdump
            # The ssh tests start their own unprivileged sshd.
            openssh
          ];
        };
      });
}

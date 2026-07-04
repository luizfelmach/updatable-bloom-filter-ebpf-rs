{
  description = "ubf eBPF project dev shell";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    fenix = {
      url = "github:nix-community/fenix";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    flake-utils.url = "github:numtide/flake-utils";
  };

  outputs = { self, nixpkgs, fenix, flake-utils }:
    flake-utils.lib.eachDefaultSystem (system:
      let
        pkgs = import nixpkgs {
          inherit system;
          overlays = [ fenix.overlays.default ];
        };
      in
      {
        devShells.default = pkgs.mkShell {
          packages = with pkgs; [
            # Rust nightly with rust-src, required by aya-ebpf.
            # Keep this in sync with the LLVM version used by bpf-linker
            # (see the shellHook below).
            (pkgs.fenix.complete.withComponents [
              "cargo"
              "clippy"
              "rust-src"
              "rustc"
              "rustfmt"
            ])

            bpftools

            # LLVM/Clang used both by aya-build and by bpf-linker.
            # The current fenix nightly uses LLVM 22, so we pin the
            # system LLVM to the same major version.
            llvmPackages_22.llvm
            llvmPackages_22.clang
            llvmPackages_22.bintools

            pkg-config
          ];

          env = {
            # aya-build uses libclang to generate bindings
            LIBCLANG_PATH = "${pkgs.llvmPackages_22.libclang.lib}/lib";
          };

          shellHook = ''
            # Make sure cargo-installed binaries are available.
            export PATH="$HOME/.cargo/bin:$PATH"

            # bpf-linker must be built against the same LLVM major version
            # that rustc uses. The nixpkgs bpf-linker package is built
            # against the default nixpkgs rustc/LLVM and is therefore
            # incompatible with the fenix nightly toolchain above.
            # Install it from source with cargo instead.
            if ! command -v bpf-linker >/dev/null 2>&1; then
              echo "bpf-linker not found in PATH, installing with cargo..."
              cargo install bpf-linker
            fi
          '';
        };
      });
}

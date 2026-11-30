{
  description = "synxit core flake lib";
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";
  inputs.flake-utils.url = "github:numtide/flake-utils";

  outputs =
    {
      self,
      nixpkgs,
      flake-utils,
    }:
    flake-utils.lib.eachDefaultSystem (
      system:
      let
        pkgs = nixpkgs.legacyPackages.${system};
      in
      {
        formatter = pkgs.nixfmt-tree;
        devShells.default = pkgs.mkShell {
          buildInputs =
            with pkgs;
            [
              taplo
              rustc
              rust-analyzer
              rustfmt

              cargo
              clippy
              cargo-geiger
              cargo-supply-chain
              cargo-audit
              cargo-vet
            ];
        };
      }
    );
}

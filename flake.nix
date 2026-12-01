{
  description = "e2ee-store: building blocks for end-to-end encrypted web apps unlocked with passkeys";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.05";

  outputs =
    { self, nixpkgs }:
    let
      inherit (nixpkgs) lib;
      packagesFor = pkgs: {
        backend = pkgs.callPackage ./backend/package.nix { };
        sdk = pkgs.callPackage ./sdk/package.nix { };
      };
      # The systems CI runs every check on. The browser and VM checks pin this down: they need Chromium
      # and NixOS tests, so an untested system is not offered at all.
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];
      forAllSystems = f: lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
    in
    {
      # For an app's NixOS module and its VM test. Both take the module's (or the test's) `pkgs`, so a
      # host builds everything with its own nixpkgs.
      lib = {
        # `e2ee-store.lib.instance { inherit config lib pkgs; }` → { options, config, packages }.
        instance = import ./nix/lib.nix;
        # `e2ee-store.lib.instanceTest { inherit pkgs; instance; machineModules; extraTestScript; }`.
        instanceTest = import ./nix/tests/lib.nix;
      };

      # For consumers that want the packages in their own package set.
      overlays.default =
        final: _prev: lib.mapAttrs' (name: lib.nameValuePair "e2ee-store-${name}") (packagesFor final);

      packages = forAllSystems packagesFor;

      # The program on its own: the packages (building the backend runs the Rust suite), the SDK's unit
      # tests, the SDK in Chromium against the backend, and an instance in a VM, alone and with S3. With
      # `inputs.e2ee-store.inputs.nixpkgs.follows`, a consumer builds all of them with its own nixpkgs.
      # Lint is not here: it belongs to this repository's toolchain (`make lint`, run by CI).
      checks = forAllSystems (
        pkgs:
        let
          packages = self.packages.${pkgs.stdenv.hostPlatform.system};
        in
        packages
        // import ./nix/checks.nix {
          inherit pkgs;
          inherit (packages) backend;
        }
      );

      devShells = forAllSystems (pkgs: {
        default = pkgs.mkShell {
          inputsFrom = [ self.packages.${pkgs.stdenv.hostPlatform.system}.backend ];
          packages = [
            pkgs.clippy
            pkgs.rustfmt
            pkgs.rust-analyzer
            pkgs.sqlite
            # SDK unit tests
            pkgs.nodejs
            pkgs.gnumake
          ];
        };
      });
    };
}

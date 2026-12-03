# The checks besides the packages (building the backend runs the Rust suite). Each verifies the program on its own,
# on a minimal machine where it needs one, so a consumer reruns them as they are, with its own nixpkgs:
#
# - sdk-unit: the SDK's Node tests: the pure modules, the flows against a fake backend and authenticator, and the
#   format vectors.
# - browser: the flows in Chromium with PRF-capable virtual authenticators, against the backend package behind
#   socat, through the browser-test harness, with a stand-in app (sdk/test/browser). A sandboxed build, not a VM:
#   nothing needs the network.
# - vm: an instance (./lib.nix) in a VM (./tests/lib.nix), of a stand-in app (./tests/demo-module.nix).
# - vm-s3: the same instance offloading to S3: Garage behind nginx for TLS (./tests/s3.nix).
{
  pkgs,
  backend,
}:
let
  inherit (pkgs) lib;

  sdkSrc = lib.fileset.toSource {
    root = ../sdk;
    fileset = lib.fileset.unions [
      ../sdk/src
      ../sdk/test
    ];
  };

  browserSrc = lib.fileset.toSource {
    root = ../sdk;
    fileset = lib.fileset.unions [
      ../sdk/src
      ../sdk/testing
      ../sdk/test/browser
    ];
  };
in
{
  sdk-unit = pkgs.runCommand "e2ee-store-sdk-unit" { nativeBuildInputs = [ pkgs.nodejs ]; } ''
    cd ${sdkSrc}
    node --test "test/**/*.test.js"
    touch "$out"
  '';

  browser =
    pkgs.runCommand "e2ee-store-browser"
      {
        nativeBuildInputs = [
          (pkgs.python3.withPackages (p: [ p.playwright ]))
          pkgs.chromium
          pkgs.socat
        ];
        BACKEND_BIN = lib.getExe backend;
        PYTHONDONTWRITEBYTECODE = "1";
        # Chromium looks for fonts even headless; without a config it warns on every start.
        FONTCONFIG_FILE = pkgs.makeFontsConf { fontDirectories = [ pkgs.dejavu_fonts ]; };
      }
      ''
        export HOME="$TMPDIR"
        python ${browserSrc}/test/browser/test_flows.py
        python ${browserSrc}/test/browser/test_memory.py
        touch "$out"
      '';

  vm = import ./tests/lib.nix {
    inherit pkgs;
    instance = "demo";
    machineModules = [
      ./tests/demo-module.nix
      { services.demo.enable = true; }
    ];
    extraTestScript = ''
      with subtest("the app's static files are served"):
          assert "<title>e2ee-store demo</title>" in get("/", CLIENT)
    '';
  };

  vm-s3 = import ./tests/s3.nix { inherit pkgs; };
}

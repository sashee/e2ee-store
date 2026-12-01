# NixOS VM test of one app's instance (../lib.nix): the service, the socket's access control, the admin wrapper
# and the sandbox. An app runs it on its own instance, with its module and whatever configuration it wants around it:
#
#   e2ee-store.lib.instanceTest {
#     inherit pkgs;
#     instance = "notes";                        # services.notes, defined by machineModules
#     machineModules = [ <app module> { services.notes.enable = true; } ];
#     extraTestScript = ''…'';                   # optional; may use get(path, CLIENT)
#   }
#
# The app's options are at `services.<instance>`, as ../lib.nix has them. The harness adds only what the checks
# need: a user in the socket's group, one outside it, and curl.
{
  pkgs,
  instance,
  machineModules,
  extraTestScript ? "",
}:
pkgs.testers.runNixOSTest {
  name = instance;
  # GitHub's arm64 runners have no /dev/kvm, and NixOS tests require the `kvm` builder feature by default, so Nix
  # would refuse to run them there at all. Dropping the requirement only lets them schedule: QEMU still asks for KVM
  # first (accel=kvm:tcg) and Nix exposes /dev/kvm wherever the machine has it, so emulation (TCG, ~8x slower)
  # happens only where KVM is truly missing. x86 keeps the requirement, so a slow emulated run never happens by
  # accident.
  requiredFeatures.kvm = !pkgs.stdenv.hostPlatform.isAarch64;
  # So machine modules that set nixpkgs.config or overlays still evaluate.
  node.pkgsReadOnly = false;
  nodes.machine =
    { config, pkgs, ... }:
    {
      imports = machineModules;
      users.users.store-client = {
        isNormalUser = true;
        extraGroups = [ config.services.${instance}.group ];
      };
      users.users.store-outsider.isNormalUser = true;
      environment.systemPackages = [ pkgs.curl ];
    };

  testScript =
    { nodes, ... }:
    let
      cfg = nodes.machine.services.${instance};
    in
    ''
      NAME = "${instance}"
      SOCKET = "${cfg.socketPath}"
      # Storage backends need IP (backend SPEC §7.4); without them, only the Unix socket.
      FAMILIES = ${if cfg.storageBackends or { } != { } then ''{"AF_UNIX", "AF_INET", "AF_INET6"}'' else ''{"AF_UNIX"}''}
      STATE = f"/var/lib/{NAME}"
      CLIENT = "store-client"


      def get(path, user):
          return machine.succeed(
              f"su - {user} -c 'curl -sf --unix-socket {SOCKET} http://localhost{path}'"
          )


      def prop(name):
          return machine.succeed(f"systemctl show {NAME}.service -p {name} --value").strip()


      def wait_until_serving():
          machine.wait_for_unit(f"{NAME}.service")
          # Type=simple: the unit is active before the socket is bound.
          machine.wait_for_file(SOCKET)


      wait_until_serving()

      with subtest("the socket's group can reach the backend, nobody else can"):
          assert get("/healthz", CLIENT) == "ok"
          assert get("/", CLIENT) != "", "the app is served"
          machine.fail(
              f"su - store-outsider -c 'curl -sf --unix-socket {SOCKET} http://localhost/healthz'"
          )
          machine.fail(f"su - store-outsider -c 'ls /run/{NAME}'")

      with subtest("the admin wrapper runs as the service user"):
          out = machine.succeed(f"{NAME} user create alice")
          assert "Created user alice" in out, out
          assert "/#setup=" in machine.succeed(f"{NAME} setup-token create alice")
          machine.fail(f"su - {CLIENT} -c '{NAME} user list'")
          # The database and its WAL files belong to the service, or it can no longer write.
          foreign = machine.succeed(f"find {STATE} ! -user {NAME}").strip()
          assert foreign == "", f"files in {STATE} not owned by {NAME}:\n{foreign}"

      with subtest("data survives a restart"):
          machine.systemctl(f"restart {NAME}.service")
          wait_until_serving()
          assert "alice" in machine.succeed(f"{NAME} user list")
          assert get("/healthz", CLIENT) == "ok"

      with subtest("the sandbox applies and doesn't get in the way"):
          assert set(prop("RestrictAddressFamilies").split()) == FAMILIES, prop("RestrictAddressFamilies")
          assert prop("NoNewPrivileges") == "yes"
          assert prop("ProtectSystem") == "strict"
          assert prop("CapabilityBoundingSet") == ""
          assert prop("SystemCallFilter") != ""
          assert prop("NRestarts") == "0", f"restarted {prop('NRestarts')} times"
          journal = machine.succeed(f"journalctl -u {NAME}.service --no-pager")
          for marker in ["seccomp", "Operation not permitted", "SIGSYS", "signal=SYS"]:
              assert marker not in journal, f"{marker!r} in the journal:\n{journal}"
          # A directive in the wrong section is dropped with only a warning.
          ignored = machine.succeed("journalctl -b --no-pager | grep -F 'Unknown key' || true")
          assert NAME not in ignored, ignored

    ''
    + extraTestScript;
}

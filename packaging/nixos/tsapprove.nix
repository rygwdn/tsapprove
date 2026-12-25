# tsapprove — NixOS module (packaging copy; TSA-16).
#
# On NixOS, accounts, groups and systemd units are declarative: activation
# owns /etc/passwd, /etc/group and /etc/systemd/system, so anything
# `tsapprove setup` wrote there imperatively (useradd/groupadd, unit files
# copied into /etc/systemd/system, systemctl enable) would be clobbered by
# the next `nixos-rebuild switch`. Setup therefore detects NixOS
# (/etc/os-release ID=nixos) and instead emits this module — generated with
# the operator's values baked in — to
# /usr/local/share/tsapprove/nixos/tsapprove.nix. This checked-in copy is
# the same shape with options, for manual installs.
#
# Usage:
#
#   imports = [ ./tsapprove.nix ];   # or the emitted file's absolute path
#   services.tsapprove = {
#     enable = true;
#     fqdn = "auth-node.<tailnet>.ts.net";        # known after setup --login
#     policyIdentities = [ "you@example.com" ];   # first approver(s)
#     operator = "ryan";                          # optional: socket-group member
#     # binPath = "/usr/local/bin/tsapprove";     # default
#   };
#   # sudo nixos-rebuild switch
#
# Execution-context profile (TSA-16, SPEC §4): SAFE (default) below sets
# ProtectSystem=strict, PrivateTmp, RestrictAddressFamilies and the
# ReadOnlyPaths carve-outs. There is deliberately no relaxed option here:
# a host that needs the relaxed profile is a non-NixOS systemd host; on
# NixOS, delete those four lines (keeping the TRADE-OFF comment) if the
# strict sandbox genuinely breaks the service.
#
# Two-phase with setup: (1) import + rebuild creates the group/account with
# fqdn unset (services defined but not enabled); (2) re-run setup — it finds
# the declarative accounts, runs the login as the UI account, writes
# /etc/tsapprove/config.toml (0600 root, setup-owned, not Nix-generated),
# and re-emits the module with derived values; set fqdn/identities, rebuild
# again, restart the services, then `sudo tsapprove bootstrap enroll`.

{ config, lib, pkgs, ... }:

let
  cfg = config.services.tsapprove;
in
{
  options.services.tsapprove = {
    enable = lib.mkEnableOption "tsapprove (root approval daemon + tailnet UI)";

    binPath = lib.mkOption {
      type = lib.types.str;
      default = "/usr/local/bin/tsapprove";
      description = "Path of the tsapprove binary (install-constant location by default).";
    };

    fqdn = lib.mkOption {
      type = lib.types.str;
      default = "";
      description = "This host's *.ts.net name; empty until the setup login derives it. Services are enabled only once set.";
    };

    policyIdentities = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      description = "Tailnet login names admitted as approvers (policy.identities).";
    };

    operator = lib.mkOption {
      type = lib.types.str;
      default = "";
      description = "Optional existing login user added (declaratively) to the tsapprove socket group so `tsapprove sudo` works.";
    };
  };

  config = lib.mkIf cfg.enable {
    # Socket/approver group: owns the control socket (0660 root:tsapprove).
    users.groups.tsapprove = { };

    # Dedicated unprivileged UI account — mirror of the systemd User=/
    # Group= topology; never a login user, never a user unit.
    users.users.tsapprove-ui = {
      isSystemUser = true;
      group = "tsapprove";
      description = "tsapprove tailnet approval UI";
    };

    users.users.${cfg.operator}.extraGroups =
      lib.mkIf (cfg.operator != "") [ "tsapprove" ];

    systemd.services.tsapprove-daemon = {
      description = "tsapprove approval daemon";
      documentation = [ "file:///usr/local/share/doc/tsapprove/SPEC.md" ];
      after = [ "local-fs.target" ];
      wantedBy = lib.optional (cfg.fqdn != "") "multi-user.target";

      serviceConfig = {
        ExecStart = "${cfg.binPath} daemon -service -config /etc/tsapprove/config.toml";
        Restart = "on-failure";
        RestartSec = "5s";

        # /run/tsapprove root:tsapprove 0750 — never 0755: the directory
        # gates who may even attempt a socket connection.
        RuntimeDirectory = "tsapprove";
        RuntimeDirectoryMode = "0750";
        RuntimeDirectoryGroup = "tsapprove";
        StateDirectory = "tsapprove";
        StateDirectoryMode = "0700";

        NoNewPrivileges = false; # root by design: executes approved commands
        PrivateTmp = true;
        ProtectSystem = "strict";
        ProtectHome = true;
        ReadOnlyPaths = [ (builtins.dirOf cfg.binPath) "/etc/tsapprove" ];
        ProtectKernelTunables = true;
        ProtectControlGroups = true;
        RestrictAddressFamilies = [ "AF_UNIX" "AF_LOCAL" ];
        RestrictNamespaces = true;
        RestrictRealtime = true;
        LockPersonality = true;
        MemoryDenyWriteExecute = true;
        SystemCallArchitectures = "native";
        UMask = "0027";
      };
    };

    systemd.services.tsapprove-ui = {
      description = "tsapprove tailnet approval UI";
      after = [ "network.target" ];
      wantedBy = lib.optional (cfg.fqdn != "") "multi-user.target";

      serviceConfig = {
        User = "tsapprove-ui";
        Group = "tsapprove";
        ExecStart = "${cfg.binPath} ui -socket /run/tsapprove/control.sock -fqdn ${cfg.fqdn} -state-dir /var/lib/tsapprove-ui -policy-identities ${builtins.concatStringsSep "," cfg.policyIdentities}";
        Restart = "on-failure";
        RestartSec = "5s";

        StateDirectory = "tsapprove-ui";
        StateDirectoryMode = "0700";

        NoNewPrivileges = true;
        PrivateTmp = true;
        ProtectSystem = "strict";
        ProtectHome = "read-only";
        ReadOnlyPaths = [ (builtins.dirOf cfg.binPath) ];
        ProtectKernelTunables = true;
        ProtectControlGroups = true;
        RestrictAddressFamilies = [ "AF_UNIX" "AF_INET" "AF_INET6" ];
        RestrictNamespaces = true;
        RestrictRealtime = true;
        LockPersonality = true;
        MemoryDenyWriteExecute = true;
        SystemCallArchitectures = "native";
        UMask = "0027";
      };
    };
  };
}

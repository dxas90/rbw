# NixOS module for rbw-agent's virtual OpenPGP cards (`docs/gpg.md`):
# pcscd with vsmartcard's vpcd reader driver, whose slots connect to
# rbw-agent on 127.0.0.1 (vpcd's client mode: it opens no port itself).
# Each vpcd reader has two slots, on CHANNELID and CHANNELID + 1. Real card
# readers (a YubiKey) keep working through pcscd's ccid plugin.
#
# The user side is Home Manager's `programs.rbw.gpgCard.enable`, which
# turns the cards on in rbw's config and points scdaemon at pcscd.
_:
{
  config,
  lib,
  pkgs,
  ...
}:
let
  inherit (lib)
    mkEnableOption
    mkIf
    mkOption
    types
    ;
  cfg = config.programs.rbw.gpgCard;
  driver = "${pkgs.vsmartcard-vpcd}/var/lib/pcsc/drivers/serial/libifdvpcd.so";
  readers = (cfg.cards + 1) / 2;
  reader = i: ''
    FRIENDLYNAME "rbw ${toString i}"
    DEVICENAME 127.0.0.1:${toString (cfg.port + 2 * i)}
    LIBPATH ${driver}
    CHANNELID ${toString (cfg.port + 2 * i)}
  '';
in
{
  options.programs.rbw.gpgCard = {
    enable = mkEnableOption ''
      pcscd with vsmartcard's vpcd reader for rbw-agent's virtual OpenPGP
      cards (the vault's GPG keys for GnuPG)
    '';
    port = mkOption {
      type = types.port;
      default = 35963;
      description = ''
        The port of the first vpcd slot; it must match rbw's
        `gpgCard.port`.
      '';
    };
    cards = mkOption {
      type = types.ints.between 1 16;
      default = 2;
      description = ''
        How many cards (vpcd slots) to provide; it must match rbw's
        `gpgCard.cards`.
      '';
    };
  };

  config = mkIf cfg.enable {
    services.pcscd = {
      enable = true;
      readerConfigs = builtins.genList reader readers;
    };
  };
}

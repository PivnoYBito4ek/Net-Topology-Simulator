{
  description = "Net Topology Simulator (NTS) — симулятор сетей с открытым кодом";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  };

  outputs = { self, nixpkgs }:
    let
      systems = [ "x86_64-linux" ];
      forAllSystems = nixpkgs.lib.genAttrs systems;
    in
    {
      packages = forAllSystems (system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
        in
        {
          default = pkgs.rustPlatform.buildRustPackage {
            pname = "nts";
            version = "1.4.8";
            src = ./.;
            cargoLock = {
              lockFile = ./Cargo.lock;
            };
            nativeBuildInputs = [ pkgs.pkg-config ];
            buildInputs = with pkgs; [
              gtk3
              glib
              libxkbcommon
              mesa
              wayland
              zlib
            ];
            postInstall = ''
              install -Dm644 packaging/nts.desktop $out/share/applications/nts.desktop
              install -Dm644 assets/icon.png $out/share/icons/hicolor/512x512/apps/nts.png
            '';
            meta = with pkgs.lib; {
              description = "Net Topology Simulator (NTS) — альтернатива Cisco Packet Tracer с открытым кодом";
              license = licenses.gpl3Plus;
              mainProgram = "NTS";
              platforms = platforms.linux;
            };
          };
        });
    };
}

# Cléa, application de bureau

Une petite application qui ouvre ton instance Cléa dans sa propre fenêtre. Cléa reste
installée sur un serveur : l'application ne fait que s'y connecter.

Pas besoin de la compiler : le `.deb` et l'AppImage sont joints à chaque
[release](https://github.com/Citizenfive-fr/Clea/releases). Pour l'installer et l'utiliser,
voir le wiki :

- [App de bureau](https://github.com/Citizenfive-fr/Clea/wiki/App-de-bureau) : installer, premier lancement, raccourcis, connexions, désinstaller
- [Vérifier les téléchargements](https://github.com/Citizenfive-fr/Clea/wiki/Vérifier-les-téléchargements) : vérifier les signatures du .deb et de l'AppImage

## Compiler (Linux)

Il faut WebKitGTK 4.1, la version pour GTK 3 (`net-libs/webkit-gtk:4.1` sur Gentoo,
`libwebkit2gtk-4.1-dev` sur Debian et Ubuntu). La version pour GTK 4
(`webkit-gtk:6`, `webkitgtk-6.0`) ne convient pas.

```bash
cd desktop
cargo run              # lance l'application en mode développement
cargo test             # tests
```

Pour fabriquer l'AppImage et le paquet .deb, il faut aussi l'outil de Tauri :

```bash
cargo install tauri-cli --version "^2" --locked
cargo tauri build
```

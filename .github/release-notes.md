## Neu in 1.1.0

- **Shared Vaults:** Hosts, SSH-Schlüssel, Identitäten, Snippets und Forwards über eine verschlüsselte `.tpvault`-Datei in einem geteilten Ordner (iCloud, Dropbox, Nextcloud, SMB …) teilen, ohne Server. Master-Passwort plus optionale Schlüsseldatei (Argon2id + XChaCha20-Poly1305), Passwort optional im Schlüsselbund merken, Auto-Merge pro Eintrag bei gleichzeitigen Änderungen, Auto-Lock beim Beenden, bei Systemsperre (Win+L, macOS, Linux) und nach einstellbarer Leerlaufzeit.
- **Überarbeitetes Design:** bessere Kontraste (WCAG AA), sichtbare Tastaturfokus-Rahmen, reduzierte Bewegung, SFTP-Tabelle passt sich schmalen Fenstern an.

## Downloads

| System | Datei |
|---|---|
| Windows | `TerminalPlus_*_x64-setup.exe` (Installer), `TerminalPlus_*_x64_en-US.msi` oder `TerminalPlus_*_x64_portable.exe` (ohne Installation) |
| macOS | `TerminalPlus_*_universal.dmg` (Apple Silicon und Intel) |
| Linux | `.AppImage`, `.deb` oder `.rpm` |

## Hinweise

**macOS (nicht signiert):** Beim ersten Start mit der rechten Maustaste auf TerminalPlus klicken und „Öffnen“ wählen, oder im Terminal ausführen: `xattr -cr /Applications/TerminalPlus.app`

**Windows (SmartScreen):** Beim ersten Start „Weitere Informationen“ → „Trotzdem ausführen“ wählen. Die portable `.exe` benötigt die WebView2-Laufzeit, die in Windows 10 (ab 1803) und Windows 11 enthalten ist.

**Linux:** Zum sicheren Speichern von Passwörtern wird ein Secret-Service-Anbieter benötigt (z. B. GNOME Keyring oder KWallet).

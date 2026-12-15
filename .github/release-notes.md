## Neu in 1.3.1

- **Split-View mit bis zu 16 SSH-Sitzungen:** Sitzungen zu verschiedenen Servern laufen jetzt nebeneinander in einem Tab. „Split-View“ in der Host-Übersicht (oder „Alle Hosts im Split-View verbinden“ im Menü einer Gruppe) öffnet bis zu 16 Hosts gleichzeitig als Raster. Ein Bereich lässt sich außerdem mit einem anderen Host teilen (Rechtsklick → „Daneben mit anderem Host …“ / „Darunter mit anderem Host …“, Menü „Terminal“ oder ⇧⌥⌘D bzw. Strg+Umsch+H). „Im Raster anordnen“ verteilt alle Bereiche gleichmäßig.
- **Vault-Passwort wird nicht mehr gemerkt:** Die Option „Passwort im Schlüsselbund merken“ wurde entfernt. Das Vault-Passwort muss bei jedem Entsperren eingegeben werden. Früher gemerkte Passwörter werden beim Start automatisch aus dem Schlüsselbund gelöscht.

**Wichtig (seit 1.3.0):**
- Vaults werden beim ersten Entsperren mit 1.3.0 oder neuer automatisch auf das neue Format umgestellt (eine Sicherung bleibt lokal unter `vault-backups`). Danach können TerminalPlus 1.2.0 und älter den Vault nicht mehr öffnen. Bitte zuerst alle Geräte aktualisieren.
- YubiKey- und Smartcard-Unterstützung wurde noch nicht mit echter Hardware getestet. Lege für jeden Vault zusätzlich einen Passwort-Zugang als Notfallzugang an.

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

## Neu in 1.2.0

- **Automatische Updates:** TerminalPlus sucht beim Start und alle 6 Stunden nach einer neuen Version und installiert sie auf Wunsch selbst, ohne Administratorrechte (macOS-App, Windows-Setup und portable .exe, Linux-AppImage). Jedes Update ist signiert und wird vor der Installation geprüft. Abschaltbar unter Einstellungen → Updates.

**Hinweis:** Versionen bis 1.1.0 haben noch keinen Updater. Diese Version einmal manuell installieren, danach kommen Updates automatisch.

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

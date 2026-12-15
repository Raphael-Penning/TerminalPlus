## Neu in 1.3.0

- **Vault-Zugänge wie bei KeePass:** Ein Vault kann jetzt mehrere Zugänge (Schlüssel-Slots) haben: Passwort (optional mit Schlüsseldatei), YubiKey (HMAC-SHA1 Challenge-Response wie KeePassXC, beliebig viele pro Vault), Zertifikatsdatei (RSA ab 2048 Bit, EC P-256/P-384; zum Hinzufügen reicht das öffentliche Zertifikat) und Smartcard (PIV, auch YubiKey-PIV). Pro Zugang wählbar, ob zusätzlich ein eigenes Passwort nötig ist.
- **Zugänge verwalten:** Zugänge hinzufügen und entfernen, „Schlüssel erneuern“ sperrt entfernte Personen und alte Dateikopien endgültig aus.
- **Mehr Schutz:** Die Liste der Zugänge ist gegen Manipulation geschützt, und ein ausgetauschter Vault wird erkannt und nicht geöffnet.

**Wichtig:**
- Vaults werden beim ersten Entsperren mit 1.3.0 automatisch auf das neue Format umgestellt (eine Sicherung bleibt lokal unter `vault-backups`). Danach können TerminalPlus 1.2.0 und älter den Vault nicht mehr öffnen. Bitte zuerst alle Geräte aktualisieren.
- YubiKey- und Smartcard-Unterstützung wurde gegen simulierte Geräte und mit openssl geprüft, aber noch nicht mit echter Hardware getestet. Lege für jeden Vault zusätzlich einen Passwort-Zugang als Notfallzugang an.
- Linux: Für YubiKeys werden die udev-Regeln von Yubico benötigt, für Smartcards der Dienst `pcscd`.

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

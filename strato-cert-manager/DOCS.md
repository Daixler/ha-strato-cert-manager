# Strato Cert Manager

Let's-Encrypt-Zertifikate (inkl. Wildcard) über die **Strato DNS-01 Challenge**
ausstellen – mit optionaler **MFA/TOTP pro Konto** – und automatisch per
**SSH/SCP** auf Synology, QNAP, Home Assistant und OpenMediaVault verteilen.
Alles über die Weboberfläche konfigurierbar, mit Zeitplänen und manuellem
Auslösen.

## Funktionsweise

1. Pro Zertifikat wird `certbot certonly --manual --preferred-challenges dns`
   ausgeführt.
2. Die mitgelieferten Hook-Skripte loggen sich bei Strato ein (bei aktiver MFA
   wird der TOTP-Code aus dem hinterlegten Secret erzeugt), setzen den
   `_acme-challenge`-TXT-Eintrag, warten kurz und entfernen ihn nach der
   Validierung wieder.
3. Nach erfolgreicher Ausstellung werden die Artefakte erzeugt
   (`fullchain.pem`, `privkey.pem`, `cert.pem`, `chain.pem`, zusätzlich
   `bundle.pem` = Key+Fullchain und optional `cert.p12`) und per SCP auf jedes
   zugewiesene Zielsystem kopiert; danach läuft der optionale Reload-Befehl.

## Einrichtung in der Weboberfläche

### 1. Strato-Konto
*Strato-Konten → + Konto.* Benutzername/Kundennummer, Passwort und – falls in
diesem Konto MFA aktiv ist – Häkchen bei „MFA" setzen und **TOTP-Secret (Seed)**
sowie den **Gerätenamen** (exakt wie bei Strato hinterlegt) eintragen. Für
Konten ohne MFA bleibt das Häkchen leer. Mehrere Konten mit unterschiedlichen
Einstellungen sind möglich.

> Das TOTP-Secret ist der Seed (Base32), den Strato beim Einrichten der
> 2FA-App anzeigt – **nicht** der jeweils gültige 6-stellige Code.

### 2. Zielsysteme
*Zielsysteme → + Ziel.* Typ wählen (füllt sinnvolle Vorgaben für Pfade und
Reload-Befehl vor), Host/IP, SSH-Port, Benutzer und Auth-Methode angeben.
**SSH-Key wird empfohlen**: privaten Schlüssel einfügen und den zugehörigen
öffentlichen Schlüssel auf dem Zielsystem in `authorized_keys` hinterlegen.
Mit „Test" lässt sich die SSH-Verbindung prüfen.

Pro Ziel definierst du, welches Artefakt wohin kopiert wird, und optional einen
Reload-Befehl. Vorgaben:

| Typ | Standard-Reload | Hinweis |
|-----|-----------------|---------|
| **Synology** | `synosystemctl restart nginx` | Zielpfad `/usr/syno/etc/certificate/_archive/<ID>/…` – `<ID>` durch den Ordnernamen des Zertifikats ersetzen (siehe `INFO` Datei dort). |
| **QNAP** | `stunnel`/`Qthttpd` neu starten | nutzt `bundle.pem` als `stunnel.pem`. |
| **Home Assistant** | – | Häkchen „direkt in `/ssl` schreiben" nutzt das gemappte Volume ohne SSH. Danach HA neu starten/`reload`. |
| **OpenMediaVault** | `systemctl reload nginx` | Standardpfade `/etc/ssl/certs` und `/etc/ssl/private`. |
| **generic** | – | beliebiger Host. |

### 3. Zertifikat
*Zertifikate → + Zertifikat.* Konto wählen, Domains (eine pro Zeile, z.B.
`example.com` und `*.example.com`), ACME-E-Mail und die Zielsysteme ankreuzen.
Optional ein PKCS#12-Passwort, falls ein Ziel `cert.p12` benötigt.

Mit **„Test (Dry-Run)"** wird der gesamte Ablauf gegen das Let's-Encrypt-
Staging/Dry-Run geprüft, ohne ein echtes Zertifikat zu verbrauchen. **„Jetzt
erneuern"** stößt eine echte Ausstellung + Verteilung an.

### 4. Zeitplan
*Zeitpläne → + Zeitplan.* Cron-Ausdruck (`Min Std Tag Monat Wochentag`), z.B.
`30 3 * * 1` = jeden Montag 03:30. Certbot erneuert nur, wenn das Zertifikat
sich dem Ablauf nähert (`--keep-until-expiring`), ein wöchentlicher Lauf ist
also unproblematisch.

## Einstellungen
Schlüsseltyp (ECDSA empfohlen), Zeitzone und **Staging-Schalter** (zum Testen).
Beim ersten echten Lauf den Staging-Schalter wieder deaktivieren.

## Sicherheit
Alle Zugangsdaten (Strato-Passwort, **TOTP-Secret**, SSH-Key/-Passwort,
PKCS#12-Passwort) werden **verschlüsselt** im persistenten `/data`-Volume
abgelegt (Fernet/AES; Dateien zusätzlich mit Rechten `0600`). Für stärkeren
Schutz von Backups/Snapshots in den Add-on-Optionen das Feld **`secret_key`**
(Master-Passphrase) setzen — der Schlüssel wird dann daraus abgeleitet und liegt
nicht im Datenvolume.

SSH-Host-Keys werden beim ersten Verbinden in `/data/ssh/known_hosts` gepinnt.
Die Weboberfläche ist nur über das authentifizierte Home-Assistant-Ingress
erreichbar (kein offener Port). Details und Threat-Model: siehe `SECURITY.md`.

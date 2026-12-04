# Sicherheitsbetrachtung – Strato Cert Manager

Stand: Version 1.1.2

## Wartungsupdate (1.1.2)

Keine Änderung am Anwendungscode, nur Basis-Image und Abhängigkeiten:

| Komponente | Vorher | Jetzt | Anlass |
|------------|--------|-------|--------|
| Basis-Image (Alpine) | 3.19 (End-of-Life seit 01.11.2025) | 3.22 (Support bis 01.05.2027) | Wieder Sicherheitspatches für OpenSSL, OpenSSH, certbot und Python |
| Flask | 3.0.3 | 3.1.3 | CVE-2026-27205 (fehlender `Vary: Cookie`-Header) |
| requests | 2.32.3 | 2.34.2 | CVE-2024-47081 (`.netrc`-Leak), CVE-2026-25645 (`extract_zipped_paths()`) |
| APScheduler | 3.10.4 | 3.11.3 | Pflege, kein Advisory |
| beautifulsoup4 | 4.12.3 | 4.15.0 | Pflege, kein Advisory |
| pyotp | 2.9.0 | 2.12.4 | Pflege, kein Advisory |

Die drei genannten CVEs waren im Add-on nicht ausnutzbar (keine Flask-Session,
keine `.netrc` im Container, kein Aufruf von `extract_zipped_paths()`); die
Aktualisierung erfolgt vorsorglich.

Alpine 3.22 ist die letzte Version, für die Home Assistant Base-Images für
`armhf`, `armv7` und `i386` bereitstellt. Spätestens zum Support-Ende im Mai
2027 muss entschieden werden, ob diese Architekturen entfallen.

## Behobene Punkte aus dem Review (1.1.1)

| # | Befund | Maßnahme |
|---|--------|----------|
| 1 | `pkcs12_password` wurde – entgegen der Doku – **nicht** verschlüsselt gespeichert und unmaskiert an das UI zurückgegeben | In `SECRET_FIELDS` (Verschlüsselung at-rest, Platzhalter-Erhalt) und in die API-Redaktion aufgenommen; bestehende Klartextwerte werden beim nächsten Speichern verschlüsselt |
| 2 | Die API lauschte auf `0.0.0.0:8099` ohne Quell-Filter; andere Container im internen HA-Netz hätten die (unauthentifizierte) API erreichen können | `before_request`-Filter: Anfragen werden nur noch vom HA-Ingress-Gateway (`172.30.32.2`) bzw. localhost akzeptiert (Abschaltbar für lokale Entwicklung via `DISABLE_IP_FILTER=1`) |
| 3 | Client-seitig übermittelte Objekt-IDs wurden ungeprüft gespeichert und im UI in Inline-Event-Handler interpoliert (potenzielles Stored-XSS durch authentifizierte Nutzer) | Server-seitige ID-Validierung (`^[A-Za-z0-9_.-]{1,64}$`), ungültige Objekte werden mit HTTP 400 abgelehnt |

## Verschlüsselung der Zugangsdaten (neu in 1.1.0)

Alle als geheim eingestuften Felder werden **verschlüsselt** auf dem
`/data`-Volume abgelegt:

* Strato-Passwort und **TOTP-Secret**
* SSH-Privatschlüssel und SSH-Passwort der Zielsysteme
* PKCS#12-Export-Passwort

Verfahren: **Fernet** (AES-128 im CBC-Modus + HMAC-SHA256, aus der
`cryptography`-Bibliothek). Verschlüsselte Werte stehen mit dem Präfix
`enc::` in `config.json`; im Arbeitsspeicher werden sie nur bei Bedarf
entschlüsselt.

Schlüsselverwaltung (`crypto.py`):

* **Standard:** Beim ersten Start wird ein zufälliger 32-Byte-Schlüssel erzeugt
  und unter `/data/.keyfile` (Rechte `0600`) gespeichert.
* **Empfohlen:** In den Add-on-Optionen das Feld **`secret_key`** (Passphrase)
  setzen. Daraus wird der Schlüssel per **PBKDF2-HMAC-SHA256** (200 000
  Iterationen, Salt in `/data/.salt`) abgeleitet. Die Passphrase liegt dann in
  den Add-on-Optionen statt im Datenvolume — ein geleaktes `config.json` allein
  lässt sich damit **nicht** entschlüsseln.

### Threat-Model / Grenzen
Die Verschlüsselung schützt Geheimnisse in **Backups, Snapshots und
exportierten Konfigurationsdateien**. Sie schützt **nicht** gegen einen
Angreifer, der bereits Lesezugriff auf den laufenden Container/das Add-on hat —
dieser erreicht den Schlüssel genauso wie das Add-on selbst. Das ist bei
unbeaufsichtigtem, zeitgesteuertem Betrieb prinzipbedingt nicht vermeidbar
(der Dienst muss sich ohne Nutzerinteraktion anmelden können).

## Behobene Punkte aus dem Review (1.1.0)

| # | Befund | Maßnahme |
|---|--------|----------|
| 1 | Zugangsdaten lagen im Klartext in `config.json` | Fernet-Verschlüsselung at-rest (s.o.) |
| 2 | SSH-Passwort via `sshpass -p` war in der Prozessliste (`ps`) sichtbar | Umgestellt auf `sshpass -e` mit Übergabe per `SSHPASS`-Env |
| 3 | PKCS#12-Passwort via `-passout pass:` in der Argumentliste sichtbar | Umgestellt auf `-passout env:P12PASS` |
| 4 | TOTP-Code und Strato-`sessionID` wurden ins Log geschrieben | Debug-Ausgaben entfernt |
| 5 | Secrets wurden im UI im Klartext zurückgegeben | API maskiert Secret-Felder als `********`; Speichern mit Platzhalter lässt den Bestand unverändert |

## Bestehende Schutzmaßnahmen

* **Keine Netzwerk-Exposition:** Das Add-on veröffentlicht keinen Port
  (`ports:` fehlt bewusst). Die Weboberfläche ist ausschließlich über das
  **Home-Assistant-Ingress** erreichbar, das die Authentifizierung von Home
  Assistant erzwingt.
* **Kein `shell=True`:** Alle `ssh`/`scp`/`openssl`/`certbot`-Aufrufe nutzen
  Argumentlisten; es findet keine Shell-Interpolation von Eingaben statt. (Der
  vom Nutzer hinterlegte Reload-Befehl wird absichtlich als Remote-Kommando auf
  dessen eigenem Host ausgeführt.)
* **Dateirechte:** `config.json`, `.keyfile`, `.salt` und temporäre
  SSH-Keys werden mit `0600` geschrieben; temporäre Privatschlüssel liegen nur
  während eines Laufs vor und werden im `finally`-Block gelöscht.
* **Serialisierte Läufe:** Ein globaler Lock verhindert, dass parallele Läufe
  gleichzeitig Strato-Logins/TXT-Records bearbeiten.
* **Atomare Schreibvorgänge:** Konfiguration/State werden über eine
  `*.tmp`-Datei + `os.replace` geschrieben.

## Verbleibende Risiken & Empfehlungen

* **SSH Trust-On-First-Use:** Host-Keys werden beim ersten Verbinden akzeptiert
  (`StrictHostKeyChecking=accept-new`) und danach in `/data/ssh/known_hosts`
  gepinnt. Der allererste Verbindungsaufbau ist theoretisch MITM-anfällig.
  Empfehlung: Erst-Verbindung in einem vertrauenswürdigen Netz durchführen;
  bei Bedarf `known_hosts` vorab befüllen.
* **Least Privilege auf den Zielen:** Für die Verteilung möglichst einen
  dedizierten SSH-Benutzer mit Schlüssel-Auth und nur den nötigen Schreib-/
  Reload-Rechten verwenden – nicht `root`, wo es vermeidbar ist.
* **Run-Logs:** Die in `state.json` gespeicherten Lauf-Logs enthalten
  certbot-/SSH-Ausgaben (keine Passwörter/TOTP mehr), können aber Domain- und
  Pfadinformationen enthalten. Zugriff erfolgt nur über das authentifizierte
  Ingress.
* **CSRF:** Die API hat keine eigenen CSRF-Tokens; der Schutz beruht auf der
  Ingress-Authentifizierung von Home Assistant. Für den vorgesehenen
  Einsatzzweck (privates HA) ist das angemessen.
* **Staging zuerst:** Vor dem Produktivlauf den Staging-Schalter/Dry-Run nutzen,
  um Let's-Encrypt-Rate-Limits nicht mit Fehlversuchen zu verbrauchen.
* **Passphrase sichern:** Wird `secret_key` gesetzt und später verloren, sind
  die gespeicherten Geheimnisse nicht wiederherstellbar (dann neu eingeben).

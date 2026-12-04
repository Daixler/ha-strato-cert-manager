# Strato Cert Manager – Home Assistant Add-on

Ein Home-Assistant-Add-on, das Let's-Encrypt-Zertifikate (inkl. Wildcard) über
die **Strato DNS-01 Challenge** ausstellt – mit optionaler **MFA/TOTP pro
Strato-Konto** – und die Zertifikate automatisch per **SSH/SCP** auf mehrere
Hosts verteilt (Synology, QNAP, Home Assistant, OpenMediaVault, generisch).
Konfiguration, Zeitpläne und manuelles Auslösen erfolgen über eine
Weboberfläche (Ingress).

## Repo-Struktur

```
.
├── repository.yaml                 # macht das Repo zu einem Add-on-Store-Repo
└── strato-cert-manager/
    ├── config.yaml                 # Add-on-Manifest (Ingress, /ssl-Mapping)
    ├── icon.png                    # quadratisches App-Icon (Add-on-Liste)
    ├── logo.png                    # Wortmarke (Add-on-Store)
    ├── build.yaml                  # Base-Images je Architektur
    ├── Dockerfile
    ├── requirements.txt
    ├── run.sh                      # Entrypoint
    ├── DOCS.md                     # Doku-Tab im Add-on
    ├── SECURITY.md                 # Sicherheitsbetrachtung / Threat-Model
    └── rootfs/app/
        ├── server.py               # Flask-Web-UI + REST-API (Port 8099)
        ├── scheduler.py            # APScheduler (Cron)
        ├── certbot_runner.py       # Ausstellung + Verteilung je Zertifikat
        ├── distributor.py          # SSH/SCP-Verteilung + Reload, Ziel-Presets
        ├── store.py                # JSON-Persistenz in /data
        ├── certbotstratoapi.py     # Strato-Login + TXT-Record (Unlicense)
        ├── auth_hook.py            # certbot manual-auth-hook
        ├── cleanup_hook.py         # certbot manual-cleanup-hook
        └── templates/index.html    # Single-Page-UI
```

## Installation

1. Diesen Ordnerinhalt in ein **Git-Repository** legen (oder das Verzeichnis
   `strato-cert-manager/` nach `/addons/` auf dem Home-Assistant-Host kopieren
   für ein lokales Add-on).
2. Home Assistant → **Einstellungen → Add-ons → Add-on Store → ⋮ →
   Repositories** und die Repo-URL hinzufügen (entfällt beim lokalen Add-on).
3. **Strato Cert Manager** installieren und starten.
4. Über **„Weboberfläche öffnen"** die Konfiguration vornehmen
   (siehe `DOCS.md`).

> Repo-URL zum Hinzufügen als Add-on-Repository:
> `https://github.com/Daixler/ha-strato-cert-manager`

## Erste Schritte (Kurzfassung)

1. **Strato-Konto** anlegen (bei MFA: TOTP-Secret + Gerätename).
2. **Zielsystem(e)** anlegen (Typ wählen → Vorgaben; SSH-Key empfohlen; mit
   „Test" Verbindung prüfen).
3. **Zertifikat** anlegen (Konto + Domains + Ziele), zunächst per
   **Dry-Run** prüfen (Einstellungen → Staging aktiv), dann „Jetzt erneuern".
4. **Zeitplan** als Cron hinterlegen, z.B. wöchentlich.

## Technische Hinweise

- DNS-01-Challenge via `certbot certonly --manual` mit den Strato-Hooks; MFA
  wird über `pyotp` aus dem hinterlegten TOTP-Secret bedient.
- Persistenz unter `/data` (`config.json`, `state.json`, `letsencrypt/`,
  `ssh/`). Secrets mit Dateirechten `0600`.
- `/ssl` ist read-write gemappt, damit der Zieltyp *Home Assistant* das
  Zertifikat ohne SSH direkt ablegen kann.
- Verteilung nutzt die System-Tools `ssh`/`scp` (Key- oder Passwort-Auth via
  `sshpass`). Host-Keys werden beim ersten Verbinden in
  `/data/ssh/known_hosts` gepinnt.

## Credits

Die Strato-Web-Automatisierung (`certbotstratoapi.py`) basiert auf
[Buxdehuda/strato-certbot](https://github.com/Buxdehuda/strato-certbot)
(Unlicense / Public Domain).

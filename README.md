# Deskbook

Selbst gehostetes **Mehrbenutzer-Adressbuch für [RustDesk](https://rustdesk.com)**, mit Benutzerverwaltung, Gruppen, geteilten Adressbüchern und optionaler Zwei-Faktor-Anmeldung.

Deskbook läuft als eigene kleine Webanwendung neben deinem RustDesk-Server. Ein Klick auf **Verbinden** öffnet den installierten, offiziellen RustDesk-Client über einen `rustdesk://`-Link. Der Client muss dafür an keinem API-Server angemeldet sein, und am RustDesk-Server ändert sich nichts. Deskbook funktioniert mit dem offiziellen kostenlosen `rustdesk-server` (hbbs/hbbr) und Schlüsselpflicht (`-k`).

> Deskbook ist ein unabhängiges Projekt und steht in keiner Verbindung zu RustDesk oder Purslane Ltd.

> **Vorstellung mit Screenshots und Einrichtung** auf buschehome.de: [Deskbook, das Adressbuch für RustDesk](https://www.buschehome.de/rustdesk-adressbuch-deskbook/)

## Funktionen

- **Adressbücher**: Jeder Benutzer kann beliebig viele anlegen, umbenennen, löschen und an andere übertragen.
- **Teilen** mit einzelnen Benutzern oder ganzen Gruppen, wahlweise *Lesen* oder *Lesen & Schreiben*.
- **Einträge** mit RustDesk-ID, Name, Tags und Notiz. Sie lassen sich suchen und nach Tags filtern und in andere Adressbücher kopieren oder verschieben.
- **Verbinden / Dateien / ID kopieren** direkt aus der Liste, auch auf dem Handy mit installierter RustDesk-App.
- **Suche** über alle Adressbücher, auf die du Zugriff hast.
- **Import und Export** auf einer eigenen Seite je Adressbuch: CSV (Excel-kompatibel), Export zusätzlich als JSON.
- **Online-Status** der Geräte direkt vom eigenen RustDesk-Server (optional), mit Filter „Nur online“.
- **Eigenes Logo** mit Link zur eigenen Website (optional).
- **Rollen**:
  - *Administrator*: darf alles.
  - *Benutzer*: verwaltet eigene Bücher.
  - *Nur lesen*: kann nie etwas ändern.
- **Benutzergruppen** zum gemeinsamen Teilen.
- **Sicherheit**:
  - Passwort-Hashing mit scrypt und Sperre nach Fehlversuchen
  - optionale **2FA (TOTP)** mit Wiederherstellungscodes
  - „Angemeldet bleiben“
  - CSRF-Schutz und strenge Content-Security-Policy
  - keine externen Ressourcen
  - Container läuft ohne root-Rechte
- **Protokoll** aller Änderungen und Anmeldungen für Administratoren.
- Läuft im Hell- und Dunkelmodus, auf PC und Handy, und lässt sich als App anheften.

Passwörter für RustDesk-Verbindungen speichert Deskbook absichtlich nicht.

## Schnellstart mit Docker

```yaml
services:
  deskbook:
    image: ghcr.io/thomas-busche/deskbook:latest
    restart: unless-stopped
    environment:
      TZ: Europe/Berlin
      DESKBOOK_TRUST_PROXY: "1"
    # Härtung: nur lesbares Dateisystem, keine Zusatzrechte, Ressourcen begrenzt.
    read_only: true
    tmpfs:
      - /tmp
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    mem_limit: 256m
    pids_limit: 200
    logging:
      options:
        max-size: "10m"
        max-file: "3"
    volumes:
      - deskbook-data:/data
    ports:
      - "127.0.0.1:8080:8080"

volumes:
  deskbook-data:
```

```sh
docker compose up -d
docker compose logs deskbook | grep "Erster Administrator"
```

Beim ersten Start legt Deskbook den Benutzer `admin` mit einem zufälligen Passwort an. Es steht einmalig im Log und muss bei der ersten Anmeldung geändert werden. Alternativ setzt du es vorab mit `DESKBOOK_ADMIN_PASSWORD`.

Deskbook gehört **hinter einen Reverse Proxy mit HTTPS** (nginx, Caddy, Traefik, Plesk …). Ohne HTTPS funktionieren die Anmelde-Cookies nicht. Zum Ausprobieren ohne HTTPS gibt es `DESKBOOK_SECURE_COOKIES=0`.

### Beispiel nginx

```nginx
location / {
    client_max_body_size 2m;
    proxy_pass http://127.0.0.1:8080;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $remote_addr;
    proxy_set_header X-Forwarded-Proto $scheme;
}
```

Eine kommentierte Fassung mit optionaler Login-Bremse liegt in [`contrib/nginx/deskbook.conf`](contrib/nginx/deskbook.conf).

## Einstellungen

| Variable | Standard | Bedeutung |
|---|---|---|
| `DESKBOOK_TITLE` | `Deskbook` | Name in der Oberfläche und in der Authenticator-App |
| `DESKBOOK_TRUST_PROXY` | `0` | `1` hinter einem Reverse Proxy, damit Client-IP und HTTPS korrekt erkannt werden |
| `DESKBOOK_SECURE_COOKIES` | `1` | Cookies nur über HTTPS senden |
| `DESKBOOK_ADMIN_USERNAME` | `admin` | Name des ersten Administrators |
| `DESKBOOK_ADMIN_PASSWORD` | zufällig | Passwort des ersten Administrators (nur beim allerersten Start) |
| `DESKBOOK_SESSION_HOURS` | `12` | Höchstdauer einer Anmeldung ohne „Angemeldet bleiben“ |
| `DESKBOOK_REMEMBER_DAYS` | `30` | Dauer einer Anmeldung mit „Angemeldet bleiben“ |
| `DESKBOOK_PASSWORD_MIN_LENGTH` | `10` | Mindestlänge für Passwörter |
| `DESKBOOK_LOGIN_MAX_FAILS_USER` | `5` | Fehlversuche je Benutzer **und IP-Adresse** bis zur Sperre |
| `DESKBOOK_LOGIN_MAX_FAILS_USER_TOTAL` | `30` | Fehlversuche je Benutzer von allen Adressen zusammen bis zur Sperre |
| `DESKBOOK_LOGIN_MAX_FAILS_IP` | `20` | Fehlversuche je IP-Adresse bis zur Sperre |
| `DESKBOOK_LOGIN_WINDOW_MINUTES` | `15` | Zeitfenster und Dauer der Sperre |
| `DESKBOOK_SECRET_KEY` | generiert | Schlüssel für Sitzungen; sonst wird er in `/data/secret_key` erzeugt |
| `DESKBOOK_WORKERS` / `DESKBOOK_THREADS` | `2` / `4` | gunicorn-Prozesse und -Threads |
| `DESKBOOK_LOGO` | – | Pfad zu einem eigenen Logo; ohne Angabe wird `/data/logo.svg`, `.png`, `.webp` oder `.jpg` verwendet, falls vorhanden |
| `DESKBOOK_BRAND_URL` | – | Link unter dem Logo, z. B. `https://example.org` (nur http/https) |
| `DESKBOOK_BRAND_LABEL` | Hostname | Text des Links unter dem Logo |
| `DESKBOOK_RUSTDESK_HOST` | – | Vorgabe für die Adresse deines hbbs (Online-Status); in der Oberfläche änderbar |
| `DESKBOOK_RUSTDESK_PORT` | `21115` | Port für die Online-Abfrage (Hauptport von hbbs minus 1) |
| `DESKBOOK_AUDIT_RETENTION_DAYS` | `90` | Protokolleinträge nach so vielen Tagen automatisch löschen, `0` = nie; in der Oberfläche änderbar |
| `DESKBOOK_ACCESS_LOG` | `1` | `0` schaltet das Zugriffslog von gunicorn ab (sinnvoll hinter einem Reverse Proxy, der selbst protokolliert) |
| `TZ` | `Europe/Berlin` | Zeitzone für die Anzeige |

Alle Daten liegen in `/data`: die SQLite-Datenbank `deskbook.sqlite3`, `secret_key` und ein optionales Logo. Für ein Backup reicht dieses Verzeichnis.

### Eigenes Logo

Lege ein quadratisches Bild als `logo.png` (oder `.svg`, `.webp`, `.jpg`) in das Datenverzeichnis und starte den Container neu. Das Logo erscheint in der Seitenleiste, auf der Anmeldeseite und als Favicon. Mit `DESKBOOK_BRAND_URL` steht darunter ein Link zu deiner Website.

## Sicherheit

- Passwörter mit scrypt, optionale 2FA (TOTP) mit einmaligen Wiederherstellungscodes.
- Sitzungen werden serverseitig geführt: Abmelden macht ein kopiertes Cookie wertlos. Unter „Mein Konto“ siehst du alle angemeldeten Geräte und kannst sie einzeln oder alle anderen abmelden. Passwortwechsel und Ein- oder Ausschalten von 2FA melden alle anderen Geräte ab.
- Sperre nach Fehlversuchen je Benutzer und IP-Adresse, je IP-Adresse und je Benutzer insgesamt; auch die Passwortabfrage in angemeldeten Sitzungen ist begrenzt. Ein Fremder kann den echten Benutzer so nicht von dessen eigener Adresse aussperren.
- CSRF-Schutz für alle Formulare, strikte Content-Security-Policy, HSTS und `__Host-`-Cookie über HTTPS.
- Gegen massenhaftes Raten hilft zusätzlich fail2ban auf das Proxy-Log oder `limit_req` in nginx, siehe [Empfohlene Einrichtung](#empfohlene-einrichtung).
- `DESKBOOK_TRUST_PROXY=1` nur setzen, wenn genau ein Reverse Proxy davor die Client-Adresse setzt (nginx: `proxy_set_header X-Forwarded-For $remote_addr;`) und der Container-Port nicht öffentlich erreichbar ist.

## Empfohlene Einrichtung

Checkliste für den Betrieb im Internet, von wichtig nach optional:

1. **Nur über HTTPS erreichbar.** Container-Port an `127.0.0.1` binden (`"127.0.0.1:8080:8080"`), davor ein Reverse Proxy mit gültigem Zertifikat. `DESKBOOK_SECURE_COOKIES` bleibt auf `1`. Deskbook setzt dann selbst HSTS und ein `__Host-`-Cookie.
2. **Proxy richtig einstellen.** `DESKBOOK_TRUST_PROXY=1` und im Proxy `X-Forwarded-For $remote_addr` (überschreiben, nicht anhängen) sowie `X-Forwarded-Proto $scheme`. Nur so sieht Deskbook die echte Client-Adresse, und die Sperren je IP-Adresse greifen. Prüfen: Unter **Verwaltung → Protokoll** müssen nach einer Anmeldung die öffentlichen Adressen der Benutzer stehen, nicht die des Proxys.
3. **Uploads begrenzen.** `client_max_body_size 2m` im Proxy. CSV-Dateien sind klein; größere Anfragen werden vor der App abgewiesen.
4. **Container härten.** `read_only`, `tmpfs: /tmp`, `cap_drop: ALL`, `no-new-privileges`, `mem_limit` und `pids_limit` wie im [Schnellstart](#schnellstart-mit-docker). Deskbook läuft ohnehin als unprivilegierter Benutzer und schreibt nur nach `/data`.
5. **Erstes Passwort ändern, 2FA einschalten.** Das Startpasswort aus dem Log gilt nur für die erste Anmeldung. Alle Administratoren sollten unter **Mein Konto** die Zwei-Faktor-Anmeldung einschalten und die Wiederherstellungscodes sicher ablegen.
6. **fail2ban für die Anmeldeseite.** Deskbook sperrt nach Fehlversuchen schon selbst (siehe Tabelle oben, Standard 15 Minuten). fail2ban sperrt die angreifende Adresse zusätzlich komplett in der Firewall:
   ```sh
   cp contrib/fail2ban/filter.d/deskbook.conf /etc/fail2ban/filter.d/
   cp contrib/fail2ban/jail.d/deskbook.local  /etc/fail2ban/jail.d/
   # logpath in deskbook.local an das Access-Log des Proxys anpassen, dann testen:
   fail2ban-regex /var/log/nginx/access.log /etc/fail2ban/filter.d/deskbook.conf
   fail2ban-client -t && fail2ban-client reload
   fail2ban-client status deskbook
   ```
   Gezählt werden fehlgeschlagene Anmeldungen und 2FA-Codes (HTTP 401) sowie Anfragen während einer Sperre (HTTP 429). Vorgabe: 10 Fehlversuche in 10 Minuten sperren die Adresse für eine Stunde. Eigene feste Adressen gehören in `ignoreip`, sonst sperrt man sich bei Tippfehlern selbst aus. Eine Sperre gilt für Port 80/443 des ganzen Servers.
7. **Datenschutz: Protokolle begrenzen.** Das Protokoll enthält Benutzernamen und IP-Adressen. Deskbook löscht Einträge nach 90 Tagen (unter **Verwaltung → Einstellungen** änderbar), abgelaufene Anmeldungen und alte Fehlversuche räumt es selbst auf. Außerhalb von Deskbook: `DESKBOOK_ACCESS_LOG=0` und eine Größenbegrenzung für das Container-Log (`logging:` wie im Schnellstart); das Access-Log des Proxys rotiert in der Regel logrotate.
8. **Datensicherung.** Das Verzeichnis `/data` regelmäßig sichern, am besten auf einen anderen Rechner. Es enthält die Datenbank, `secret_key` und das Logo. Für eine konsistente Kopie bei laufendem Betrieb auf dem Host: `sqlite3 <datenverzeichnis>/deskbook.sqlite3 ".backup '/pfad/deskbook-$(date +%F).sqlite3'"` oder den Container kurz anhalten.
9. **Updates.** Neue Versionen erscheinen als Image `ghcr.io/thomas-busche/deskbook:<version>`. Eine feste Version statt `latest` eintragen, dann `docker compose pull && docker compose up -d`. Datenbankänderungen laufen beim Start automatisch; vorher `/data` sichern.
10. **Optional: Login-Bremse im Proxy.** nginx `limit_req` für `/login`, siehe [`contrib/nginx/deskbook.conf`](contrib/nginx/deskbook.conf).

### Hinweise für Plesk

- Subdomain anlegen, Zertifikat über **SSL/TLS-Zertifikate** (Let's Encrypt), unter **Apache & nginx** den Proxy-Modus von nginx ausschalten (nginx bedient die Seite allein) und die Regeln aus `contrib/nginx/deskbook.conf` als **Zusätzliche nginx-Anweisungen** eintragen, dort mit `location ~ ^/` statt `location /`.
- `client_max_body_size` gehört dort in den `location`-Block; auf Server-Ebene setzt Plesk den Wert bereits selbst.
- Das Access-Log liegt unter `/var/www/vhosts/system/<domain>/logs/proxy_access_ssl_log`.
- fail2ban: Die Plesk-Jails tragen ihre Aktion einzeln ein. Für `deskbook` deshalb die auskommentierte `action`-Zeile in `deskbook.local` aktivieren und mit `fail2ban-client reload --restart deskbook` laden, sonst meldet fail2ban „No actions were defined“ und sperrt nichts. Plesk zeigt den Jail in seiner Oberfläche nicht an; Status und Entsperren über `fail2ban-client status deskbook` und `fail2ban-client set deskbook unbanip <IP>`.
- Die Plesk-Firewall löscht beim Übernehmen von Regeln die iptables-Regeln von Docker. Danach `systemctl restart docker`, damit Container-Ports wie die von RustDesk wieder erreichbar sind.

## Online-Status

Den RustDesk-Server stellt ein Administrator unter **Verwaltung → Einstellungen** ein, mit Knopf „Verbindung testen“. Alternativ setzt `DESKBOOK_RUSTDESK_HOST` eine Vorgabe; eine Einstellung in der Oberfläche hat Vorrang. Ist ein Server eingetragen, zeigt Deskbook neben jedem Gerät einen grünen oder grauen Punkt und aktualisiert ihn alle 30 Sekunden. Deskbook stellt dafür dieselbe Online-Abfrage an hbbs wie der RustDesk-Client selbst (Port 21115, ohne Schlüssel und ohne Anmeldung). Das funktioniert mit dem offiziellen, kostenlosen `rustdesk-server`.

- „Online“ heißt: Der Client hat sich in den letzten 30 Sekunden bei deinem ID-Server gemeldet. Ob gerade jemand verbunden ist, ist daraus nicht ersichtlich.
- RustDesk darf auf einem anderen Server laufen. Deskbook muss nur dessen Port 21115 erreichen.
- Geräte, die einen anderen ID-Server benutzen, erscheinen immer als offline.
- Deskbook darf hbbs **nicht über Loopback** (`127.0.0.1`) erreichen: Verbindungen von dort behandelt hbbs auf Port 21115 als Admin-Konsole. Laufen beide als Container auf demselben Host, nutze z. B. `host.docker.internal`:

```yaml
    environment:
      DESKBOOK_RUSTDESK_HOST: host.docker.internal
    extra_hosts:
      - "host.docker.internal:host-gateway"
```

## Als App installieren

Deskbook lässt sich auf Handy und PC wie eine App installieren, mit eigenem Symbol und ohne Browserleiste:

- **Android (Chrome):** Seite öffnen, Menü ⋮ → „App installieren“ bzw. „Zum Startbildschirm hinzufügen“.
- **iPhone/iPad (Safari):** Teilen-Symbol → „Zum Home-Bildschirm“.
- **PC (Chrome/Edge):** Installieren-Symbol rechts in der Adressleiste.

Voraussetzung ist HTTPS. Der Service Worker speichert keine Adressbuchdaten auf dem Gerät, er zeigt ohne Verbindung nur einen Hinweis.

## RustDesk-Clients

Am Client stellst du nur wie gewohnt ID-Server, Relay-Server und Key deines Servers ein. Das Feld **API-Server bleibt leer**, eine Anmeldung im Client ist nicht nötig. Die Links öffnen den Client mit:

- `rustdesk://connection/new/<ID>`: Fernsteuerung
- `rustdesk://file-transfer/<ID>`: Dateiübertragung

Damit die Links funktionieren, muss RustDesk installiert sein. Die portable Version registriert das `rustdesk://`-Schema nicht.

## Import und Export

```csv
device_id;name;tags;note
401516225;Büro-PC;Büro, Windows;Arbeitszimmer
```

Trennzeichen `;` oder `,`. Nur `device_id` ist Pflicht; erkannt werden auch die Spaltennamen `id`, `alias`, `notiz` usw.

Auch der JSON-Export lässt sich wieder importieren, ebenso eine einfache Liste von Objekten mit denselben Feldern (`tags` als Text oder Liste). Mit „Vorhandene IDs überschreiben“ ändert der Import nur die Felder, die in der Datei vorkommen: Eine Datei mit nur `device_id` und `name` lässt Tags und Notizen unverändert.

## Entwicklung

```sh
python -m venv .venv
. .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements-dev.txt
pytest
DESKBOOK_DATA_DIR=./data DESKBOOK_SECURE_COOKIES=0 flask --app wsgi run --debug
```

Images für `linux/amd64` und `linux/arm64` baut GitHub Actions bei jedem Push auf `main` (`latest`) und bei Tags `v*` (z. B. `1.0.0`) und legt sie in der GitHub Container Registry ab.

## Lizenz

[MIT](LICENSE)

# SSL Certificate Checker

Ein Go-Programm zum Prüfen von SSL-Zertifikaten für eine Liste von Domains. Das Programm liest eine Liste von Domainnamen ein, prüft deren SSL-Zertifikate und zeigt an, wann die Zertifikate ablaufen und wie viele Tage noch verbleiben.

## Features

- Einlesen von Domainnamen aus einer Textdatei
- **Automatisches Abrufen von Domains über die Hetzner DNS API**
- Automatische Prüfung der SSL-Zertifikate
- Anzeige des Ablaufdatums und der verbleibenden Tage
- **Sortierung nach verbleibenden Tagen (längste zuerst)**
- **Caching der Ergebnisse für 24 Stunden**
- **Subdomain-Unterstützung: Automatische Prüfung gängiger Subdomains**
- **Wildcard-Zertifikatserkennung: Erkennt und zeigt Wildcard-Zertifikate (*.example.com)**
- Warnung für Zertifikate, die innerhalb eines konfigurierbaren Schwellenwerts ablaufen
- Farbcodierte Ausgabe für bessere Lesbarkeit
- Getrennte Ausgabe für Erfolge und Fehler
- Fehlerfilterung für erwartete Fehler
- Exit-Code 1 bei abgelaufenen oder bald ablaufenden Zertifikaten (für CI/CD-Integration)

## Installation

Voraussetzungen:
- Go 1.19 oder höher

```bash
# Repository klonen oder Dateien herunterladen
cd letsEncryptUpdateReminder

# Abhängigkeiten installieren
go mod download

# Programm kompilieren
go build -o cert-checker
```

## Verwendung

### Grundlegende Verwendung

```bash
./cert-checker
```

Verwendet standardmäßig die Datei `domains.txt` im aktuellen Verzeichnis.

### Mit Optionen

```bash
./cert-checker -file meine-domains.txt -port 443 -threshold 30
```

### Hetzner DNS API Integration

Das Programm kann Domains automatisch von Ihrem Hetzner DNS Account abrufen:

```bash
# Domains von Hetzner abrufen (Token aus Datei /etc/hetzner-dns-token)
./cert-checker -hetzner

# Domains von Hetzner abrufen mit explizitem Token
./cert-checker -hetzner -hetzner-token YOUR_API_TOKEN

# Domains aus Datei UND Hetzner kombinieren
./cert-checker -file domains.txt -hetzner
```

**Wichtig:** Wenn Hetzner verwendet wird, werden Subdomains automatisch aus den DNS-Records der Zonen ausgelesen. Die automatische Subdomain-Erweiterung wird für Hetzner-Domains nicht angewendet, da die echten Subdomains bereits aus den DNS-Records stammen.

**Token-Konfiguration:**

Das Hetzner API Token kann auf drei Arten bereitgestellt werden (in dieser Priorität):

1. **CLI-Parameter**: `-hetzner-token YOUR_TOKEN`
2. **Umgebungsvariable**: `HETZNER_API_TOKEN=YOUR_TOKEN`
3. **Datei**: `/etc/hetzner-dns-token` (Standard-Pfad)

**Hetzner API Token erstellen:**

1. Melden Sie sich in der [Hetzner Console](https://console.hetzner.com) an
2. Navigieren Sie zu "Access" → "API Tokens"
3. Erstellen Sie ein neues Token für die DNS API
4. Speichern Sie das Token sicher (es wird später nicht mehr angezeigt)

### Fehlerfilterung

Erwartete Fehler können gefiltert werden, damit sie nicht als kritische Fehler behandelt werden:

```bash
# Erwartete Fehler ignorieren (z.B. Zertifikatsverifizierungsfehler)
./cert-checker -ignore-errors "failed to verify certificate,unrecognized name"
```

Gefilterte Fehler werden nicht in der Ausgabe angezeigt und beeinflussen den Exit-Code nicht.

### Fehler komplett unterdrücken

Alle Fehler können komplett aus der Ausgabe entfernt werden:

```bash
# Alle Fehler verstecken
./cert-checker -hide-errors
```

Mit dieser Option werden Fehler weder angezeigt noch beeinflussen sie den Exit-Code. Nur erfolgreiche Prüfungen werden ausgegeben.

### Kommandozeilenoptionen

- `-file`: Pfad zur Domainliste (Standard: `domains.txt`)
- `-port`: Port für TLS-Verbindung (Standard: `443`)
- `-threshold`: Warnungsschwellenwert in Tagen (Standard: `30`)
- `-hetzner`: Domains von Hetzner DNS API abrufen
- `-hetzner-token`: Hetzner API Token (optional, siehe Token-Konfiguration oben)
- `-ignore-errors`: Komma-separierte Liste von Fehlermustern, die ignoriert werden sollen (z.B. `"failed to verify certificate,unrecognized name"`)
- `-hide-errors`: Alle Fehler komplett aus der Ausgabe entfernen
- `-no-cache`: Cache deaktivieren und frische Prüfung erzwingen
- `-exclude-subdomains`: Subdomains ausschließen (Subdomains sind standardmäßig eingeschlossen)
- `-workers`: Anzahl der parallelen Worker für Zertifikatsprüfung (Standard: 10, Maximum: 50)

### Caching

Das Programm speichert die Ergebnisse automatisch für 24 Stunden im `.cache/` Verzeichnis. Beim nächsten Aufruf mit denselben Domains, Port und Schwellenwert werden die gecachten Ergebnisse verwendet, was die Ausführung deutlich beschleunigt.

```bash
# Cache verwenden (Standard)
./cert-checker

# Cache deaktivieren für frische Prüfung
./cert-checker -no-cache
```

**Hinweis:** Der Cache wird automatisch nach 24 Stunden ungültig und gelöscht.

### Parallelisierung und Performance

Das Programm prüft Zertifikate parallel, um die Ausführungszeit deutlich zu reduzieren:

```bash
# Mit Standard-10 Workern (schnell)
./cert-checker

# Mit mehr Workern für sehr große Domain-Listen
./cert-checker -workers 20

# Mit weniger Workern bei langsamen Verbindungen
./cert-checker -workers 5
```

**Fortschrittsanzeige:** Während der Prüfung wird der Fortschritt angezeigt (z.B. "Checking certificates... 50/100 (50.0%)").

**Hinweis:** Die Anzahl der Worker ist auf maximal 50 begrenzt, um zu viele gleichzeitige Verbindungen zu vermeiden.

### Sortierung

Die Ergebnisse werden automatisch nach verbleibenden Tagen sortiert (längste zuerst), sodass Zertifikate mit der längsten Gültigkeit zuerst angezeigt werden.

### Subdomains

**Subdomains sind standardmäßig eingeschlossen!** Das Programm prüft automatisch gängige Subdomains für jede Domain:

```bash
# Prüft example.com sowie www.example.com, api.example.com, mail.example.com, etc. (Standard)
./cert-checker

# Subdomains ausschließen
./cert-checker -exclude-subdomains
```

Folgende Subdomains werden automatisch hinzugefügt: www, api, mail, ftp, blog, shop, admin, test, dev, staging, prod, app, cdn, static, assets, media, images, img, js, css, docs, help, support, forum, wiki, status, monitor, monitoring, grafana, prometheus, kibana, elastic, log, logs

### Wildcard-Zertifikate

Das Programm erkennt automatisch Wildcard-Zertifikate (z.B. `*.example.com`) und zeigt diese in der Ausgabe an:

- **Wildcard-Spalte**: Zeigt an, ob ein Wildcard-Zertifikat verwendet wird
- **Covers-Information**: Zeigt alle DNS-Namen, die vom Zertifikat abgedeckt werden

Beispiel:
```
Domain                                   Expiry Date          Days Remaining  Status     Wildcard       
example.com                              2026-01-15           44              OK         *.example.com
  └─ Covers: *.example.com, example.com
```

### Domain-Liste Format

Die Domain-Liste ist eine einfache Textdatei mit einer Domain pro Zeile:

```
# Kommentare beginnen mit #
google.com
github.com
example.com

# Leere Zeilen werden ignoriert
```

## Beispielausgabe

### Erfolgreiche Prüfungen

```
Checking SSL certificates...
================================================================================
Domain                                   Expiry Date         Days Remaining   Status    
--------------------------------------------------------------------------------
google.com                               2024-12-10          180              OK        
github.com                               2025-03-15          275              OK        
example.com                              2024-11-01          15               WARNING   
================================================================================
```

### Fehler (separat angezeigt)

Wenn Fehler auftreten, werden diese separat nach den erfolgreichen Prüfungen angezeigt:

```
Errors:
================================================================================
Domain                                   Error                                             
--------------------------------------------------------------------------------
invalid-domain.com                       connection refused                                
another-domain.com                       tls: failed to verify certificate                
================================================================================
```

### Zusammenfassung

```
Summary: Checked 5 domain(s) (3 successful, 2 errors)
⚠️  Some certificates will expire within 30 days!
⚠️  Some domains had unexpected errors!
```

## Exit-Codes

- `0`: Alle Zertifikate sind gültig und laufen nicht innerhalb des Schwellenwerts ab
- `1`: Mindestens ein Zertifikat ist abgelaufen oder läuft innerhalb des Schwellenwerts ab

## Tests

Das Projekt verwendet Test-Driven Development (TDD). Tests können mit folgendem Befehl ausgeführt werden:

```bash
# Alle Tests ausführen
go test ./...

# Tests mit Coverage
go test -cover ./...

# Tests mit ausführlicher Ausgabe
go test -v ./...
```

## Projektstruktur

```
letsEncryptUpdateReminder/
├── main.go                    # Hauptprogramm mit CLI-Interface
├── main_test.go              # Integrationstests
├── certchecker/
│   ├── certchecker.go        # Kernlogik zum Abrufen und Prüfen von Zertifikaten
│   └── certchecker_test.go   # Unit-Tests für die Zertifikatsprüfung
├── hetzner/
│   ├── hetzner.go            # Hetzner DNS API Integration
│   └── hetzner_test.go       # Tests für Hetzner API Integration
├── go.mod                    # Go-Modul-Definition
├── domains.txt               # Beispiel-Domainliste
└── README.md                 # Diese Dokumentation
```

## Entwicklung

### Code-Struktur

- `certchecker` Package: Enthält die Kernlogik für Zertifikatsprüfung
  - `CheckCertificate()`: Prüft ein einzelnes Zertifikat
  - `CheckCertificateWithThreshold()`: Prüft mit Schwellenwert
  - `ParseDomainList()`: Parst Domain-Listen
  - `CertificateInfo`: Struktur für Zertifikatsinformationen

- `hetzner` Package: Hetzner DNS API Integration
  - `NewHetznerClient()`: Erstellt einen neuen Hetzner API Client
  - `GetDomains()`: Ruft alle Domains (Zonen) von Hetzner ab
  - `GetToken()`: Löst Token aus verschiedenen Quellen auf (CLI, Env, File)

- `main` Package: CLI-Interface und Hauptprogramm
  - Liest Kommandozeilenargumente
  - Verarbeitet Domain-Liste (Datei und/oder Hetzner)
  - Entfernt Duplikate bei kombinierten Quellen
  - Gibt Ergebnisse formatiert aus

### Erweiterungen

Mögliche Erweiterungen:
- JSON/CSV Export der Ergebnisse
- Parallelisierung der Zertifikatsprüfung
- Konfigurationsdatei für erweiterte Einstellungen
- E-Mail-Benachrichtigungen bei ablaufenden Zertifikaten
- Web-Interface für die Anzeige der Ergebnisse
- Unterstützung für weitere DNS-Provider (Cloudflare, Route53, etc.)

## Lizenz

Dieses Projekt ist für den persönlichen Gebrauch bestimmt.




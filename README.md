# Automationsdriven Säkerhetsförbättring av Företagsinfrastruktur

Detta projekt är en del av examinationen i kursen *Shellscripting och Automation med Python*. Syftet är att automatisera säkerhetsrelaterade rutiner i Linux- och Windows-miljöer samt att analysera säkerhetsloggar för att identifiera avvikelser och generera rapporter.

Projektet består av tre fristående skript – ett i Bash, ett i PowerShell och ett i Python – som tillsammans utgör ett regelbaserat detektionssystem.

---

## Översikt

| Skript | Språk | Miljö | Roll |
|---|---|---|---|
| `bash/security_audit.sh` | Bash | Linux | Säkerhetsrevision av filrättigheter, loggar, portar och auditd |
| `powershell/Invoke-SecurityAudit.ps1` | PowerShell | Windows | Kontroll av privilegierade konton, brandvägg, granskningspolicy, körningspolicy och signatur |
| `python/security_analyzer.py` | Python | Plattformsoberoende | Analys av loggdata, burst-detektion, rapportgenerering (TXT, HTML, PDF) samt Tkinter-GUI |

---

## Mappstruktur
Security-automation/
├── bash/
│ └── security_audit.sh
├── powershell/
│ └── Invoke-SecurityAudit.ps1
├── python/
│ └── security_analyzer.py
├── logs/ # körloggar från skripten
├── reports/ # genererade rapporter (TXT, HTML, PDF)
├── docs/ # teknisk dokumentation
└── README.md



---

## Krav och lösning per skript

### Bash – `bash/security_audit.sh`

**Uppgiftens krav:**
- Genomföra minst en säkerhetskontroll
- Innehålla strukturerad felhantering
- Logga output i en fil
- Följa best practice för shellscript

**Vad skriptet gör:**
- Kontrollerar filrättigheter på känsliga filer (`/etc/passwd`, `/etc/shadow`, `/etc/sudoers`, `/etc/ssh/sshd_config`)
- Söker efter world-writable filer i `/etc`, `/var` och aktuell katalog
- Analyserar `/var/log/auth.log` för misslyckade inloggningar och topp-5 IP-adresser
- Verifierar auditd-regler och söker efter privilegierade kommandon
- Listar lyssnande TCP-portar
- Stödjer `--dry-run`, `--log-dir` och `--report-dir`

**Säkerhetsmönster:**
- `set -Eeuo pipefail` och `shopt -s inherit_errexit` för strikt felhantering
- `SCRIPT_DIR` via `BASH_SOURCE[0]` för att förhindra relativ sökvägskapning
- `trap cleanup EXIT` för felkodshantering
- Citerade variabler och `IFS=$'\n\t'`
- `umask 077` för skyddade loggfiler
- `find ... -print0` + `while read -d ''` för filnamn med mellanslag

**Koppling till ramverk:**
- CIS Control 4 (Secure Configuration)
- CIS Control 8 (Audit Log Management)
- NIST Detect

---

### PowerShell – `powershell/Invoke-SecurityAudit.ps1`

**Uppgiftens krav:**
- Automatisera minst en säkerhetsrelaterad funktion
- Inkludera validering, felhantering och beskrivande loggning
- Använda moduler eller cmdlets strukturerat

**Vad skriptet gör:**
- Listar medlemmar i lokala administratörsgruppen
- Identifierar inaktiva lokala konton
- Kontrollerar brandväggsprofiler (Domain, Private, Public)
- Läser granskningspolicy via `auditpol`
- Kontrollerar körningspolicy (`Get-ExecutionPolicy -List`)
- Verifierar skriptets signatur (`Get-AuthenticodeSignature`)

**Säkerhetsmönster:**
- `$ErrorActionPreference = 'Stop'` och `Set-StrictMode -Version Latest`
- `try/catch` kring varje kontroll
- Undviker `Invoke-Expression`
- Parametrisering med `[CmdletBinding(SupportsShouldProcess = $true)]`
- `-WhatIf`-stöd för säkerhetsdesign
- Loggning med tidsstämplar till fil och terminal

**Koppling till ramverk:**
- CIS Control 5 (Account Management)
- CIS Control 6 (Access Control)
- CIS Control 8 (Audit Log)
- NIS2 Art. 21 (incidenthantering, åtkomstkontroll, baslinjesäkerhet)

---

### Python – `python/security_analyzer.py`

**Uppgiftens krav:**
- Bearbeta säkerhetsdata (loggfiler)
- Producera en analys (identifiering av anomalier, sammanställning av risker)
- Generera en rapport
- Följa strukturerad kodstandard med funktioner och tydlig dokumentation

**Vad skriptet gör:**
- Läser loggfil och identifierar misslyckade inloggningar
- Extraherar IP-adresser och räknar topp-5
- Detekterar burst-mönster (≥10 misslyckade inloggningar inom 5 minuter per IP)
- Beräknar risknivå (HÖG/MEDEL/LÅG)
- Genererar rapport i tre format: TXT, HTML och PDF
- Föreslår rekommenderade åtgärder baserat på analysresultat
- Tillhandahåller ett lokalt Tkinter-GUI med mörkt SOC-tema

**Säkerhetsmönster:**
- `argparse` för kommandoradsparametrar
- `logging` till fil och terminal
- `html.escape()` för att förhindra HTML-injektion
- `secrets.token_hex()` för rapport-ID
- Inga `eval`, `exec` eller `pickle` för extern data
- Tkinter-GUI exponerar ingen port och kräver ingen webbserver

**Koppling till ramverk:**
- NIST Detect (analys av potentiellt skadliga händelser)
- CIS Control 8 (Audit Log Management)
- NIS2 Art. 21 (incidenthantering)

---

## Användning

### Bash

```bash
cd bash
chmod +x security_audit.sh
./security_audit.sh --dry-run
<div align="center">

<img src="docs/images/banner.png" alt="CYBER GUARDIAN">

# CYBER GUARDIAN

**Sicherheit im lokalen Netzwerk, auf Deutsch, Englisch und Arabisch**

**Developed & Engineered by Ayham Alwdy** · [ayhamalwdy.online](https://ayhamalwdy.online/)

[![Tests](https://github.com/ayhamalwdy2024/CYBER-GUARDIAN/actions/workflows/tests.yml/badge.svg)](https://github.com/ayhamalwdy2024/CYBER-GUARDIAN/actions/workflows/tests.yml) [![Release](https://img.shields.io/github/v/release/ayhamalwdy2024/CYBER-GUARDIAN?color=d2a53c)](https://github.com/ayhamalwdy2024/CYBER-GUARDIAN/releases/latest) ![Platforms](https://img.shields.io/badge/Windows%20%7C%20Linux%20%7C%20Kali%20%7C%20Termux-d2a53c) ![License](https://img.shields.io/badge/License-MIT-lightgrey)

**[English](README.md) · [العربية](README.ar.md) · Deutsch · [Download für Windows](https://github.com/ayhamalwdy2024/CYBER-GUARDIAN/releases/latest/download/CyberGuardian.exe)**

</div>

CYBER GUARDIAN zeigt, welche Geräte in Ihrem Netzwerk sind, welche Dienste sie anbieten und wie Sie sie sicherer machen. Alles bleibt auf Ihrem Computer.

## Funktionen

- **Geräteerkennung:** Adresse, Name, Hersteller und offene Ports
- **IP-Kameras:** weist auf Geräte hin, die wie eine Kamera antworten, und nennt den Grund
- **Sicherheitsbewertung:** bewertet riskante Dienste wie Telnet oder VNC und erklärt, was zu tun ist
- **Überwachung:** Datenverkehr dieses Computers und Scan-Verlauf
- **Berichte:** PDF, CSV und JSON in der gewählten Sprache
- **Sprachen:** Deutsch, Englisch und Arabisch von rechts nach links, sofort umschaltbar

## Bilder

Die Bilder zeigen die eingebauten Beispieldaten, kein echtes Netzwerk.

| Übersicht | Auf Arabisch |
|:---:|:---:|
| <img src="docs/images/dashboard-en.png" width="460" alt="Übersicht"> | <img src="docs/images/dashboard-ar.png" width="460" alt="Auf Arabisch"> |
| **Sicherheitsbewertung** | **Geräteerkennung** |
| <img src="docs/images/security-de.png" width="460" alt="Sicherheitsbewertung"> | <img src="docs/images/devices-en.png" width="460" alt="Geräteerkennung"> |

## Installation

### Windows 10 und 11: ohne Installation

> [!IMPORTANT]
> Laden Sie das Programm **nur mit Google Chrome oder Opera herunter, nicht mit Microsoft Edge**. Edge hält die Datei eventuell zurück, weil sie neu ist und keine kostenpflichtige Signatur hat.

1. Öffnen Sie diese Seite in Chrome oder Opera und laden Sie [**CyberGuardian.exe**](https://github.com/ayhamalwdy2024/CYBER-GUARDIAN/releases/latest/download/CyberGuardian.exe) herunter.
2. Doppelklicken Sie darauf. Die App öffnet sich in einem eigenen Fenster. Danach finden Sie **Cyber Guardian** auch im Startmenü und auf dem Desktop.
3. Zum Beenden schließen Sie das Fenster. Das Programm endet kurz danach selbst.

Windows zeigt beim ersten Start eventuell eine Warnung, weil die Datei keine kostenpflichtige Signatur hat. Wählen Sie **Weitere Informationen** und dann **Trotzdem ausführen**. Fragt die Firewall beim Scan, erlauben Sie nur private Netzwerke.

### Kali, Debian und Ubuntu

```bash
sudo apt update && sudo apt install -y git python3
git clone https://github.com/ayhamalwdy2024/CYBER-GUARDIAN.git
cd CYBER-GUARDIAN
python3 app.py
```

### Andere Linux-Systeme und macOS

Sie benötigen nur Python 3.9 oder neuer.

```bash
git clone https://github.com/ayhamalwdy2024/CYBER-GUARDIAN.git
cd CYBER-GUARDIAN
python3 app.py
```

### Termux (Android)

```bash
pkg update && pkg install -y git python
git clone https://github.com/ayhamalwdy2024/CYBER-GUARDIAN.git
cd CYBER-GUARDIAN
python app.py
```

Öffnen Sie `http://127.0.0.1:8787` im Browser des Telefons, falls die Seite nicht von selbst erscheint.

**Ohne Git:** [ZIP-Datei](https://github.com/ayhamalwdy2024/CYBER-GUARDIAN/archive/refs/heads/main.zip) herunterladen  
**Aktualisieren:** `git pull` oder neue EXE laden  
**Entfernen:** unter Windows zuerst in den Einstellungen „Symbole entfernen“ wählen, dann Programm und den Ordner `.cyber-guardian` im Benutzerordner löschen

## Grenzen

- Nur private Netzwerke, höchstens 1.024 Adressen pro Scan
- Die Kameraerkennung ist ein Hinweis, kein Beweis
- Passwörter und Softwareversionen werden nicht geprüft
- Der PDF-Export braucht Edge, Chrome oder Chromium

Scannen Sie nur Netzwerke, die Ihnen gehören oder für die Sie eine Erlaubnis haben. Lizenz: [MIT](LICENSE).

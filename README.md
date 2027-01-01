<div align="center">

<img src="docs/images/banner.png" alt="CYBER GUARDIAN">

# CYBER GUARDIAN

**Local network security, in English, Arabic and German**

**Developed & Engineered by Ayham Alwdy** · [ayhamalwdy.online](https://ayhamalwdy.online/)

[![Tests](https://github.com/ayhamalwdy2024/CYBER-GUARDIAN/actions/workflows/tests.yml/badge.svg)](https://github.com/ayhamalwdy2024/CYBER-GUARDIAN/actions/workflows/tests.yml) [![Release](https://img.shields.io/github/v/release/ayhamalwdy2024/CYBER-GUARDIAN?color=d2a53c)](https://github.com/ayhamalwdy2024/CYBER-GUARDIAN/releases/latest) ![Platforms](https://img.shields.io/badge/Windows%20%7C%20Linux%20%7C%20Kali%20%7C%20Termux-d2a53c) ![License](https://img.shields.io/badge/License-MIT-lightgrey)

**English · [العربية](README.ar.md) · [Deutsch](README.de.md) · [Install](#install) · [Download for Windows](https://github.com/ayhamalwdy2024/CYBER-GUARDIAN/releases/latest/download/CyberGuardian.exe)**

</div>

CYBER GUARDIAN shows which devices are on your own network, which services they offer and how to make them safer. Everything stays on your computer.

## Features

| Area | What it does |
|---|---|
| Device discovery | Finds devices on your private network with address, name, vendor and open ports, marks the computer you are using and checks every 30 seconds who is still connected |
| IP cameras | Points out devices that answer like a camera, and says why |
| Security assessment | Rates risky services such as Telnet, VNC or open databases and explains what to do |
| Network monitoring | Live download and upload of this computer, plus the scan history |
| Notifications | New devices, possible cameras and high-risk services |
| Reports | PDF, CSV and JSON in the language you are using |
| Languages | English, Arabic with a full right-to-left layout, German. Switches at once and is remembered |

## Screenshots

The pictures show the built-in sample data, not a real network.

| Dashboard | Arabic, right to left |
|:---:|:---:|
| <img src="docs/images/dashboard-en.png" width="460" alt="Dashboard"> | <img src="docs/images/dashboard-ar.png" width="460" alt="Arabic, right to left"> |
| **Security assessment in German** | **Device discovery** |
| <img src="docs/images/security-de.png" width="460" alt="Security assessment in German"> | <img src="docs/images/devices-en.png" width="460" alt="Device discovery"> |

## Install

### Windows 10 and 11: nothing to install

> [!IMPORTANT]
> Download the program with **Google Chrome or Opera only, not with Microsoft Edge**. Edge may hold back the file because it is new and has no paid signature.

1. Open this page in Chrome or Opera and download [**CyberGuardian.exe**](https://github.com/ayhamalwdy2024/CYBER-GUARDIAN/releases/latest/download/CyberGuardian.exe).
2. Double-click it. The app opens in its own window. From then on you also find **Cyber Guardian** in the Start menu and on the desktop.
3. To quit, close the window. The program ends by itself shortly afterwards.

Windows may show a warning the first time, because the file has no paid signature. Choose **More info**, then **Run anyway**. If the firewall asks during a scan, allow private networks only.

### Kali, Debian and Ubuntu

```bash
sudo apt update && sudo apt install -y git python3
git clone https://github.com/ayhamalwdy2024/CYBER-GUARDIAN.git
cd CYBER-GUARDIAN
python3 app.py
```

### Other Linux and macOS

You need Python 3.9 or later. No other packages are required.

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

Open `http://127.0.0.1:8787` in the phone's browser if it does not open by itself. Android may hide MAC addresses and traffic figures.

**Without Git:** download the [ZIP file](https://github.com/ayhamalwdy2024/CYBER-GUARDIAN/archive/refs/heads/main.zip)  
**Update:** `git pull`, or download the new EXE  
**Remove:** on Windows, first choose "Remove icons" in the settings, then delete the program and the `.cyber-guardian` folder in your user folder

## First steps

1. Choose your language at the top.
2. Press **Start scan** and confirm that you may check this network.
3. Open **Security assessment** and work from the top down.
4. Mark your own devices as known, so that new ones stand out.

To look around without a scan, switch on **Sample data** in the settings.

## Limits

- Only private ranges, up to 1,024 addresses per scan.
- Camera detection is a hint, not proof. Cameras on mobile data or another network stay invisible.
- The assessment looks at open services. It does not test passwords or software versions.
- Live traffic covers this computer only.
- PDF export needs Edge, Chrome or Chromium. Without one, print from the preview.

Only scan networks that you own or have permission to check.

## Development

```bash
python3 -m unittest discover tests
go test .
GOOS=windows GOARCH=amd64 go build -ldflags "-s -w -H=windowsgui" -o CyberGuardian.exe .
```

Interface texts are in `locales/en.json`, `ar.json` and `de.json`. The Python and the Windows version share the same interface in `web/`.

## License

[MIT](LICENSE). The bundled DejaVu fonts have their [own free licence](web/fonts/LICENSE-DejaVu.txt).

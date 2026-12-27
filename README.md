<h1 align="center">🦉 OKarma</h1>

<p align="center"><b>Evil-Twin / KARMA Analyzer</b><br/>
rogue APs · evil twins · probe-leak (PNL) · client exposure · grade</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-OWireless-0a0a0a?style=flat-square&labelColor=b30000" alt="Category OWireless"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-3.0-only"/>
  <img src="https://img.shields.io/badge/Go-1.22%2B-0a0a0a?style=flat-square&labelColor=b30000" alt="Go 1.22+"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000" alt="Version 2.0.0"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OKarma/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Analyse only wireless captures from environments you own or have written authorisation to test. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OKarma is fully open source.** The complete source code is published in
> this repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

OKarma is an offline evil-twin / karma analyzer written in Go. Evil twins and probe leaks are how clients get lured, and a pcap of beacons and probes is the evidence. I wanted one offline analyzer that groups rogue responders by SSID, maps the Preferred Network List, scores how lureable each client is, and exports a graded report with ATT&CK tags. Reports export as txt, Markdown, JSON, CSV or SARIF where applicable, and everything runs as one static binary with no third-party modules.

---

## 💭 Why I built this

Evil twins and probe leaks are how clients get lured, and a pcap of beacons and probes is the evidence. I wanted one offline analyzer that groups rogue responders by SSID, maps the Preferred Network List, scores how lureable each client is, and exports a graded report with ATT&CK tags. That is OKarma.

— Khaled.s.Haddad

---

## ✨ Features

- **Evil-twin / rogue AP** detection grouped by SSID and security tier
- **Probe-leak (PNL)** mapping of directed client probes
- **Client exposure score** — how lureable each client is
- Watchlist and probe-map export; graded report with ATT&CK tags
- txt / md / json / csv / SARIF export; synthetic demo and self-test
- **Batch mode** — `--batch DIR` analyses every capture in a folder into one
  aggregate posture table, with optional per-file reports via `--output DIR`
- **CI severity gate** — `--fail-on critical|high|medium|low` exits non-zero when any
  finding reaches that severity, to block a pipeline on a rogue-AP capture
- Standard library only — one static binary, fully offline

---

## ⚙️ Requirements

- **Linux**
- From source: Go 1.22 or newer (standard library only)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OKarma` from the
[v2.0.0 release](https://github.com/owlsecx/OKarma/releases/tag/v2.0.0):

```bash
chmod +x OKarma
./OKarma
```

**From source:**

```bash
git clone https://github.com/owlsecx/OKarma.git
cd OKarma
go build -o OKarma .
./OKarma
# or install it into your Go bin directory:
go install github.com/owlsecx/OKarma@latest
```

---

## 🚀 Usage

```bash
# analyse a capture
OKarma --input capture.pcap --format sarif --output ap.sarif

# a probe-heavy capture, markdown out
OKarma --input probes.pcapng --format md

# synthetic walkthrough, no capture needed
OKarma --demo --format json

# analyse every capture in a directory into one posture table
OKarma --batch ./captures

# CI gate: exit non-zero if any finding is HIGH or worse
OKarma --input capture.pcap --fail-on high
```

Run `OKarma` with no flags for the interactive menu. `--help` lists every flag.

---

## 🗂️ Project layout

```
main.go        flags, entry point and usage
ui.go          colours, banner, prompts and tables
report.go      finding model, grading, how-to and txt/md/json/csv/sarif export
util.go        stats, file I/O and formatting helpers
reader.go      byte reader and hex-dump input
capture.go     pcap / pcapng loading
radiotap.go    radiotap header parsing
dot11.go       802.11 frame and information-element parsing
rsn.go         RSN / WPA security elements
eapol.go       EAPOL key-frame and PMKID parsing
channel.go     frequency / channel / band helpers
mac.go         MAC formatting and OUI vendor lookup
craft.go       synthetic frame crafting (demo / tests)
karma.go       evil-twin / rogue-AP detection, probe leaks and client exposure
karma_lab.go   synthetic capture generation
tui.go         interactive menu, views and exports
selftest.go    built-in self-tests
```

---

## 🔍 Transparency

OKarma is fully open source: the complete code is in this repository, so you can
read exactly what it does. **No telemetry, no analytics, no licence check-in.**
It uses only the Go standard library. Verify it yourself — read the source.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OKarma/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).

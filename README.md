# 🔍 Anti-Forensic Artifact Detection Tool

> Automated, multi-source detection of anti-forensic activity on live Windows (NTFS) systems — timestomping, clock rollback, and secure deletion — with cross-artifact correlation and an interactive dark-themed web GUI.

![Python](https://img.shields.io/badge/Python-3.11-blue?logo=python&logoColor=white)
![Platform](https://img.shields.io/badge/Platform-Windows%2010%20%7C%2011-0078D6?logo=windows&logoColor=white)
![Filesystem](https://img.shields.io/badge/Filesystem-NTFS-informational)
![Dependency](https://img.shields.io/badge/Dependency-pandas-150458?logo=pandas&logoColor=white)
![Domain](https://img.shields.io/badge/Domain-DFIR-red)

Developed as an **M.Sc. Digital Forensic & Information Security major project** at the School of Cyber Security & Digital Forensics, **National Forensic Sciences University (NFSU), Gandhinagar**.

---

## 📖 Overview

Anti-forensics is the deliberate act of hiding, altering, or destroying digital evidence to frustrate an investigation. Common techniques include:

- **Timestomping** – rewriting file timestamps so files look older or newer than they are
- **Secure deletion** – overwriting file contents before removal (e.g., SDelete)
- **System clock manipulation** – rolling the clock back to embed a fictitious creation date
- **Log wiping** – clearing Windows Event Logs

Most forensic tools parse each artifact source in isolation, leaving the analyst to correlate everything by hand. This tool automates that work: it extracts raw NTFS artifacts from a live system, runs a set of precision-focused detection modules, and **cross-correlates findings across independent artifact sources** to produce high-confidence, risk-rated results in a local web dashboard.

---

## ✨ Key Features

- **Raw artifact acquisition** from a live NTFS volume (`$MFT`, `$LogFile`, `$UsnJrnl:$J`, Windows Event Logs) without relying on standard file-system APIs
- **Four-tier timestomping detection** that cross-validates `$STANDARD_INFORMATION` (SI), `$FILE_NAME` (FN), and USN Journal timestamps
- **Clock rollback detection** using SI/FN gap analysis, corroborated by Security Event ID 4616
- **Multi-layer secure-deletion detection** across the MFT, USN Journal, and Prefetch
- **Cross-artifact correlation engine** (12 rules) that raises compound findings when independent sources agree
- **Interactive dark-themed GUI** — single HTML file, vanilla JS, no frameworks, served locally
- **Precision-first design** — high-confidence tiers are scoped to sensitive files in user-profile paths to keep false positives low
- **Lightweight** — roughly 1,200 lines of Python; `pandas` is the only non-standard Python dependency

---

## 🧠 How Detection Works

### 1. Timestomping — Four-Tier Precision Model

SI timestamps can be modified from user space (e.g., via `SetFileTime()`), while FN timestamps are written by the Windows kernel. That asymmetry, plus the USN Journal as an independent third source, is the basis of detection.

| Tier | Verdict | Logic |
|------|---------|-------|
| 1 | `EXTREME` | `SI_Created` year is before 2000 |
| 2 | `CONFIRMED` | Earliest USN record for the file precedes `SI_Created` (a file cannot have change records older than its own creation) |
| 3 | `FUTURE_USER_TS` | Forward-dated sensitive file in a user-profile folder |
| 4 | `HIGH_DELTA` | SI–FN gap above a configurable threshold in a user path with a sensitive extension |

### 2. Clock Rollback

When an attacker sets the clock back, creates a file, then restores the clock, the MFT record shows a large gap between `SI_Created` and `SI_Modified`. The tool flags records whose gap exceeds a threshold (default **30 days**), validates them against FN timestamps, and corroborates with **Event ID 4616** (system time change).

### 3. Secure Deletion — Three Independent Channels

- **MFT** – executables matching known wiping-tool names
- **USN Journal** – the `ZZZ` rename pattern characteristic of SDelete
- **Prefetch** – `.pf` execution evidence (persists even after the tool is deleted)

### 4. Cross-Artifact Correlation

Twelve rules look for agreement between independent sources, for example:

- Event 4616 co-occurring with rollback findings
- USN evidence confirming timestomping
- Wiping-tool evidence in two or more artifact channels
- USN bulk-delete spikes aligned with MFT deletion clusters
- Prefetch cleared while USN wiping-tool records are present

---

## 🏗️ Architecture

```
┌──────────────┐   ┌──────────────┐   ┌──────────────┐   ┌────────────────────┐
│   Phase 0    │──▶│   Phase 1    │──▶│   Phase 2    │──▶│      Phase 3       │
│  Extraction  │   │   Parsing    │   │   Analysis   │   │ Correlation/Report │
│              │   │              │   │              │   │                    │
│ RawCopy64    │   │ MFTECmd      │   │ Timestomping │   │ Risk scoring       │
│ fsutil usn   │   │ EvtxECmd     │   │ Rollback     │   │ JSON report + GUI  │
│ (fallback)   │   │ LogFileParser│   │ Secure delete│   │ (localhost:8765)   │
└──────────────┘   └──────────────┘   └──────────────┘   └────────────────────┘
   Live NTFS volume (admin)                                  Interactive web report
```

| Phase | Description |
|-------|-------------|
| **0 – Extraction** | `RawCopy64` performs sector-level reads of `$MFT`, `$LogFile`, and `$UsnJrnl:$J`. If the USN extraction fails, the tool falls back to `fsutil usn readjournal`. |
| **1 – Parsing** | `MFTECmd` and `EvtxECmd` (Eric Zimmerman's tools) convert binaries to CSV; `LogFileParser` handles `$LogFile`. |
| **2 – Analysis** | Detection modules run on pandas DataFrames. A USN index (`filename → earliest timestamp`) is built for fast lookups. |
| **3 – Correlation & Reporting** | Findings are correlated, risk-rated, and written to `report.json`, which the GUI reads. |

---

## 🧰 Requirements

- **OS:** Windows 10 / 11 (live system) with an **NTFS** volume
- **Privileges:** **Administrator** (required for raw disk access)
- **Python:** 3.11
- **Python packages:** `pandas` (2.x)
- **External tools** (not bundled — download from their official sources):
  - [RawCopy64](https://github.com/jschicht/RawCopy)
  - [MFTECmd](https://github.com/EricZimmerman/MFTECmd)
  - [EvtxECmd](https://github.com/EricZimmerman/evtx)
  - LogFileParser
- **Browser:** Any modern browser (Chrome used during development)

---

## 🚀 Installation

```bash
# 1. Clone the repository
git clone https://github.com/<your-username>/Anti-Forensic-Artifact-Detection-Tool.git
cd Anti-Forensic-Artifact-Detection-Tool

# 2. Install the Python dependency
pip install pandas

# 3. Place the external tools (RawCopy64, MFTECmd, EvtxECmd, LogFileParser)
#    where the script expects them (see the paths configured at the top of the script)
```

---

## ▶️ Usage

> Open your terminal **as Administrator**.

```bash
# Full run: extract artifacts, parse, analyse, and launch the GUI
python Anti_Forensic_Artifact_Detection_Tool.py

# Re-analyse previously extracted artifacts (skips Phase 0)
python Anti_Forensic_Artifact_Detection_Tool.py --skip-extract

# Lower the HIGH_DELTA threshold (default: 180 days)
python Anti_Forensic_Artifact_Detection_Tool.py --high-delta-days 30
```

Once analysis finishes, the report is served locally at:

```
http://localhost:8765
```

> ℹ️ Run `python Anti_Forensic_Artifact_Detection_Tool.py --help` to see all available options.

---

## 🖥️ GUI

The dashboard is a single HTML file (vanilla JS + embedded CSS) that fetches `report.json` from a minimal Python HTTP server.

- Overall **risk banner** (e.g., `CRITICAL`) with a summary of priority findings
- Dedicated panels: Overview, Correlation, Timestomping, Clock Rollback, Wiping Tools, Bulk Deletion, USN Journal, `$LogFile`, Event Logs, Prefetch, Registry/NTP
- Findings shown as **collapsible cards** with colour-coded verdict badges, SI/FN/USN timestamps, and the delta in days
- **Priority / All findings** toggle and per-section search

<!-- Add screenshots below, e.g.:
![Dashboard](docs/images/dashboard.png)
![Timestomping finding](docs/images/timestomping.png)
-->

---

## 🧪 Evaluation

Tested on a single Windows 11 Pro (Build 26100) workstation with a 512 GB NTFS volume, using controlled anti-forensic scenarios:

| Scenario | Tool used | Result |
|----------|-----------|--------|
| Timestomping | BulkFileChanger v2.01 (NirSoft) | Detected (`EXTREME`, `FUTURE_USER_TS`) |
| Clock rollback | Manual system-clock change | Detected and corroborated (FN timestamp + Event 4616) |
| Secure deletion | SDelete v2.06 (Sysinternals) | Detected via Prefetch + USN `ZZZ` rename; confirmed by correlation |

**Performance** (≈577,000 MFT records, ≈385,000 USN records): ~45 s for analysis (`--skip-extract`), ~80 s end-to-end including extraction.

### Comparison with Existing Tools

| Capability | This Tool | Autopsy | MFTECmd | Velociraptor |
|------------|:---------:|:-------:|:-------:|:------------:|
| Timestomping (SI vs FN) | Automated | Manual only | Parses only | With VQL |
| USN-confirmed timestomping | ✅ | ❌ | ❌ | Partial |
| Clock rollback detection | ✅ | ❌ | ❌ | ❌ |
| Secure deletion (multi-source) | ✅ | Partial | ❌ | Partial |
| Cross-artifact correlation | ✅ | ❌ | ❌ | Limited |
| Risk scoring | ✅ | ❌ | ❌ | Limited |
| Interactive GUI | ✅ | ✅ | ❌ | ✅ |
| No deployment/agent required | ✅ | ✅ | ✅ | ❌ |

---

## ⚠️ Limitations

- Designed for **live Windows 10/11 systems on NTFS** only; no disk-image, carving, memory, or network analysis
- Requires **administrator privileges**
- `HIGH_DELTA` relies on USN data; if the journal was deleted or truncated, that tier falls back to MFT metadata only
- Clock rollback detection is limited to **sensitive files in user-profile directories** for precision; rollback in system directories may go unreported
- `HIGH_DELTA` did not fire on the test files (~41-day delta vs. the 180-day default); `FUTURE_USER_TS` caught them instead. Lower the threshold with `--high-delta-days` at the cost of more potential false positives
- Results are **indicators for investigator review**, not standalone proof

---

## 🛣️ Future Work

- Native Python `$LogFile` parser (remove the LogFileParser dependency)
- Memory forensics integration (WinPmem + Volatility 3) for fileless scenarios
- Unified super-timeline across all artifact sources
- Automated PDF reporting suitable for formal investigations
- Remote/enterprise operation via SMB or WinRM
- Machine-learning classification of clean vs. manipulated MFT records

---

## 🙏 Acknowledgements

- **Dr. Modhuparna Manna**, Assistant Professor, SCSDF, NFSU — project supervisor
- **Eric Zimmerman** — MFTECmd, EvtxECmd, PECmd
- **Joakim Schicht / Andreas Schuster** and the DFIR community — RawCopy and related tooling
- NirSoft (BulkFileChanger) and Sysinternals (SDelete) — used to generate controlled test scenarios

---

## ⚖️ Disclaimer

This tool is intended for **lawful digital forensic, incident response, and educational use** on systems you own or are authorized to examine. The authors are not responsible for misuse.

---

## 👤 Author

**Rudransh Singh**
M.Sc. Digital Forensic & Information Security — National Forensic Sciences University, Gandhinagar

<!-- Add your links, e.g. LinkedIn / GitHub -->

---

## 📄 License

Choose a license before publishing (e.g., [MIT](https://choosealicense.com/licenses/mit/)) and add a `LICENSE` file to the repo.

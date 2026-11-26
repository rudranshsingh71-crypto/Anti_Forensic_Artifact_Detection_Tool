"""
╔══════════════════════════════════════════════════════════════════╗
║   DIGITAL FORENSICS — ANTI-FORENSIC ARTIFACT DETECTOR  v5.8    ║
║   MFT · USN · $LogFile · EvtxECmd · Cross-Artifact Correlation  ║
║   Run as Administrator for full access                           ║
╚══════════════════════════════════════════════════════════════════╝

Usage:
    python Anti_Forensic_Artifact_Detection_Tool.py
    python Anti_Forensic_Artifact_Detection_Tool.py --no-gui
    python Anti_Forensic_Artifact_Detection_Tool.py --skip-extract
    python Anti_Forensic_Artifact_Detection_Tool.py --show-all-rollback
    python Anti_Forensic_Artifact_Detection_Tool.py --include-corroborated
    python Anti_Forensic_Artifact_Detection_Tool.py --show-high-delta --high-delta-days 365

DETECTION STRATEGY (3 tiers, low false-positive):
  ── Tier 1 EXTREME ──────────────────────────────────────────────
    SI_Created year < 2000.  Impossible on modern Windows.
    Always intentional backdating.

  ── Tier 2 CONFIRMED (USN ground truth) ─────────────────────────
    USN journal has activity for this file BEFORE its SI_Created.
    A file cannot have change records before it exists.
    A strong indicator of backdating. Zero false positives.

  ── Tier 3 FUTURE_USER_TS ───────────────────────────────────────
    Sensitive file in direct user folder (Downloads/Desktop etc.)
    with SI_Created or SI_Modified set to a FUTURE date.
    BulkFileChanger "Add N months/years" test creates this.

  ── Optional Tier 4 HIGH_DELTA ──────────────────────────────────
    SI_Created after OS install date (real file, not build artifact)
    AND gap > --high-delta-days (default 365d)
    AND file is in a direct user folder
    AND extension is sensitive
    AND USN does not agree with SI_Created.
    Disabled by default because it is heuristic-only.

CHANGES IN v5.8:
  - Risk scoring model removed (arbitrary numeric scores removed)
  - "definitive evidence" softened to "strong indicator" in USN tier
  - Event 4616 correlation deduplicated by date only (not full timestamp
    with microseconds) — prevents same physical event appearing N times
  - 4616 dedup in _analyse_evtx_df tightened to 1-second window
  - report["summary"] keys for prefetch_count kept consistent
  - _is_direct_user_path: also matches OneDrive\Desktop, OneDrive\Documents
"""

import os, re, glob, json, ctypes, argparse
import subprocess, threading, http.server, webbrowser
from datetime import datetime, timezone

import pandas as pd

# ════════════════════════════════════════════════════════════════
#  CONFIGURATION
# ════════════════════════════════════════════════════════════════

TOOLS_DIR      = r"C:\Users\rudra\net9"
MFTECMD        = os.path.join(TOOLS_DIR, "MFTECmd.exe")
MFTECMD_ALT    = r"C:\Users\rudra\Downloads\MFTECmd\MFTECmd.exe"
RAWCOPY        = r"C:\Users\rudra\Downloads\RawCopy-master\RawCopy-master\RawCopy64.exe"
LOGFILE_PARSER = os.path.join(TOOLS_DIR, "LogFileParser.exe")
EVTXECMD       = os.path.join(TOOLS_DIR, "EvtxECmd", "EvtxECmd.exe")
EVTXECMD_ALT   = os.path.join(TOOLS_DIR, "EvtxECmd.exe")

OUTPUT_DIR  = r"C:\temp_forensics"
MFT_FILE    = os.path.join(OUTPUT_DIR, "MFT")
USN_FILE    = os.path.join(OUTPUT_DIR, "$J")
LOGF_FILE   = os.path.join(OUTPUT_DIR, "LogFile")
EVTX_DIR    = os.path.join(OUTPUT_DIR, "evtx_parsed")

MFT_CSV     = os.path.join(OUTPUT_DIR, "mft_output.csv")
USN_CSV     = os.path.join(OUTPUT_DIR, "usn_output.csv")
LOGF_CSV    = os.path.join(OUTPUT_DIR, "logfile_output.csv")
EVTX_CSV    = os.path.join(EVTX_DIR,  "evtx_output.csv")
REPORT_JSON = os.path.join(OUTPUT_DIR, "report.json")

SCRIPT_DIR  = os.path.dirname(os.path.abspath(__file__))
GUI_HTML    = os.path.join(SCRIPT_DIR, "forensics_gui_v58.html")
if not os.path.exists(GUI_HTML):
    GUI_HTML = os.path.join(SCRIPT_DIR, "forensics_gui.html")
GUI_PORT    = 8765

# ════════════════════════════════════════════════════════════════
#  THRESHOLDS  (tunable via CLI)
# ════════════════════════════════════════════════════════════════

EXTREME_YEAR       = 2000   # SI_Created year below this → EXTREME finding
HIGH_DELTA_DAYS    = 365    # minimum SI<FN gap for opt-in HIGH_DELTA tier
ROLLBACK_MIN_DAYS  = 30     # minimum SI_Modified - SI_Created for rollback

# ════════════════════════════════════════════════════════════════
#  PATH LISTS
# ════════════════════════════════════════════════════════════════

BENIGN_PATHS = [
    "WinSxS", "Windows\\System32", "Windows\\SysWOW64",
    "Windows\\SoftwareDistribution", "Windows\\servicing",
    "Windows\\Installer", "Windows\\assembly", "Windows\\appcompat",
    "Windows\\Fonts", "Windows\\Globalization", "Windows\\INF",
    "Windows\\schemas", "Windows\\DiagTrack", "Windows\\Panther",
    "Windows\\Logs", "Windows\\Temp",
    "Program Files\\Common Files\\Microsoft Shared",
    "Program Files (x86)\\Windows Kits", "Program Files\\Windows Kits",
    "Program Files\\Microsoft OneDrive",
    "Program Files (x86)\\Microsoft\\EdgeUpdate",
    "Program Files\\Microsoft Office",
    "Program Files\\NVIDIA Corporation\\Installer2",
    "Programs\\Microsoft VS Code",
    "Microsoft\\ClickToRun", "Microsoft\\WindowsApps",
    "Microsoft\\WindowsStore", "WindowsPowerShell\\Modules",
    "Windows Defender\\Definition Updates", "Microsoft\\Windows Defender",
    "ProgramData\\Microsoft\\Windows", "ProgramData\\Microsoft\\Office",
    "wpnidm", "PathUnknown",
]

UPDATE_PATHS = [
    "Microsoft\\WindowsApps", "Microsoft\\ClickToRun",
    "Microsoft OneDrive", "Microsoft\\EdgeUpdate",
    "Microsoft Office", "NVIDIA Corporation\\Installer2",
    "Microsoft VS Code", "WindowsPowerShell\\Modules",
    "Windows Defender\\Definition Updates", "Microsoft\\Windows Defender",
    "ProgramData\\Microsoft", "AppData\\Local\\Microsoft\\OneDrive",
    "AppData\\Local\\Microsoft\\EdgeUpdate",
    "AppData\\Local\\Microsoft\\WindowsApps",
    "AppData\\Local\\Programs\\Microsoft",
    "AppData\\Roaming\\Microsoft",
]

APPDATA_NOISE_PATHS = [
    "AppData\\Local\\Packages",
    "AppData\\Local\\Microsoft\\Windows",
    "AppData\\Roaming\\Microsoft\\Windows",
    "CloudStore", "GameDVR", "INetCache", "INetCookies",
    "IconCache", "Thumbnails", "Speech", "speech_onecore",
    "SettingsSync", "SettingsBackup", "Notifications",
    "ConnectedDevicesPlatform", "AppCache", "FontCache",
    "FNTCACHE", "ShellBags", "UsrClass", "Windows Search",
    "Cortana", "Microsoft\\Edge", "Microsoft\\EdgeWebView",
    "Microsoft\\Teams", "Microsoft.GamingApp",
    "Microsoft.XboxGamingOverlay", "MicrosoftEdge_8wekyb",
    "AppData\\Local\\CrashDumps",
]

# Paths where large SI<FN gaps and FUTURE timestamps are suspicious
USER_PATHS = [
    "\\Downloads\\", "\\Desktop\\", "\\Documents\\",
    "\\Videos\\", "\\Pictures\\", "\\Music\\",
    "\\AppData\\Local\\Temp\\", "\\AppData\\Roaming\\",
    "\\OneDrive\\",
]

WIPING_PATTERNS = [
    r"\bsdelete\d*\b", r"\bsdelete\.exe\b",
    r"\beraser\.exe\b", r"\bbcwipe\b", r"\bfreeraser\b",
    r"\bhardwipe\b", r"\bfileshredder\b", r"\bprivazer\b",
    r"\bdban\b", r"^ZZZ",
]

BENIGN_EXT = {
    ".css", ".js", ".cur", ".dll", ".sys", ".mui",
    ".cat", ".manifest", ".mum", ".inf", ".pl", ".xsd", ".png", ".ico",
}

SENSITIVE_EXT = {
    ".jpg", ".jpeg", ".bmp", ".gif", ".mp4", ".avi", ".mkv",
    ".zip", ".rar", ".7z", ".exe", ".ps1", ".bat", ".vbs", ".py",
    ".docx", ".xlsx", ".pptx", ".pdf", ".msg", ".pst",
    ".html", ".htm", ".doc", ".xls", ".ppt",
}

WIPING_PREFETCH_NAMES = [
    "SDELETE", "CCLEANER", "ERASER", "BCWIPE",
    "DBAN", "FREERASER", "HARDWIPE", "PRIVAZER",
]

EVTX_ANTIFORENSIC_IDS = {
    1102: "Security log cleared",
    104:  "System log cleared",
    4719: "Audit policy changed",
    4616: "System time changed",
    4624: "Logon", 4625: "Failed logon",
    4688: "Process created",
    4698: "Scheduled task created",
    4702: "Scheduled task modified",
    7045: "Service installed",
    1:    "Sysmon - Process created",
}

# ════════════════════════════════════════════════════════════════
#  REPORT
# ════════════════════════════════════════════════════════════════

report = {
    "meta": {
        "tool_version": "5.8", "generated_at": "",
        "hostname": "", "admin": False,
        "ntp_synced": False, "ntp_source": "",
        "ntp_last_sync": "", "os_install_date": "",
    },
    "summary": {
        "total_mft_records": 0, "deleted_records": 0, "deletion_pct": 0.0,
        "timestomping_count": 0, "rollback_count": 0, "rollback_corroborated": 0,
        "wiping_tools_found": 0, "prefetch_cleared": False, "prefetch_count": 0,
        "logs_cleared": 0, "usn_anomalies": 0, "logfile_anomalies": 0,
        "evtx_anomalies": 0, "correlation_hits": 0,
    },
    "findings": {
        "timestomping": [], "rollback": [], "wiping": [],
        "bulk_deletion": {}, "prefetch": {}, "event_logs": {},
        "registry": [], "usn_journal": [], "logfile": [],
        "evtx": [], "correlation": [],
    },
}


def _save():
    report["meta"]["generated_at"] = (
        datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"))
    os.makedirs(OUTPUT_DIR, exist_ok=True)
    with open(REPORT_JSON, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2, default=str)
    print(f"[+] Report saved → {REPORT_JSON}")

# ════════════════════════════════════════════════════════════════
#  HELPERS
# ════════════════════════════════════════════════════════════════

def _re(lst):
    return re.compile("|".join(re.escape(p) for p in lst), re.IGNORECASE)

_BENIGN_RE = _UPDATE_RE = _APPNOISE_RE = _USER_RE = None

def _build_re():
    global _BENIGN_RE, _UPDATE_RE, _APPNOISE_RE, _USER_RE
    _BENIGN_RE   = _re(BENIGN_PATHS)
    _UPDATE_RE   = _re(UPDATE_PATHS)
    _APPNOISE_RE = _re(APPDATA_NOISE_PATHS)
    _USER_RE     = _re(USER_PATHS)


def _get_mftecmd():
    for p in [MFTECMD, MFTECMD_ALT]:
        if os.path.exists(p): return p
    return None


def _get_evtxecmd():
    for p in [EVTXECMD, EVTXECMD_ALT]:
        if os.path.exists(p): return p
    return None


def _now():
    return pd.Timestamp.now(tz="UTC").tz_localize(None)


def _col(*names, df=None):
    """Case-insensitive column lookup (also handles spaces like 'File name')."""
    col_lower = {c.lower().strip(): c for c in df.columns}
    for n in names:
        if n in df.columns:
            return n
        if n.lower() in col_lower:
            return col_lower[n.lower()]
    return None


def _is_user_path(path_str):
    return bool(_USER_RE.search(path_str)) if path_str else False


def _is_direct_user_path(path_str):
    """True if path ends in one of the standard user folder names."""
    if not path_str:
        return False
    p = str(path_str).replace("\\", "/").rstrip("/").lower()
    return any(p.endswith("/" + name) for name in [
        "downloads", "desktop", "documents", "videos", "pictures", "music",
        "onedrive/desktop", "onedrive/documents", "onedrive/downloads",
    ])

# ════════════════════════════════════════════════════════════════
#  OS INSTALL DATE
# ════════════════════════════════════════════════════════════════

def _detect_install_date(df=None):
    """Registry first (epoch DWORD), MFT pristine-files fallback."""
    try:
        res = subprocess.run(
            ["reg", "query",
             r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion",
             "/v", "InstallDate"],
            capture_output=True, text=True)
        if res.returncode == 0:
            for line in res.stdout.splitlines():
                if "InstallDate" in line and "REG_DWORD" in line:
                    epoch = int(line.split()[-1], 16)
                    dt = datetime.fromtimestamp(
                        epoch, tz=timezone.utc).replace(tzinfo=None)
                    print(f"    [Registry] Install date: {dt.date()}")
                    return dt
    except Exception:
        pass

    if df is not None and {
            "Created0x10", "LastModified0x10", "ParentPath", "InUse"
    }.issubset(df.columns):
        sys32 = df[
            df["ParentPath"].str.contains(
                "Windows\\System32", na=False, regex=False) &
            (df["InUse"] == True)  # noqa
        ].copy()
        if not sys32.empty:
            sys32["_c"] = pd.to_datetime(sys32["Created0x10"], errors="coerce")
            sys32["_m"] = pd.to_datetime(
                sys32["LastModified0x10"], errors="coerce")
            sys32 = sys32.dropna(subset=["_c", "_m"])
            pristine = sys32[
                (sys32["_m"] - sys32["_c"]).dt.total_seconds().abs() < 1]
            if not pristine.empty:
                mode = pristine["_c"].dt.floor("h").mode()
                if not mode.empty:
                    dt = mode.iloc[0].to_pydatetime().replace(tzinfo=None)
                    print(f"    [MFT mode] Install date: {dt.date()}")
                    return dt
    return None

# ════════════════════════════════════════════════════════════════
#  USN INDEX
# ════════════════════════════════════════════════════════════════

def _build_usn_index(usn_df):
    """Dict: lowercase_basename → earliest USN pd.Timestamp."""
    if usn_df is None or usn_df.empty:
        return {}
    fn_col = _col("FileName", "File name", "Name", df=usn_df)
    ts_col = _col("TimeStamp", "Time stamp", "UpdateTimestamp",
                  "Timestamp", df=usn_df)
    if not fn_col or not ts_col:
        return {}
    tmp = usn_df[[fn_col, ts_col]].copy()
    tmp.columns = ["_fn", "_ts"]
    tmp["_fn"] = tmp["_fn"].astype(str).str.lower().str.strip()
    tmp["_ts"] = pd.to_datetime(tmp["_ts"], errors="coerce")
    tmp = tmp.dropna(subset=["_ts"])
    return tmp.groupby("_fn")["_ts"].min().to_dict()

# ════════════════════════════════════════════════════════════════
#  ADMIN CHECK
# ════════════════════════════════════════════════════════════════

def check_admin():
    try:
        is_admin = bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        is_admin = False
    report["meta"]["admin"] = is_admin
    try:
        import socket
        report["meta"]["hostname"] = socket.gethostname()
    except Exception:
        pass
    if not is_admin:
        print("[!] WARNING: Not running as Administrator — some artifacts inaccessible.")
        print("    Right-click → Run as Administrator\n")
    else:
        print("[+] Administrator privileges confirmed.\n")
    return is_admin

# ════════════════════════════════════════════════════════════════
#  PHASE 0 — EXTRACTION
# ════════════════════════════════════════════════════════════════

def extract_artifacts():
    print("[*] Phase 0: Extracting raw artifacts...")
    if not os.path.exists(RAWCOPY):
        print(f"[-] RawCopy not found: {RAWCOPY}")
        return {}

    os.makedirs(OUTPUT_DIR, exist_ok=True)
    extracted = {}

    for path_arg, out_name, desc in [
        ("C:0", "MFT",     "$MFT"),
        ("C:2", "LogFile", "$LogFile"),
    ]:
        out_file = os.path.join(OUTPUT_DIR, out_name)
        print(f"    {desc}...", end=" ", flush=True)
        res = subprocess.run(
            [RAWCOPY, f"/FileNamePath:{path_arg}",
             f"/OutputPath:{OUTPUT_DIR}", f"/OutputName:{out_name}"],
            capture_output=True, text=True)
        if os.path.exists(out_file) and os.path.getsize(out_file) > 0:
            mb = os.path.getsize(out_file) / (1024 * 1024)
            print(f"OK  ({mb:.1f} MB)")
            extracted[out_name] = True
        else:
            print("FAILED")
            if res.stderr.strip():
                print(f"      {res.stderr.strip()[:200]}")
            extracted[out_name] = False

    # $UsnJrnl:$J — try RawCopy then fsutil
    print("    $UsnJrnl:$J...", end=" ", flush=True)
    usn_ok = False
    for path_arg in [r"C:$Extend\$UsnJrnl:$J", r"C:\$Extend\$UsnJrnl:$J"]:
        res = subprocess.run(
            [RAWCOPY, f"/FileNamePath:{path_arg}",
             f"/OutputPath:{OUTPUT_DIR}", "/OutputName:$J"],
            capture_output=True, text=True)
        if os.path.exists(USN_FILE) and os.path.getsize(USN_FILE) > 0:
            mb = os.path.getsize(USN_FILE) / (1024 * 1024)
            print(f"OK via RawCopy  ({mb:.1f} MB)")
            usn_ok = True
            break

    if not usn_ok:
        try:
            res = subprocess.run(
                ["fsutil", "usn", "readjournal", "C:", "csv"],
                capture_output=True, text=True)
            if res.returncode == 0 and len(res.stdout) > 200:
                with open(USN_CSV, "w", encoding="utf-8") as fh:
                    fh.write(res.stdout)
                mb = os.path.getsize(USN_CSV) / (1024 * 1024)
                print(f"OK via fsutil CSV  ({mb:.1f} MB)")
                usn_ok = True
                extracted["UsnJrnl_J_csv_ready"] = True
            else:
                print(f"FAILED (fsutil rc={res.returncode})")
        except Exception as exc:
            print(f"FAILED ({exc})")

    extracted["UsnJrnl_J"] = usn_ok
    return extracted

# ════════════════════════════════════════════════════════════════
#  PHASE 1a — PARSE $MFT
# ════════════════════════════════════════════════════════════════

def parse_mft():
    mftecmd = _get_mftecmd()
    if not mftecmd:
        print(f"[-] MFTECmd not found at {MFTECMD}")
        return False
    print("\n[*] Phase 1: Parsing $MFT...")
    res = subprocess.run(
        [mftecmd, "-f", MFT_FILE,
         "--csv", OUTPUT_DIR, "--csvf", "mft_output.csv"],
        capture_output=True, text=True)
    for line in res.stdout.splitlines():
        if "FILE records" in line or "Processed" in line:
            print(f"    {line.strip()}")
    if os.path.exists(MFT_CSV):
        print("[+] $MFT parsed.")
        return True
    print("[-] MFT parsing failed.")
    return False

# ════════════════════════════════════════════════════════════════
#  PHASE 1b — PARSE $UsnJrnl
# ════════════════════════════════════════════════════════════════

def parse_usnjrnl(already_csv=False):
    if already_csv:
        if os.path.exists(USN_CSV) and os.path.getsize(USN_CSV) > 100:
            _normalise_fsutil_usn()
            print("[+] $UsnJrnl (fsutil CSV) ready.")
            return True
        return False

    if not os.path.exists(USN_FILE) or os.path.getsize(USN_FILE) == 0:
        print(f"[~] $UsnJrnl binary not found at {USN_FILE}.")
        return False

    mftecmd = _get_mftecmd()
    if not mftecmd:
        return False

    print("[*] Phase 1b: Parsing $UsnJrnl ($J) with MFTECmd...")
    res = subprocess.run(
        [mftecmd, "-f", USN_FILE,
         "--csv", OUTPUT_DIR, "--csvf", "usn_output.csv"],
        capture_output=True, text=True)
    for line in res.stdout.splitlines():
        if any(kw in line.lower() for kw in ["record", "processed", "usn"]):
            print(f"    {line.strip()}")
    if os.path.exists(USN_CSV) and os.path.getsize(USN_CSV) > 100:
        print("[+] $UsnJrnl parsed.")
        return True
    print("[-] USN parse failed.")
    return False


def _normalise_fsutil_usn():
    """Strip fsutil info header — keep only CSV rows starting from the header."""
    try:
        with open(USN_CSV, "r", encoding="utf-8", errors="ignore") as fh:
            lines = fh.readlines()
        header_idx = None
        for i, line in enumerate(lines):
            s = line.strip().lower()
            if s.startswith("usn,") or s.startswith('"usn",'):
                header_idx = i
                break
        if header_idx is None:
            print("    [!] Cannot locate CSV header.")
            return
        if header_idx > 0:
            print(f"    Skipping {header_idx} fsutil info line(s).")
            with open(USN_CSV, "w", encoding="utf-8") as fh:
                fh.writelines(lines[header_idx:])
        df = pd.read_csv(USN_CSV, low_memory=False)
        print(f"    USN CSV ready: {len(df):,} records, cols: {list(df.columns)}")
        df.to_csv(USN_CSV, index=False)
    except Exception as exc:
        print(f"    [~] USN normalise error: {exc}")

# ════════════════════════════════════════════════════════════════
#  PHASE 1c — PARSE $LogFile
# ════════════════════════════════════════════════════════════════

def parse_logfile():
    if not os.path.exists(LOGF_FILE) or os.path.getsize(LOGF_FILE) == 0:
        print("[~] $LogFile not extracted — skipping.")
        return False
    print("[*] Phase 1c: Parsing $LogFile with LogFileParser...")
    if not os.path.exists(LOGFILE_PARSER):
        print(f"[-] LogFileParser.exe not found at {LOGFILE_PARSER}")
        print("    Download: https://github.com/EricZimmerman/LogFileParser")
        return False
    res = subprocess.run(
        [LOGFILE_PARSER, "-f", LOGF_FILE,
         "--csv", OUTPUT_DIR, "--csvf", "logfile_output.csv"],
        capture_output=True, text=True)
    if os.path.exists(LOGF_CSV) and os.path.getsize(LOGF_CSV) > 100:
        print("[+] $LogFile parsed.")
        return True
    print("[-] $LogFile parse failed.")
    return False

# ════════════════════════════════════════════════════════════════
#  PHASE 1d — PARSE EVENT LOGS (EvtxECmd)
# ════════════════════════════════════════════════════════════════

def parse_evtx():
    evtxecmd = _get_evtxecmd()
    if not evtxecmd:
        print("[~] EvtxECmd not found.  (https://ericzimmerman.github.io/)")
        return False
    print("[*] Phase 1d: Parsing Windows Event Logs with EvtxECmd...")
    os.makedirs(EVTX_DIR, exist_ok=True)
    evtx_dir = r"C:\Windows\System32\winevt\Logs"
    if not os.path.isdir(evtx_dir):
        print("[-] Event log directory not accessible.")
        return False
    key_logs = [
        "Security.evtx", "System.evtx", "Application.evtx",
        "Microsoft-Windows-TaskScheduler%4Operational.evtx",
        "Microsoft-Windows-PowerShell%4Operational.evtx",
        "Microsoft-Windows-Sysmon%4Operational.evtx",
    ]
    parsed_any = False
    for logname in key_logs:
        logpath = os.path.join(evtx_dir, logname)
        if not os.path.exists(logpath):
            continue
        print(f"    {logname}...", end=" ", flush=True)
        out_name = logname.replace("%4", "_").replace(".evtx", "")
        res = subprocess.run(
            [evtxecmd, "-f", logpath,
             "--csv", EVTX_DIR,
             "--csvf", f"{out_name}.csv",
             "--inc", ",".join(str(i) for i in EVTX_ANTIFORENSIC_IDS)],
            capture_output=True, text=True)
        out_csv = os.path.join(EVTX_DIR, f"{out_name}.csv")
        if os.path.exists(out_csv) and os.path.getsize(out_csv) > 100:
            print("OK")
            parsed_any = True
        else:
            print("(no matching events)")
    if parsed_any:
        dfs = []
        for p in glob.glob(os.path.join(EVTX_DIR, "*.csv")):
            try:
                dfs.append(pd.read_csv(p, low_memory=False))
            except Exception:
                pass
        if dfs:
            merged = pd.concat(dfs, ignore_index=True)
            merged.to_csv(EVTX_CSV, index=False)
            print(f"[+] EvtxECmd: {len(merged):,} events merged.")
            return True
    print("[-] EvtxECmd: no output produced.")
    return False

# ════════════════════════════════════════════════════════════════
#  PHASE 2a — TIMESTOMPING  (precision 4-tier)
# ════════════════════════════════════════════════════════════════

def analyze_timestomping(df, install_dt=None, usn_index=None,
                         include_corroborated=False,
                         include_high_delta=False):
    print("[*] Timestomping analysis (strict tiers: EXTREME/CONFIRMED/FUTURE"
          + ("/HIGH_DELTA" if include_high_delta else "") + ")...")

    needed = {"Created0x10", "Created0x30", "FileName"}
    if not needed.issubset(df.columns):
        print(f"[-] Missing: {needed - set(df.columns)}")
        return

    if usn_index is None:
        usn_index = {}
    install_ts = pd.Timestamp(install_dt) if install_dt else None

    work = df.copy()
    work["SI_Created"]  = pd.to_datetime(work["Created0x10"],      errors="coerce")
    work["FN_Created"]  = pd.to_datetime(work["Created0x30"],      errors="coerce")
    work["SI_Modified"] = (pd.to_datetime(work["LastModified0x10"], errors="coerce")
                           if "LastModified0x10" in work.columns else pd.NaT)
    work["FN_Modified"] = (pd.to_datetime(work["LastModified0x30"], errors="coerce")
                           if "LastModified0x30" in work.columns else pd.NaT)
    work = work.dropna(subset=["SI_Created"])

    # Remove always-excluded paths
    if "ParentPath" in work.columns:
        work = work[
            ~work["ParentPath"].str.contains(_BENIGN_RE,   na=False) &
            ~work["ParentPath"].str.contains(_UPDATE_RE,   na=False) &
            ~work["ParentPath"].str.contains(_APPNOISE_RE, na=False)
        ]

    # Drop boring extensions
    work["_ext"] = work["FileName"].astype(str).apply(
        lambda f: os.path.splitext(f)[1].lower())
    work = work[~work["_ext"].isin(BENIGN_EXT)]

    # Remove Zone.Identifier ADS entries
    work = work[~work["FileName"].astype(str).str.contains(
        ":Zone.Identifier", na=False, regex=False)]

    # SI <-> FN delta (positive = FN newer than SI = backdating)
    work["delta_days"] = 0.0
    fn_mask = work["FN_Created"].notna()
    work.loc[fn_mask, "delta_days"] = (
        (work.loc[fn_mask, "FN_Created"] - work.loc[fn_mask, "SI_Created"])
        .dt.total_seconds() / 86400
    )

    findings = []
    stats = {
        "EXTREME": 0, "CONFIRMED": 0, "FUTURE_USER_TS": 0,
        "HIGH_DELTA": 0, "CORROBORATED": 0,
        "suppressed_high_delta": 0, "skipped": 0,
    }
    now_ts = _now()

    for _, r in work.iterrows():
        fname     = str(r["FileName"])
        base      = os.path.basename(fname).lower()
        si_c      = r["SI_Created"]
        fn_c      = r.get("FN_Created", pd.NaT)
        si_m      = r.get("SI_Modified", pd.NaT)
        fn_m      = r.get("FN_Modified", pd.NaT)
        path      = str(r.get("ParentPath", ""))
        delta_d   = float(r.get("delta_days", 0))
        ext       = r["_ext"]
        sensitive = ext in SENSITIVE_EXT
        usn_first = usn_index.get(base)

        # ── Tier 1: EXTREME — SI_Created before year 2000 ────────────────────
        if pd.notna(si_c) and si_c.year < EXTREME_YEAR:
            findings.append({
                "verdict":    "EXTREME",
                "file":       fname, "path": path,
                "si_created": str(si_c),
                "fn_created": str(fn_c) if pd.notna(fn_c) else "N/A",
                "si_modified": str(si_m) if pd.notna(si_m) else "N/A",
                "usn_first":  str(usn_first) if usn_first else "N/A",
                "delta_days": round(abs(delta_d), 1), "sensitive": sensitive,
                "note": f"SI_Created year {si_c.year} is impossible on modern Windows",
            })
            stats["EXTREME"] += 1
            continue

        # ── Tier 2: CONFIRMED — USN activity exists BEFORE SI_Created ────────
        if usn_first is not None and pd.notna(si_c) and sensitive and _is_user_path(path):
            usn_before = (si_c - usn_first).total_seconds() / 86400
            if usn_before > 1:
                findings.append({
                    "verdict":    "CONFIRMED",
                    "file":       fname, "path": path,
                    "si_created": str(si_c),
                    "fn_created": str(fn_c) if pd.notna(fn_c) else "N/A",
                    "si_modified": str(si_m) if pd.notna(si_m) else "N/A",
                    "usn_first":  str(usn_first),
                    "delta_days": round(abs(delta_d), 1), "sensitive": sensitive,
                    "note": (f"USN predates SI_Created by {usn_before:.1f} days — "
                             "file activity before claimed creation date: strong indicator of backdating"),
                })
                stats["CONFIRMED"] += 1
                continue

        # ── Tier 3: FUTURE_USER_TS — timestamp set to future date ─────────────
        if sensitive and _is_direct_user_path(path):
            future_fields = []
            if pd.notna(si_c) and si_c > now_ts + pd.Timedelta(days=1):
                future_fields.append("SI_Created")
            if pd.notna(si_m) and si_m > now_ts + pd.Timedelta(days=1):
                future_fields.append("SI_Modified")
            if future_fields:
                fn_si_created_gap = (
                    round(abs((si_c - fn_c).total_seconds()) / 86400, 1)
                    if pd.notna(fn_c) else None
                )
                findings.append({
                    "verdict":    "FUTURE_USER_TS",
                    "file":       fname, "path": path,
                    "si_created": str(si_c),
                    "fn_created": str(fn_c) if pd.notna(fn_c) else "N/A",
                    "si_modified": str(si_m) if pd.notna(si_m) else "N/A",
                    "fn_modified": str(fn_m) if pd.notna(fn_m) else "N/A",
                    "usn_first":  str(usn_first) if usn_first else "N/A",
                    "delta_days": fn_si_created_gap or round(abs(delta_d), 1),
                    "sensitive":  sensitive,
                    "note": (f"{', '.join(future_fields)} set to future date on "
                             "sensitive file in user folder"),
                })
                stats["FUTURE_USER_TS"] += 1
                continue

        # ── Tier 4: HIGH_DELTA — large gap in user path, sensitive ext ────────
        if (pd.notna(si_c)
                and (install_ts is None or si_c >= install_ts)
                and include_high_delta
                and delta_d >= HIGH_DELTA_DAYS
                and sensitive
                and _is_direct_user_path(path)):
            usn_agrees = False
            if usn_first is not None:
                agree_days = abs((si_c - usn_first).total_seconds()) / 86400
                usn_agrees = agree_days <= 3
            if not usn_agrees:
                findings.append({
                    "verdict":    "HIGH_DELTA",
                    "file":       fname, "path": path,
                    "si_created": str(si_c),
                    "fn_created": str(fn_c) if pd.notna(fn_c) else "N/A",
                    "si_modified": str(si_m) if pd.notna(si_m) else "N/A",
                    "usn_first":  str(usn_first) if usn_first else "N/A",
                    "delta_days": round(delta_d, 1), "sensitive": sensitive,
                    "note": (f"SI<FN gap {delta_d:.0f}d in user path; "
                             f"sensitive file; USN {'absent' if not usn_first else 'does not confirm SI'}"),
                })
                stats["HIGH_DELTA"] += 1
                continue

        if (not include_high_delta
                and pd.notna(si_c)
                and (install_ts is None or si_c >= install_ts)
                and delta_d >= HIGH_DELTA_DAYS
                and sensitive
                and _is_direct_user_path(path)):
            stats["suppressed_high_delta"] += 1
            continue

        # ── Optional Tier 5: CORROBORATED (only with --include-corroborated) ──
        if (include_corroborated
                and pd.notna(fn_c)
                and delta_d >= 2
                and sensitive):
            findings.append({
                "verdict":    "CORROBORATED",
                "file":       fname, "path": path,
                "si_created": str(si_c),
                "fn_created": str(fn_c) if pd.notna(fn_c) else "N/A",
                "si_modified": str(si_m) if pd.notna(si_m) else "N/A",
                "usn_first":  str(usn_first) if usn_first else "N/A",
                "delta_days": round(delta_d, 1), "sensitive": sensitive,
                "note": "FN>SI gap only (noisy — may be Windows update artifact)",
            })
            stats["CORROBORATED"] += 1
            continue

        stats["skipped"] += 1

    report["findings"]["timestomping"] = findings
    report["summary"]["timestomping_count"] = len(findings)
    print(
        f"    {len(findings)} finding(s)  "
        f"[EXTREME:{stats['EXTREME']}  CONFIRMED:{stats['CONFIRMED']}  "
        f"FUTURE_USER_TS:{stats['FUTURE_USER_TS']}  "
        f"HIGH_DELTA:{stats['HIGH_DELTA']}"
        + (f"  CORROBORATED:{stats['CORROBORATED']}"
           if include_corroborated else "")
        + (f"  suppressed_HIGH_DELTA:{stats['suppressed_high_delta']}"
           if not include_high_delta else "")
        + f"  skipped:{stats['skipped']}]"
    )

# ════════════════════════════════════════════════════════════════
#  PHASE 2b — CLOCK ROLLBACK
# ════════════════════════════════════════════════════════════════

def analyze_rollback(df, install_dt=None, show_all=False):
    print("[*] Clock rollback analysis (SI_Created << SI_Modified)...")

    needed = {"Created0x10", "LastModified0x10", "FileName"}
    if not needed.issubset(df.columns):
        print("[-] Required columns missing.")
        return

    work = df.copy()
    for alias, col in [
        ("SI_Created",  "Created0x10"),
        ("SI_Modified", "LastModified0x10"),
        ("SI_Accessed", "LastAccess0x10"),
        ("FN_Created",  "Created0x30"),
    ]:
        if col in df.columns:
            work[alias] = pd.to_datetime(work[col], errors="coerce")

    work = work.dropna(subset=["SI_Created", "SI_Modified"])
    gap = (work["SI_Modified"] - work["SI_Created"]).dt.total_seconds() / 86400
    cands = work[gap >= ROLLBACK_MIN_DAYS].copy()
    cands["gap_days"] = gap[cands.index]

    if "FN_Created" in cands.columns:
        fn_gap = (
            (cands["FN_Created"] - cands["SI_Modified"])
            .dt.total_seconds().abs() / 86400)
        cands["corroborated"] = fn_gap <= 7
    else:
        cands["corroborated"] = False

    if "ParentPath" in cands.columns:
        cands = cands[
            ~cands["ParentPath"].str.contains(_BENIGN_RE,   na=False) &
            ~cands["ParentPath"].str.contains(_UPDATE_RE,   na=False) &
            ~cands["ParentPath"].str.contains(_APPNOISE_RE, na=False)
        ]

    cands = cands[cands["SI_Created"].dt.year >= 1970]
    cands = cands[cands["SI_Created"] <= _now()]
    cands = cands[cands["SI_Modified"] <= _now()]
    cands = cands[~cands["FileName"].str.contains(
        ":Zone.Identifier", na=False, regex=False)]

    if "ParentPath" in cands.columns:
        rollback_ext = SENSITIVE_EXT
        cands["_ext"] = cands["FileName"].astype(str).apply(
            lambda f: os.path.splitext(f)[1].lower())
        cands = cands[
            cands["ParentPath"].astype(str).apply(_is_direct_user_path) &
            cands["_ext"].isin(rollback_ext)
        ]

    if install_dt is not None and "ParentPath" in cands.columns:
        install_ts = pd.Timestamp(install_dt)
        uwp_mask   = cands["ParentPath"].str.contains(
            r"WindowsApps|AppData.Local.Microsoft.WindowsApps",
            na=False, regex=True)
        close_mask = (
            (cands["SI_Created"] - install_ts).dt.total_seconds().abs() < 10800)
        cands = cands[~(uwp_mask & close_mask)]

    total_count = len(cands)
    if not show_all:
        cands = cands[cands["corroborated"] == True]  # noqa

    cands = cands.sort_values(
        ["corroborated", "gap_days"], ascending=[False, False])

    findings = []
    for _, r in cands.iterrows():
        ext = os.path.splitext(str(r["FileName"]))[1].lower()
        findings.append({
            "file":         str(r["FileName"]),
            "path":         str(r.get("ParentPath", "?")),
            "si_created":   str(r["SI_Created"]),
            "si_modified":  str(r["SI_Modified"]),
            "si_accessed":  str(r.get("SI_Accessed", "")),
            "fn_created":   str(r.get("FN_Created", "")),
            "gap_days":     round(float(r["gap_days"]), 1),
            "corroborated": bool(r["corroborated"]),
            "sensitive":    ext in SENSITIVE_EXT,
        })

    report["findings"]["rollback"] = findings
    report["summary"]["rollback_count"]        = total_count
    report["summary"]["rollback_corroborated"] = sum(
        1 for f in findings if f["corroborated"])

    shown = len(findings)
    note  = ("" if show_all
             else f"  (showing {shown} corroborated of {total_count} total)")
    print(f"    {shown} finding(s){note}")

# ════════════════════════════════════════════════════════════════
#  PHASE 2c — WIPING TOOL DETECTION
# ════════════════════════════════════════════════════════════════

def analyze_wiping(df):
    print("[*] Wiping tool detection...")
    if "FileName" not in df.columns:
        return

    pat     = "|".join(WIPING_PATTERNS)
    matches = df[df["FileName"].str.contains(
        pat, case=False, na=False, regex=True)].copy()
    ext_s   = matches["FileName"].apply(
        lambda f: os.path.splitext(f)[1].lower())
    matches = matches[~ext_s.isin(BENIGN_EXT)]

    if "ParentPath" in matches.columns:
        sys_re = re.compile(
            r"WinSxS|System32|SysWOW64|Windows.servicing|Windows.Kits|\\Git\\",
            re.IGNORECASE)
        matches = matches[
            ~matches["ParentPath"].str.contains(sys_re, na=False)]

    findings = [
        {
            "file":    str(r["FileName"]),
            "path":    str(r.get("ParentPath", "?")),
            "in_use":  bool(r.get("InUse", True)),
        }
        for _, r in matches.iterrows()
    ]
    report["findings"]["wiping"] = findings
    report["summary"]["wiping_tools_found"] = len(findings)
    print(f"    {len(findings)} artifact(s)")

# ════════════════════════════════════════════════════════════════
#  PHASE 2d — BULK DELETION
# ════════════════════════════════════════════════════════════════

def analyze_bulk_deletion(df):
    print("[*] Bulk deletion analysis...")
    if "InUse" not in df.columns:
        return

    total   = len(df)
    deleted = int((df["InUse"] == False).sum())  # noqa
    pct     = round((deleted / total * 100) if total else 0, 1)

    report["summary"]["total_mft_records"] = total
    report["summary"]["deleted_records"]   = deleted
    report["summary"]["deletion_pct"]      = pct

    clusters = []
    if "LastModified0x10" in df.columns:
        del_df = df[df["InUse"] == False].copy()  # noqa
        del_df["LM_Date"] = pd.to_datetime(
            del_df["LastModified0x10"], errors="coerce").dt.date
        daily = del_df.groupby("LM_Date").size().sort_values(ascending=False)
        for date, count in daily.head(10).items():
            clusters.append({
                "date":  str(date),
                "count": int(count),
                "spike": count > 1000,
            })

    report["findings"]["bulk_deletion"] = {
        "total": total, "deleted": deleted, "pct": pct, "clusters": clusters}
    top = (f", top spike: {clusters[0]['count']:,} on {clusters[0]['date']}"
           if clusters else "")
    print(f"    {deleted:,} deleted ({pct}%){top}")

# ════════════════════════════════════════════════════════════════
#  PHASE 2e — USN JOURNAL ANALYSIS
# ════════════════════════════════════════════════════════════════

def analyze_usn():
    print("[*] USN Journal analysis...")
    if not os.path.exists(USN_CSV) or os.path.getsize(USN_CSV) < 100:
        report["findings"]["usn_journal"] = []
        print("    [~] No USN CSV — skipped.")
        return None

    try:
        usn = pd.read_csv(USN_CSV, low_memory=False)
    except Exception as exc:
        print(f"    [-] Cannot read USN CSV: {exc}")
        return None

    print(f"    Loaded {len(usn):,} USN records.")
    findings = []

    fn_col     = _col("FileName", "File name", "Name",             df=usn)
    ts_col     = _col("TimeStamp", "Time stamp", "UpdateTimestamp",
                      "Timestamp",                                  df=usn)
    reason_col = _col("Reason", "UpdateReasons",                    df=usn)
    path_col   = _col("FullPath", "ParentPath",                     df=usn)

    # 1 — Wiping tool filenames in USN
    if fn_col:
        pat  = "|".join(WIPING_PATTERNS)
        hits = usn[usn[fn_col].astype(str).str.contains(
            pat, case=False, na=False, regex=True)]
        for _, r in hits.head(20).iterrows():
            findings.append({
                "type":      "wiping_tool_execution",
                "file":      str(r.get(fn_col, "?")),
                "timestamp": str(r.get(ts_col, "?")) if ts_col else "?",
                "reason":    str(r.get(reason_col, "?")) if reason_col else "?",
                "path":      str(r.get(path_col, "?")) if path_col else "?",
                "severity":  "critical", "count": 1,
            })

    # 2 — Bulk delete spikes
    if ts_col and reason_col:
        usn["_ts"]  = pd.to_datetime(usn[ts_col], errors="coerce")
        usn["_del"] = usn[reason_col].astype(str).str.contains(
            "Delete", case=False, na=False)
        del_usn = usn[usn["_del"] & usn["_ts"].notna()].copy()
        if not del_usn.empty:
            del_usn["_hr"] = del_usn["_ts"].dt.floor("h")
            hourly = del_usn.groupby("_hr").size()
            for ts, cnt in hourly[hourly > 300].items():
                findings.append({
                    "type":      "bulk_delete_spike",
                    "timestamp": str(ts), "count": int(cnt),
                    "severity":  "high" if cnt < 2000 else "critical",
                    "file": "", "path": "",
                    "reason": f"{cnt:,} delete operations in 1 hour",
                })

    # 3 — ZZZ rename (SDelete signature) — even 1 is significant
    if fn_col and reason_col:
        zzz = usn[
            usn[fn_col].astype(str).str.startswith("ZZZ", na=False) &
            usn[reason_col].astype(str).str.contains(
                "Rename", case=False, na=False)
        ]
        if not zzz.empty:
            findings.append({
                "type":      "sdelete_rename_pattern",
                "file":      f"{len(zzz)} file(s) renamed to ZZZ… (SDelete signature)",
                "count":     int(len(zzz)),
                "timestamp": str(zzz[ts_col].iloc[0]) if ts_col else "?",
                "severity":  "critical", "path": "",
                "reason":    "SDelete overwrites then renames to ZZZ before deletion",
            })

    # 4 — SDelete by filename in USN change records
    if fn_col:
        sdelete_hits = usn[
            usn[fn_col].astype(str).str.lower().str.contains(
                r"sdelete", na=False, regex=True)
        ]
        for _, r in sdelete_hits.head(5).iterrows():
            findings.append({
                "type":      "sdelete_execution",
                "file":      str(r.get(fn_col, "?")),
                "timestamp": str(r.get(ts_col, "?")) if ts_col else "?",
                "reason":    str(r.get(reason_col, "?")) if reason_col else "?",
                "path":      str(r.get(path_col, "?")) if path_col else "?",
                "severity":  "critical", "count": 1,
            })

    # 5 — Mass ACL changes. Keep this conservative: normal Windows and app
    # maintenance can create hundreds of descriptor changes.
    if reason_col:
        acl = usn[usn[reason_col].astype(str).str.contains(
            "SecurityChange", case=False, na=False)]
        if len(acl) > 1000:
            findings.append({
                "type":      "mass_acl_change",
                "count":     int(len(acl)),
                "timestamp": (str(acl[ts_col].iloc[0])
                              if ts_col and not acl.empty else "?"),
                "severity":  "medium", "file": "", "path": "",
                "reason":    f"{len(acl):,} security descriptor changes",
            })

    report["findings"]["usn_journal"] = findings
    report["summary"]["usn_anomalies"] = len(findings)
    print(f"    {len(findings)} anomaly(ies)")
    return usn

# ════════════════════════════════════════════════════════════════
#  PHASE 2f — $LogFile ANALYSIS
# ════════════════════════════════════════════════════════════════

def analyze_logfile():
    print("[*] $LogFile analysis...")
    if not os.path.exists(LOGF_CSV) or os.path.getsize(LOGF_CSV) < 100:
        report["findings"]["logfile"] = []
        print("    [~] No LogFile CSV — skipped.")
        return None

    try:
        lf = pd.read_csv(LOGF_CSV, low_memory=False)
    except Exception as exc:
        print(f"    [-] Cannot read LogFile CSV: {exc}")
        return None

    print(f"    Loaded {len(lf):,} $LogFile records.")
    findings = []
    redo_col = _col("RedoOperation", "Redo", "Operation", df=lf)
    fn_col   = _col("FileName", "File", "Name",           df=lf)

    if redo_col:
        si_chg = lf[lf[redo_col].astype(str).str.contains(
            "UpdateResidentValue|SetAttributeList", na=False, case=False)]
        if len(si_chg) > 100:
            findings.append({
                "type":     "mass_si_attribute_change",
                "count":    int(len(si_chg)),
                "severity": "high",
                "detail":   (f"{len(si_chg):,} $STANDARD_INFORMATION attribute writes — "
                             "consistent with timestomping tools"),
                "file": "", "path": "", "timestamp": "",
            })

    logfile_size = os.path.getsize(LOGF_FILE) if os.path.exists(LOGF_FILE) else 0
    recs_per_mb  = (len(lf) / (logfile_size / (1024 * 1024))) if logfile_size > 0 else 0
    if 0 < recs_per_mb < 10 and logfile_size > 16_000_000:
        findings.append({
            "type":     "logfile_sparse", "count": len(lf), "severity": "medium",
            "detail":   (f"Very few records for size "
                         f"({logfile_size // 1024 // 1024} MB) — possible erasure"),
            "file": "", "path": "", "timestamp": "",
        })

    if fn_col and redo_col:
        del_ops = lf[lf[redo_col].astype(str).str.contains(
            "DeleteFile|Deallocate", na=False, case=False)]
        sens = del_ops[del_ops[fn_col].astype(str).str.lower().str.contains(
            r"\.(jpg|exe|ps1|py|bat|vbs|zip|rar|pdf)$", na=False, regex=True)]
        for _, r in sens.head(10).iterrows():
            findings.append({
                "type":      "logfile_sensitive_delete",
                "file":      str(r.get(fn_col, "?")),
                "severity":  "high",
                "detail":    "Delete/deallocate on sensitive file",
                "path":      "",
                "timestamp": str(r.get("Timestamp", "?")),
                "count":     1,
            })

    report["findings"]["logfile"] = findings
    report["summary"]["logfile_anomalies"] = len(findings)
    print(f"    {len(findings)} anomaly(ies)")
    return lf

# ════════════════════════════════════════════════════════════════
#  PHASE 2g — EVENT LOG ANALYSIS
# ════════════════════════════════════════════════════════════════

def analyze_evtx():
    print("[*] Event log analysis...")
    findings = []
    _scan_evtx_files(findings)
    _scan_ps_history(findings)

    if os.path.exists(EVTX_CSV) and os.path.getsize(EVTX_CSV) > 100:
        try:
            ev = pd.read_csv(EVTX_CSV, low_memory=False)
            print(f"    Loaded {len(ev):,} parsed events.")
            _analyse_evtx_df(ev, findings)
        except Exception as exc:
            print(f"    [-] Cannot read EVTX CSV: {exc}")

    report["findings"]["evtx"] = findings
    report["summary"]["evtx_anomalies"] = len(findings)
    print(f"    {len(findings)} event log finding(s)")
    return findings


def _scan_evtx_files(findings):
    evtx_path = r"C:\Windows\System32\winevt\Logs"
    try:
        logs     = glob.glob(os.path.join(evtx_path, "*.evtx"))
        total    = len(logs)
        total_mb = sum(os.path.getsize(f) for f in logs) / (1024 * 1024)
        critical = {"Security.evtx", "System.evtx", "Application.evtx"}
        FLOOR, CEIL = 69_632, 74_752
        cleared = []
        for f in logs:
            sz      = os.path.getsize(f)
            is_crit = os.path.basename(f) in critical
            if FLOOR < sz <= CEIL:
                cleared.append({"name": os.path.basename(f),
                                 "size_kb": round(sz / 1024, 1),
                                 "critical": is_crit})
            elif is_crit and sz <= CEIL:
                cleared.append({"name": os.path.basename(f),
                                 "size_kb": round(sz / 1024, 1),
                                 "critical": True})
        report["findings"]["event_logs"] = {
            "total_evtx_files": total,
            "total_size_mb": round(total_mb, 1),
            "cleared_logs": cleared,
            "ps_clearing_commands": [],
        }
        report["summary"]["logs_cleared"] = len(cleared)
        for c in cleared:
            findings.append({
                "type":     "evtx_cleared",
                "severity": "critical" if c["critical"] else "medium",
                "detail":   (f"Log file appears cleared: "
                             f"{c['name']} ({c['size_kb']} KB)"),
                "event_id": None, "timestamp": None, "process": None,
                "file":     c["name"], "channel": c["name"],
            })
    except PermissionError:
        report["findings"]["event_logs"] = {}


def _scan_ps_history(findings):
    CLEAR_CMDS = [
        "clear-eventlog", "wevtutil cl",
        "wevtutil clear-log", "remove-eventlog",
    ]
    ps_hist = os.path.expandvars(
        r"%APPDATA%\Microsoft\Windows\PowerShell"
        r"\PSReadLine\ConsoleHost_history.txt")
    ps_hits = []
    if os.path.exists(ps_hist):
        try:
            content = open(ps_hist, "r", errors="ignore").read().lower()
            ps_hits = [c for c in CLEAR_CMDS if c in content]
        except Exception:
            pass
    if "event_logs" in report["findings"]:
        report["findings"]["event_logs"]["ps_clearing_commands"] = ps_hits
    for h in ps_hits:
        findings.append({
            "type":     "ps_log_clear_command", "severity": "critical",
            "detail":   f"PowerShell history contains: '{h}'",
            "event_id": None, "timestamp": None, "process": "powershell",
            "file":     "", "channel": "PowerShell history",
        })


def _analyse_evtx_df(ev, findings):
    eid_col  = _col("EventId", "EventID", "Id",              df=ev)
    ts_col   = _col("TimeCreated", "Timestamp", "TimeStamp",  df=ev)
    msg_col  = _col("Payload", "Message", "Data",             df=ev)
    ch_col   = _col("Channel", "LogName",                     df=ev)
    proc_col = _col("ExecutableInfo", "ProcessName", "Image", df=ev)

    if eid_col is None:
        return
    ev = ev.copy()
    ev["_eid"] = pd.to_numeric(ev[eid_col], errors="coerce")

    # Event 4616 dedup by seconds precision to avoid same physical event
    # appearing multiple times from merged CSVs.
    tc_all = ev[ev["_eid"] == 4616].copy()
    if ts_col:
        tc_all["_ts_sec"] = pd.to_datetime(
            tc_all[ts_col], errors="coerce").dt.floor("s")
        tc_all = tc_all.drop_duplicates(subset=["_ts_sec"])
    for _, r in tc_all.head(10).iterrows():
        findings.append({
            "type":     "system_time_changed", "severity": "critical",
            "detail":   "System time was changed (Event 4616) — possible clock rollback",
            "event_id": 4616,
            "timestamp": str(r.get(ts_col, "?")) if ts_col else "?",
            "process":  None, "file": "",
            "channel":  str(r.get(ch_col, "Security")),
        })

    # 1102/104 — log cleared
    lc_all = ev[ev["_eid"].isin([1102, 104])].copy()
    if ts_col and ch_col:
        lc_all = lc_all.drop_duplicates(subset=[ts_col, ch_col])
    for _, r in lc_all.head(5).iterrows():
        eid = int(r["_eid"]) if pd.notna(r["_eid"]) else "?"
        findings.append({
            "type":     "event_log_cleared", "severity": "critical",
            "detail":   f"Event log cleared (Event {eid})",
            "event_id": eid,
            "timestamp": str(r.get(ts_col, "?")) if ts_col else "?",
            "process":  None, "file": "",
            "channel":  str(r.get(ch_col, "?")),
        })

    # 4719 — audit policy changed
    audit = ev[ev["_eid"] == 4719]
    if not audit.empty:
        findings.append({
            "type":     "audit_policy_changed", "severity": "high",
            "detail":   f"Audit policy changed {len(audit)}× (Event 4719)",
            "event_id": 4719,
            "timestamp": str(audit[ts_col].iloc[0]) if ts_col else "?",
            "process":  None, "file": "", "channel": "Security",
        })

    # 4688 — suspicious process creation
    if proc_col:
        SUSPICIOUS = [
            "sdelete", "eraser", "bcwipe", "ccleaner", "privazer",
            "timestomp", "timestomper", "metasploit",
            "bulkfilechanger", "bfc.exe",
        ]
        for _, r in ev[ev["_eid"] == 4688].iterrows():
            proc = str(r.get(proc_col, "")).lower()
            if any(s in proc for s in SUSPICIOUS):
                findings.append({
                    "type":     "suspicious_process", "severity": "critical",
                    "detail":   f"Suspicious process: {r.get(proc_col, '?')}",
                    "event_id": 4688,
                    "timestamp": str(r.get(ts_col, "?")) if ts_col else "?",
                    "process":  str(r.get(proc_col, "?")),
                    "file":     str(r.get(proc_col, "")),
                    "channel":  "Security",
                })

    # 7045 — suspicious service install
    if msg_col:
        for _, r in ev[ev["_eid"] == 7045].head(10).iterrows():
            msg = str(r.get(msg_col, "")).lower()
            if any(s in msg for s in [
                    "sdelete", "eraser", "wipe", "shred", "cleaner"]):
                findings.append({
                    "type":     "suspicious_service_install",
                    "severity": "critical",
                    "detail":   (f"Suspicious service (Event 7045): "
                                 f"{r.get(msg_col, '?')[:120]}"),
                    "event_id": 7045,
                    "timestamp": str(r.get(ts_col, "?")) if ts_col else "?",
                    "process":  None, "file": "", "channel": "System",
                })

# ════════════════════════════════════════════════════════════════
#  PHASE 2h — PREFETCH
# ════════════════════════════════════════════════════════════════

def analyze_prefetch():
    print("[*] Prefetch analysis...")
    pf_dir = r"C:\Windows\Prefetch"
    result = {"exists": False, "count": 0, "cleared": False, "suspicious": []}
    if os.path.isdir(pf_dir):
        result["exists"] = True
        try:
            all_pf = glob.glob(os.path.join(pf_dir, "*.pf"))
            result["count"] = len(all_pf)
            if len(all_pf) == 0:
                result["cleared"] = True
                report["summary"]["prefetch_cleared"] = True
            else:
                report["summary"]["prefetch_count"] = len(all_pf)
                result["suspicious"] = [
                    os.path.basename(f) for f in all_pf
                    if any(n in os.path.basename(f).upper()
                           for n in WIPING_PREFETCH_NAMES)
                ]
        except PermissionError:
            result["error"] = "Access denied"
    report["findings"]["prefetch"] = result
    susp = result.get("suspicious", [])
    print(
        f"    Prefetch: "
        f"{'CLEARED' if result['cleared'] else str(result['count']) + ' files'}"
        + (f"  [{len(susp)} suspicious: {', '.join(susp[:3])}]" if susp else "")
    )

# ════════════════════════════════════════════════════════════════
#  PHASE 2i — REGISTRY + NTP
# ════════════════════════════════════════════════════════════════

def analyze_registry():
    print("[*] Registry and NTP checks...")

    def rq(key, val):
        r = subprocess.run(
            ["reg", "query", key, "/v", val],
            capture_output=True, text=True)
        return r.stdout if r.returncode == 0 else ""

    CHECKS = [
        ("EventLog service",
         r"HKLM\SYSTEM\CurrentControlSet\Services\EventLog", "Start",
         lambda o: "DISABLED" if "0x4" in o else "Active",
         lambda o: "0x4" not in o),
        ("Prefetch",
         r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager"
         r"\Memory Management\PrefetchParameters", "EnablePrefetcher",
         lambda o: "DISABLED" if "0x0" in o else "Enabled",
         lambda o: "0x0" not in o),
        ("Windows Time (W32Time)",
         r"HKLM\SYSTEM\CurrentControlSet\Services\W32Time", "Start",
         lambda o: "DISABLED — NTP sync off!" if "0x4" in o else "Active",
         lambda o: "0x4" not in o),
    ]

    ch_list = []
    for name, key, val, detail_fn, ok_fn in CHECKS:
        out = rq(key, val)
        ch_list.append({"name": name, "ok": ok_fn(out), "detail": detail_fn(out)})

    usn_r = subprocess.run(
        ["fsutil", "usn", "queryjournal", "C:"],
        capture_output=True, text=True)
    ch_list.append({"name": "USN Journal", "ok": usn_r.returncode == 0,
                    "detail": "Active" if usn_r.returncode == 0 else "DISABLED"})

    w32 = subprocess.run(
        ["w32tm", "/query", "/status"],
        capture_output=True, text=True)
    ntp_synced, ntp_source, ntp_last = False, "Unknown", "Never"
    if w32.returncode == 0:
        for line in w32.stdout.splitlines():
            ll = line.strip()
            if "Source" in ll:
                src = ll.split(":", 1)[-1].strip()
                ntp_source = src
                ntp_synced = (src not in ("", "unspecified",
                                          "Free-running System Clock")
                              and "Local CMOS" not in src)
            if "Last Successful" in ll:
                ntp_last = ll.split(":", 1)[-1].strip()

    report["meta"]["ntp_synced"]    = ntp_synced
    report["meta"]["ntp_source"]    = ntp_source
    report["meta"]["ntp_last_sync"] = ntp_last
    ch_list.append({"name": "NTP Sync", "ok": ntp_synced,
                    "detail": f"Source: {ntp_source}  |  Last: {ntp_last}"})

    report["findings"]["registry"] = ch_list
    bad = [c["name"] for c in ch_list if not c["ok"]]
    print(f"    {len(bad)} issue(s)"
          + (f": {', '.join(bad)}" if bad else " (all clear)"))

# ════════════════════════════════════════════════════════════════
#  PHASE 3 — CROSS-ARTIFACT CORRELATION
# ════════════════════════════════════════════════════════════════

def correlate(mft_df, usn_df, evtx_findings, install_dt):
    print("[*] Cross-artifact correlation...")
    correlations = []

    rb_findings  = report["findings"]["rollback"]
    ts_findings  = report["findings"]["timestomping"]
    usn_findings = report["findings"]["usn_journal"]
    bd           = report["findings"].get("bulk_deletion", {})

    # Event 4616 dedup by DATE only in correlation panel — prevents the same
    # physical event appearing N times across merged EVTX files.
    tc_events = [f for f in evtx_findings if f.get("type") == "system_time_changed"]
    seen_tc_dates = set()
    for tc in tc_events:
        raw_ts = tc.get("timestamp", "?")
        try:
            date_key = str(pd.to_datetime(raw_ts).floor("min"))
        except Exception:
            date_key = raw_ts[:16]

        if date_key in seen_tc_dates:
            continue
        seen_tc_dates.add(date_key)

        correlations.append({
            "rule":      "CLOCK_ROLLBACK_EVENT",
            "severity":  "critical",
            "title":     "System Time Change Event Confirms Rollback",
            "detail":    (f"Windows Security Event 4616 at {raw_ts[:19]} confirms "
                          f"the system clock was manually changed. "
                          f"{report['summary']['rollback_corroborated']} rollback "
                          "candidates are corroborated by this event."),
            "sources":   ["MFT $STANDARD_INFORMATION",
                          "Windows Security Event Log (4616)"],
            "files":     [f["file"] for f in rb_findings[:5]],
            "timestamp": raw_ts[:19],
        })

    # High-confidence timestomping (EXTREME / CONFIRMED / FUTURE_USER_TS)
    high_conf = [f for f in ts_findings
                 if f.get("verdict") in ("CONFIRMED", "EXTREME", "FUTURE_USER_TS")]
    if high_conf:
        extreme_n  = sum(1 for f in high_conf if f["verdict"] == "EXTREME")
        confirm_n  = sum(1 for f in high_conf if f["verdict"] == "CONFIRMED")
        future_n   = sum(1 for f in high_conf if f["verdict"] == "FUTURE_USER_TS")
        correlations.append({
            "rule":      "TIMESTOMP_HIGH_CONFIDENCE",
            "severity":  "critical",
            "title":     f"High-Confidence Timestomping: {len(high_conf)} file(s)",
            "detail":    (
                (f"{confirm_n} USN-CONFIRMED (activity recorded before claimed creation date). "
                 if confirm_n else "") +
                (f"{extreme_n} EXTREME (SI_Created year < {EXTREME_YEAR}, "
                 f"impossible on modern Windows). " if extreme_n else "") +
                (f"{future_n} FUTURE_USER_TS (timestamp set to future date "
                 f"on sensitive file in user folder). " if future_n else "") +
                "These findings are strong indicators of timestamp manipulation."
            ),
            "sources":   ["MFT $STANDARD_INFORMATION", "MFT $FILE_NAME",
                          "$UsnJrnl:$J"],
            "files":     [f["file"] for f in high_conf[:10]],
            "timestamp": "?",
        })

    # HIGH_DELTA timestomping
    high_delta = [f for f in ts_findings if f.get("verdict") == "HIGH_DELTA"]
    if high_delta:
        correlations.append({
            "rule":      "TIMESTOMP_HIGH_DELTA",
            "severity":  "high",
            "title":     f"Large Timestamp Gap in User Files: {len(high_delta)} file(s)",
            "detail":    (f"{len(high_delta)} sensitive files in user paths have "
                          f"SI_Created more than {HIGH_DELTA_DAYS} days older than "
                          "FN_Created, with SI_Created after OS install date. "
                          "Consistent with BulkFileChanger-style backdating."),
            "sources":   ["MFT $STANDARD_INFORMATION", "MFT $FILE_NAME"],
            "files":     [f["file"] for f in high_delta[:10]],
            "timestamp": "?",
        })

    # MFT rollback + USN timestamp within 1 hour
    if usn_df is not None and rb_findings:
        fn_col = _col("FileName", "File name", "Name",             df=usn_df)
        ts_col = _col("TimeStamp", "Time stamp", "UpdateTimestamp",
                      "Timestamp",                                  df=usn_df)
        if fn_col and ts_col:
            usn_copy = usn_df.copy()
            usn_copy["_ts"]   = pd.to_datetime(usn_copy[ts_col], errors="coerce")
            usn_copy["_base"] = usn_copy[fn_col].astype(str).str.lower().str.strip()
            usn_names = set(usn_copy["_base"].dropna())
            confirmed = []
            for f in rb_findings:
                fname = str(f["file"]).lower()
                if fname not in usn_names:
                    continue
                rows   = usn_copy[usn_copy["_base"] == fname]
                usn_ts = rows["_ts"].dropna()
                si_mod = pd.to_datetime(f["si_modified"], errors="coerce")
                if not usn_ts.empty and pd.notna(si_mod):
                    if (usn_ts - si_mod).dt.total_seconds().abs().min() < 3600:
                        confirmed.append(f)
            if confirmed:
                correlations.append({
                    "rule":      "MFT_USN_ROLLBACK_CONFIRMED",
                    "severity":  "critical",
                    "title":     (f"MFT Rollback Confirmed by USN "
                                  f"({len(confirmed)} files)"),
                    "detail":    (f"{len(confirmed)} rollback-flagged files have "
                                  "USN records within 1 hour of their SI_Modified "
                                  "timestamp."),
                    "sources":   ["MFT $STANDARD_INFORMATION", "$UsnJrnl:$J"],
                    "files":     [f["file"] for f in confirmed[:10]],
                    "timestamp": confirmed[0].get("si_modified", "?"),
                })

    # SDelete evidence
    sdelete_usn = [f for f in usn_findings
                   if f.get("type") in ("sdelete_rename_pattern",
                                         "sdelete_execution",
                                         "wiping_tool_execution")]
    if sdelete_usn:
        correlations.append({
            "rule":      "SDELETE_CONFIRMED",
            "severity":  "critical",
            "title":     (f"SDelete/Wiping Activity in USN Journal "
                          f"({len(sdelete_usn)} records)"),
            "detail":    ("USN Journal records show secure deletion activity. "
                          "SDelete renames files to ZZZ… before overwriting and "
                          "deleting — this pattern is unique to SDelete."),
            "sources":   ["$UsnJrnl:$J"],
            "files":     [f["file"] for f in sdelete_usn[:5]],
            "timestamp": sdelete_usn[0].get("timestamp", "?"),
        })

    # Wiping tool prefetch files
    pf      = report["findings"].get("prefetch", {})
    susp_pf = pf.get("suspicious", [])
    if susp_pf:
        correlations.append({
            "rule":      "WIPING_TOOL_PREFETCH",
            "severity":  "critical",
            "title":     (f"Wiping Tool Execution Confirmed by Prefetch "
                          f"({len(susp_pf)} entries)"),
            "detail":    (f"Prefetch files: {', '.join(susp_pf[:5])}. "
                          "Prefetch records execution even after the tool is "
                          "deleted — this is strong execution evidence."),
            "sources":   ["C:\\Windows\\Prefetch"],
            "files":     susp_pf[:5],
            "timestamp": "?",
        })

    # Prefetch cleared + wiping tool in USN
    wipe_usn = [f for f in usn_findings
                if f.get("type") == "wiping_tool_execution"]
    if pf.get("cleared") and wipe_usn:
        correlations.append({
            "rule":      "PREFETCH_CLEARED_AFTER_WIPE",
            "severity":  "critical",
            "title":     "Prefetch Cleared After Wiping Tool Execution",
            "detail":    (f"Prefetch folder is empty AND USN shows wiping tools: "
                          f"{', '.join(f['file'] for f in wipe_usn[:3])}."),
            "sources":   ["C:\\Windows\\Prefetch", "$UsnJrnl:$J"],
            "files":     [f["file"] for f in wipe_usn],
            "timestamp": wipe_usn[0].get("timestamp", "?") if wipe_usn else "?",
        })

    # USN bulk delete + MFT deletion spike
    usn_spikes = [f for f in usn_findings if f.get("type") == "bulk_delete_spike"]
    mft_spikes = [c for c in bd.get("clusters", []) if c.get("spike")]
    if usn_spikes and mft_spikes:
        usn_dates = set()
        for s in usn_spikes:
            try:
                usn_dates.add(str(pd.to_datetime(s["timestamp"]).date()))
            except Exception:
                pass
        overlap = usn_dates & {c["date"] for c in mft_spikes}
        if overlap:
            correlations.append({
                "rule":      "COORDINATED_WIPE",
                "severity":  "critical",
                "title":     "Coordinated Deletion Confirmed by MFT + USN",
                "detail":    (f"Deletion spikes on same date(s) in both MFT and "
                              f"USN Journal: {', '.join(sorted(overlap))}."),
                "sources":   ["MFT InUse field", "$UsnJrnl:$J delete reasons"],
                "files":     [],
                "timestamp": ", ".join(sorted(overlap)),
            })

    # NTP not synced + corroborated rollback
    corr_rb = report["summary"]["rollback_corroborated"]
    if not report["meta"]["ntp_synced"] and corr_rb > 0:
        correlations.append({
            "rule":      "NTP_DISABLED_WITH_ROLLBACK",
            "severity":  "high",
            "title":     "NTP Not Synced — Rollback Findings Cannot Be Dismissed",
            "detail":    (f"System clock has never NTP-synced. "
                          f"{corr_rb} rollback finding(s) are FN-corroborated "
                          "(internal MFT cross-check) and cannot be explained by "
                          "simple clock drift."),
            "sources":   ["MFT $STANDARD_INFORMATION", "MFT $FILE_NAME",
                          "W32Time registry"],
            "files":     [],
            "timestamp": "?",
        })

    # $LogFile SI changes confirm timestomping
    lf_si = [f for f in report["findings"].get("logfile", [])
             if f.get("type") == "mass_si_attribute_change"]
    if ts_findings and lf_si:
        correlations.append({
            "rule":      "TIMESTOMP_LOGFILE_CONFIRMED",
            "severity":  "critical",
            "title":     "Timestomping Confirmed by $LogFile Attribute Changes",
            "detail":    (f"{report['summary']['timestomping_count']} MFT candidates "
                          f"+ {lf_si[0]['count']:,} $SI overwrites in $LogFile. "
                          "NTFS transaction records cannot be faked by MFT editing alone."),
            "sources":   ["MFT $STANDARD_INFORMATION", "$LogFile transaction log"],
            "files":     [f["file"] for f in ts_findings[:5]],
            "timestamp": "?",
        })

    report["findings"]["correlation"] = correlations
    report["summary"]["correlation_hits"] = len(correlations)
    print(f"    {len(correlations)} correlated finding(s)")
    return correlations

# ════════════════════════════════════════════════════════════════
#  HTTP SERVER + GUI
# ════════════════════════════════════════════════════════════════

def _start_server():
    os.chdir(OUTPUT_DIR)

    class H(http.server.SimpleHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def end_headers(self):
            self.send_header("Access-Control-Allow-Origin", "*")
            super().end_headers()

    with http.server.HTTPServer(("127.0.0.1", GUI_PORT), H) as srv:
        srv.serve_forever()


def launch_gui():
    if not os.path.exists(GUI_HTML):
        print(f"\n[!] GUI not found: {GUI_HTML}")
        print(f"    Report JSON: {REPORT_JSON}")
        return

    threading.Thread(target=_start_server, daemon=True).start()
    import time
    time.sleep(0.6)

    gui_url    = "file:///" + GUI_HTML.replace("\\", "/")
    report_url = f"http://127.0.0.1:{GUI_PORT}/report.json"
    webbrowser.open(f"{gui_url}#{report_url}")
    print(f"\n[+] GUI opened.  Report at: {report_url}")
    print("    Keep this terminal open.  Ctrl+C to stop.\n")
    try:
        while True:
            import time
            time.sleep(60)
    except KeyboardInterrupt:
        print("[*] Server stopped.")

# ════════════════════════════════════════════════════════════════
#  MAIN
# ════════════════════════════════════════════════════════════════

def main():
    global HIGH_DELTA_DAYS

    parser = argparse.ArgumentParser(
        description="DF Anti-Forensic Artifact Detector v5.8")
    parser.add_argument("--no-gui",               action="store_true")
    parser.add_argument("--skip-extract",         action="store_true")
    parser.add_argument("--show-all-rollback",    action="store_true",
                        help="Show all rollback candidates, not just corroborated")
    parser.add_argument("--include-corroborated", action="store_true",
                        help="Also show FN>SI candidates (noisy, many FPs)")
    parser.add_argument("--show-high-delta",      action="store_true",
                        help=("Include heuristic-only HIGH_DELTA timestomping "
                              "findings (off by default to reduce FPs)"))
    parser.add_argument("--high-delta-days",      type=int,
                        default=HIGH_DELTA_DAYS,
                        help=(f"Min SI<FN gap (days) for HIGH_DELTA tier "
                              f"(default {HIGH_DELTA_DAYS})"))
    args = parser.parse_args()
    HIGH_DELTA_DAYS = args.high_delta_days

    print("=" * 66)
    print("  DIGITAL FORENSICS — ANTI-FORENSIC ARTIFACT DETECTOR v5.8")
    print("  MFT · USN · $LogFile · EvtxECmd · Precision 4-Tier Detection")
    print("=" * 66 + "\n")

    check_admin()
    _build_re()

    # Phase 0 — extraction
    if not args.skip_extract:
        extracted = extract_artifacts()
    else:
        print("[~] Skipping extraction — reusing existing files.\n")
        extracted = {
            "MFT":                 os.path.exists(MFT_FILE),
            "LogFile":             os.path.exists(LOGF_FILE),
            "UsnJrnl_J":           (os.path.exists(USN_FILE)
                                    or os.path.exists(USN_CSV)),
            "UsnJrnl_J_csv_ready": (os.path.exists(USN_CSV)
                                    and not os.path.exists(USN_FILE)),
        }

    if not extracted.get("MFT"):
        print("[-] $MFT not available — cannot continue.")
        return

    # Phase 1 — parsing
    if not parse_mft():
        return

    if extracted.get("UsnJrnl_J"):
        parse_usnjrnl(already_csv=extracted.get("UsnJrnl_J_csv_ready", False))

    if extracted.get("LogFile"):
        parse_logfile()

    parse_evtx()

    # Load MFT CSV
    print("\n[*] Loading MFT data...")
    try:
        df = pd.read_csv(MFT_CSV, low_memory=False)
        print(f"[+] {len(df):,} records loaded.\n")
    except Exception as exc:
        print(f"[-] Cannot load MFT CSV: {exc}")
        return

    # Detect OS install date
    print("[*] Detecting OS install date...")
    install_dt = _detect_install_date(df)
    if install_dt:
        report["meta"]["os_install_date"] = str(install_dt.date())

    # Build USN index
    print("[*] Building USN index for cross-validation...")
    usn_df = None
    if os.path.exists(USN_CSV) and os.path.getsize(USN_CSV) > 100:
        try:
            usn_df = pd.read_csv(USN_CSV, low_memory=False)
            print(f"    {len(usn_df):,} USN records.")
        except Exception as exc:
            print(f"    [~] Could not load USN: {exc}")
    usn_index = _build_usn_index(usn_df)
    print(f"    USN index: {len(usn_index):,} unique filenames.\n")

    # Phase 2 — analysis
    print("[*] Running analysis modules...\n")
    analyze_timestomping(
        df, install_dt, usn_index,
        include_corroborated=args.include_corroborated,
        include_high_delta=args.show_high_delta)
    analyze_rollback(df, install_dt, show_all=args.show_all_rollback)
    analyze_wiping(df)
    analyze_bulk_deletion(df)
    analyze_usn()
    analyze_logfile()
    evtx_findings = analyze_evtx()
    analyze_prefetch()
    analyze_registry()

    # Phase 3 — correlation
    print()
    correlate(df, usn_df, evtx_findings, install_dt)

    _save()

    s     = report["summary"]
    ts_f  = report["findings"]["timestomping"]

    extreme_n   = sum(1 for f in ts_f if f.get("verdict") == "EXTREME")
    confirmed_n = sum(1 for f in ts_f if f.get("verdict") == "CONFIRMED")
    hd_n        = sum(1 for f in ts_f if f.get("verdict") == "HIGH_DELTA")
    future_n    = sum(1 for f in ts_f if f.get("verdict") == "FUTURE_USER_TS")
    corr_n      = sum(1 for f in ts_f if f.get("verdict") == "CORROBORATED")

    print(f"\n{'=' * 66}")
    print(f"  Timestomping: {s['timestomping_count']}"
          f"  [EXTREME:{extreme_n}  CONFIRMED:{confirmed_n}"
          f"  FUTURE_USER_TS:{future_n}  HIGH_DELTA:{hd_n}"
          + (f"  CORROBORATED:{corr_n}" if args.include_corroborated else "") + "]")
    print(f"  Rollback    : {len(report['findings']['rollback'])}"
          f"  (corroborated:{s['rollback_corroborated']}, "
          f"raw:{s['rollback_count']})")
    print(f"  Wiping tools: {s['wiping_tools_found']}")
    print(f"  Prefetch    : "
          f"{'CLEARED' if s['prefetch_cleared'] else str(s.get('prefetch_count', 0)) + ' files'}")
    print(f"  Logs cleared: {s['logs_cleared']}")
    print(f"  USN anomalies:{s['usn_anomalies']}")
    print(f"  $LogFile    : {s['logfile_anomalies']}")
    print(f"  Event logs  : {s['evtx_anomalies']}")
    print(f"  Correlations: {s['correlation_hits']}")
    print(f"{'=' * 66}\n")

    if args.include_corroborated:
        print("  [!] --include-corroborated: FN>SI findings included (expect noise)")
    if args.show_high_delta:
        print(f"  Tip: --high-delta-days N  (current: {HIGH_DELTA_DAYS}d)  "
              "to tune the HIGH_DELTA sensitivity")
    else:
        print("  Tip: --show-high-delta enables heuristic-only HIGH_DELTA "
              f"findings (current threshold: {HIGH_DELTA_DAYS}d)")

    if not args.no_gui:
        launch_gui()


if __name__ == "__main__":
    main()

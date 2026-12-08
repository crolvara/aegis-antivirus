# Aegis Antivirus

A user-mode antivirus for Windows: real-time shields, a three-stage detection
engine and a dark Qt interface. Built with Python 3.13 and PySide6.

> **Aegis is a complement to Windows Defender, not a replacement.** It runs
> entirely in user mode - no kernel driver - so it cannot block a file *before*
> it executes. Read [Scope and limitations](#scope-and-limitations) before you
> rely on it for anything.

![Dashboard](screenshots/dashboard.png)

<details>
<summary>More screenshots</summary>

**Real-time shields** - watched folders, protected folders, live status.

![Real-time shields](screenshots/shields.png)

**Settings** - signature updates, optional integrations, scan behaviour.

![Settings](screenshots/settings.png)

</details>

## Features

**Scanning** - quick (user folders, Temp, Startup, running processes), full
(all drives), or a folder you pick. Cancellable, with live counters.

**Three detection stages**, cheapest first; the first conclusive hit wins and
stops the chain:

1. **SHA-256 signatures** - SQLite database, updated from
   [MalwareBazaar](https://bazaar.abuse.ch/) (abuse.ch). Zero false positives,
   but only catches known samples.
2. **YARA rules** - everything in `data/yara/*.yar` is compiled at start-up.
   Drop in your own rules; no code change needed.
3. **PE heuristics** - section entropy (packers), suspicious API imports, W+X
   sections, missing import table. Scores 0-100 against a configurable
   threshold. Reported as *Suspicious*, never *Infected*.

**File Shield** - watches Downloads, Desktop and `%TEMP%` (configurable) with
`watchdog`, waits for a file to stop growing, then runs the full detection
chain and quarantines automatically.

**Ransomware Shield** - behavioural monitoring of Documents and Pictures:
ransomware extensions, ransom-note filenames, mass modification. It **alarms
only** - it never kills processes, because auto-killing the wrong process on a
false positive is more dangerous than the alarm.

**Quarantine** - files are neutralised with an XOR transform (the payload can
no longer execute and no longer trips other AV products), stored with JSON
metadata, and can be restored or deleted permanently.

**VirusTotal** - optional second opinion on any finding, by hash only. The file
itself never leaves the machine. Needs a free API key.

**Interface** - one design system, vector icons drawn at runtime (no binary
assets), in-app toasts, system tray, `Ctrl+1..5` to switch pages, `F5` to
refresh, `Ctrl+Q` to quit.

## Requirements

- Windows 10 or 11
- **Python 3.13** - not 3.14: `yara-python` has no wheels for 3.14 and building
  it from source requires MSVC.

## Install

```
git clone https://github.com/<you>/aegis-antivirus.git
cd aegis-antivirus
py -3.13 -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt
```

## Run

```
start.bat
```

or, to keep a console attached:

```
.venv\Scripts\python.exe -m aegis
```

Closing the window **does not stop protection** - the app stays in the system
tray. To exit: right-click the tray icon → *Exit*.

On first run the signature database contains only the EICAR test hash. Open
*Settings → Virus definitions* and press **Quick update (48 h)** to pull recent
hashes from MalwareBazaar, or **Full update** for the complete feed (~1.1
million hashes, roughly 90 seconds).

## Testing detection

Create a text file containing this marker in a watched folder such as
`Downloads`:

```
AEGIS-AV-DETECTION-TEST-FILE-DO-NOT-PANIC
```

File Shield picks it up and quarantines it within seconds. The standard EICAR
test file also works (by hash and by YARA rule), but Windows Defender usually
deletes it first - hence the custom marker.

> **Note:** this README contains the marker above verbatim, so Aegis will
> quarantine *this file* if you edit it inside a watched folder. Do not clone
> the project into `Downloads`, `Desktop` or `%TEMP%`, or add the project
> directory to *Settings → Exclusions*. See
> [Known issues](#known-issues).

## Scope and limitations

This is a user-mode application. Compared to a commercial endpoint product it
deliberately does **not** have:

| Missing | Why |
|---|---|
| Blocking execution before a file runs | Requires a kernel-mode file system minifilter driver, WHQL-signed by Microsoft |
| Firewall / network-level web shield | Requires a WFP callout driver or a local TLS-intercepting proxy |
| Cloud ML detection | Requires infrastructure and telemetry from millions of endpoints |
| Memory scanner (fileless malware) | Out of scope |
| Self-protection | Malware running as administrator can simply kill the process |

### Known issues

**Notifications are attributed to "Python".** The app runs under `pythonw.exe`
without its own AppUserModelID, so Windows labels tray toasts "Python" with a
generic icon. Fixing it means calling
`SetCurrentProcessExplicitAppUserModelID` at start-up, or packaging the app into
its own executable.

**Ransomware Shield produces false alarms.** The mass-modification trigger
(25 files in 15 seconds) also fires on OneDrive/Dropbox synchronisation, backup
software, another AV's scan, and bulk operations you perform yourself.
Deletions are deliberately not counted - otherwise the app's own bulk
quarantine tripped its own alarm. The threshold remains coarse; a process
whitelist and an entropy check on the modified files would sharpen it.

**Aegis will quarantine files that merely *describe* malware.** A document
containing ransom-note phrases or PowerShell downloader patterns matches the
YARA rules just as a real sample does - the engine has no concept of context.
If you keep security notes, malware research or this project's own source in a
watched folder, exclude that folder in *Settings → Exclusions*. Do not put the
project directory itself under File Shield.

**Windows Defender interferes with testing.** It deletes a raw EICAR file
before Aegis reaches it, which is why the custom marker above exists and why
the bundled EICAR YARA rule is written in fragments rather than the full
canonical string.

## Project layout

```
aegis/
  config.py     JSON settings, paths, defaults
  context.py    AppContext - wires config, engines and shields together
  core/         hashdb, yara_engine, heuristics, scanner, quarantine,
                updater, virustotal, events, paths
  shields/      file_shield (watchdog), ransomware_shield (behavioural)
  gui/          theme (design tokens), icons (vector), widgets, dialogs,
                main_window, pages/
data/
  yara/         detection rules (*.yar) - tracked in git
  quarantine/   neutralised files (generated)
  signatures.db, config.json, events.log   (generated)
```

Everything under `data/` except the YARA rules is generated at runtime and is
git-ignored - it holds machine-specific paths, your API keys and your
quarantine.

## Disclaimer

Aegis is a personal project, not a certified security product. It ships with no
warranty of any kind. Do not use it as the only protection on a machine that
matters. Test any malware samples in an isolated virtual machine, never on a
system you care about.

## License

[MIT](LICENSE)

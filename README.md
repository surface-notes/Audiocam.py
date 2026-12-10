# AudioCam.py

<img width="612" height="141" alt="image" src="https://github.com/user-attachments/assets/72b415cd-3b61-42fe-91d0-81c0108cbb2a" />


Read-only Windows 10/11 auditor for **microphones**, **cameras**, and the **apps and sites that were allowed to use them**. Version 1.2.0.

AudioCam answers three questions about one machine:

1. **Which apps opened the microphone or camera, when, and for how long?** It reads Windows' own last-use records (the ConsentStore registry keys, plus `CapabilityAccessManager.db` where Windows 11 keeps it and it can be read).
2. **Which cameras and capture devices are on the machine now?** It enumerates Plug and Play devices and flags virtual devices and enabled loopback (Stereo Mix).
3. **Which websites hold microphone or camera permission?** It reads the default profile of Chromium-family browsers and Firefox.

It reports what it finds as facts to review, never as verdicts. It records whether each source could be read, so an empty table is never confused with an unreadable one.

It does **not** record audio, open devices, change the registry, capture network traffic, or read cookies, history, passwords or extensions.

```text
python AudioCam.py
```

---

## Requirements

| Item | Notes |
| --- | --- |
| OS | Windows 10 or Windows 11 for a live run |
| Python | 3.10 or later |
| Dependencies | Standard library only. Optional: `pyfiglet` for the banner; `pywin32` for a last-resort WMI device enumeration |
| Privileges | Unelevated is enough for HKCU and the current user's browser profiles. Run elevated for HKLM, other users' loaded hives and `CapabilityAccessManager.db`; some builds restrict the database to SYSTEM even then |

```powershell
pip install pyfiglet   # optional
```

---

## Usage

Run from PowerShell or CMD in the directory that contains `AudioCam.py`.

| Command | Effect |
| --- | --- |
| `python AudioCam.py` | Human-readable report |
| `python AudioCam.py --json` | The full report as JSON on stdout |
| `python AudioCam.py --csv` | The human report, plus `audiocam_historical.csv`, `audiocam_active.csv` and `audiocam_site_permissions.csv` in the current directory |
| `python AudioCam.py --inventory` | Also prints **Table 1b**: hardware nodes with no access timestamp |
| `python AudioCam.py --no-color` | No ANSI colour. A non-empty `NO_COLOR` environment variable does the same |
| `python AudioCam.py --version` | Print the version and exit |

**Exit codes:**
- `0`: the report was produced, including when some sources could not be read.
- `2`: the host is not Windows, or collection failed structurally. In that case AudioCam lists, on stderr, the sources it did read.

**Pre-existing behaviour:** with `--json --csv` together, only JSON is written.

---

## What the report shows

The console report runs top to bottom in this order. Colour is used only on a terminal: red for `Allow` and `LIVE`.

### Scan

Host, the time generated (with the numeric UTC offset first), whether the run was elevated, and the version.

### At a glance

Six lines, each derived only from data already collected:

| Line | Shows |
| --- | --- |
| Consent | Each capability's root value per hive, and whether desktop apps may open it without a per-use prompt |
| Live now | Sessions with a start time and no stop time, with image, capability and start (up to 3, then "+N more") |
| Review | Access traces worth reading first: a signature that is not valid, a binary no longer on disk, or a path in a user-writable folder (`\AppData\`, `\Temp\`, `\Downloads\`, `\Users\Public\`) |
| Devices | Virtual capture devices and enabled loopback |
| Sites | Allow grants per browser, and extra profiles that were not read |
| Sources | Sources that could not be read, grouped as Access Denied or Failed; otherwise "all accessed" |

A line that depends on an unreadable source never shows 0. It says `incomplete — <source> access denied` or `… failed` instead.

### Privacy consent

One row per hive (HKLM, HKCU, other loaded users), with Microphone and Camera columns. An `Allow` at the capability root means desktop apps may open the device without a per-use prompt.

### Source status

Every source, labelled as one of:

| Label | Meaning | Shown on console |
| --- | --- | --- |
| `[Accessed]` | Read successfully | Yes |
| `[Access Denied]` | Exists, but Windows refused access | Yes |
| `[Failed]` | Exists, but could not be read for another reason, such as an empty enumeration, a failed query or a missing tool | Yes |
| absent | Does not exist on this host | No; recorded in `--json` only |

The distinction matters: an empty Table 1 because nothing was recorded and an empty Table 1 because the hive was denied are different claims. Each source is isolated, so one unreadable artifact costs that source only.

### Table 1 — Access traces

One block per app that opened the microphone or camera. LIVE sessions come first, then the longest session.

```text
#3   4h 12m 8s          Microphone   svchost.exe
  Window      2026-08-30 02:14:52  →  2026-08-30 06:27:00
  Path        C:\Users\alice\AppData\Local\Temp\svchost.exe
  Publisher   Unknown  [not signed]
  Hardware    correlated, not measured (no hardware ID is stored on the app key)
                VID_0B0E&PID_0300  Jabra Evolve2 65 Headset Microphone
  Consent     Allow
  Source      ConsentStore · HKCU · NonPackaged
```

- **Publisher** always states its evidence in brackets, strongest first:
  - `[signature valid]`
  - `[signature: <status>]`, such as HashMismatch or NotTrusted
  - `[VersionInfo, unsigned]`
  - `[path heuristic, unverified]`
  - `[not signed]`
  - `[binary no longer present]`
  - `[signature not checked]`
- **Hardware** is either **observed** (read from a device's own instance ID) or **correlated** (the most plausible capture devices on the host). A correlated value is not a measurement: nothing on an app's consent key records which device it used.
- **LIVE** records show `Since` and the running process IDs. Packaged apps can't be matched to a process, and the record says so.

### Table 1b — Hardware inventory (`--inventory` only)

Enum and MMDevices nodes that look like cameras or microphones but have no access timestamp. These show presence on the box, not evidence of use.

### Table 2 — Connected devices

Cameras and capture-capable endpoints that Plug and Play reports now. Each shows:
- Status, Present and Virtual;
- make and model;
- observed hardware ID, instance ID and the enumerator that answered.

Capture-class endpoints whose name says neither input nor output are listed as `Audio (unclassified)` rather than dropped.

### Table 3 — Browser site permissions

Default profile only: Brave, Chrome, Edge, Chromium, Vivaldi, Opera and Firefox, microphone and camera only. Each row shows the capability, the setting, when it was modified and the site (origin).
- Expired grants are left out.
- Session-only grants read `Allow (session)`.
- Extra profiles are named but not read. A Firefox profile that holds stored permissions says so.

---

## Capabilities

| Area | What AudioCam does |
| --- | --- |
| ConsentStore | Walks `microphone` and `webcam` under HKLM, HKCU and every loaded user hive. Resolves the current user's SID so HKCU isn't reported twice. Decodes packaged app names and non-packaged paths. Converts FILETIME timestamps to local time and ISO 8601 with offset. |
| CAM.db | Reads `CapabilityAccessManager.db` read-only. If the file is locked, it reads a private temporary snapshot instead. The write-ahead log is skipped above 256 MB and the report says so. Rows are labelled `Machine DB`, or `CurrentUser DB` for the per-user fallback location. |
| LIVE sessions | A start time without a stop time marks a session LIVE. Running process IDs are attached for non-packaged apps (up to 8, then "+N more"). |
| Publisher evidence | Checks the Authenticode signer and its status (batched through PowerShell), then reads `CompanyName` natively from `version.dll`, then uses directory-name hints. Every tier below a valid signature says so. |
| Hardware IDs | Extracts USB `VID_/PID_` and HDAUDIO `VEN_/DEV_` IDs. The correlated IDs never feed back into the catalogue they come from. |
| Live devices | Tries `Get-PnpDevice` first, then `Win32_PnPEntity`, then `pnputil`, then `pywin32` (optional). `Present` is worked out from Status the same way whichever backend answered. |
| Browsers | Chromium `Preferences` (`media_stream_mic`, `media_stream_camera`) and Firefox `permissions.sqlite`. Firefox's default profile comes from the `[Install…]` section of `profiles.ini`. |
| Output | Deterministic ordering. Wraps to the terminal width and keeps columns aligned with colour on. `--json` and three CSVs; CSV cells that start with `= + - @`, a tab or a carriage return are made safe for spreadsheets. |

---

## Read locations

Everything is opened read-only.

### Registry

```text
HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\microphone
HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\webcam
HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\{microphone,webcam}
HKU\<SID>\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\{microphone,webcam}
    (every loaded user hive except .DEFAULT, S-1-5-18, S-1-5-19, S-1-5-20 and *_Classes)

HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\MMDevices\Audio\Capture\<endpoint>\Properties
HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\MMDevices\Audio\Render\<endpoint>\Properties   (loopback names only)

HKLM\SYSTEM\CurrentControlSet\Enum\{USB, USBVIDEO, SWD, HDAUDIO, BTHENUM, HID}\<device>\<instance>

HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\<SID>   (fallback for resolving the current user's SID)
```

### Files

```text
%ProgramData%\Microsoft\Windows\CapabilityAccessManager\CapabilityAccessManager.db
    (also tried: %ALLUSERSPROFILE%, %SystemDrive%\ProgramData, and %LOCALAPPDATA% as a per-user fallback)

%LOCALAPPDATA%\BraveSoftware\Brave-Browser\User Data\
%LOCALAPPDATA%\Google\Chrome\User Data\
%LOCALAPPDATA%\Microsoft\Edge\User Data\
%LOCALAPPDATA%\Chromium\User Data\
%LOCALAPPDATA%\Vivaldi\User Data\
%APPDATA%\Opera Software\Opera Stable\
%APPDATA%\Mozilla\Firefox\profiles.ini  +  <default profile>\permissions.sqlite
```

### Commands and APIs

- **PowerShell:** `Get-PnpDevice`, `Get-CimInstance Win32_PnPEntity` and `Get-AuthenticodeSignature`.
- **Console tools:** `pnputil /enum-devices` (fallback) and `tasklist`.
- **Windows APIs:**
  - `advapi32` to read the process SID;
  - `version.dll` to read CompanyName;
  - `kernel32` to enable console colour.

**Files written:**
- the three CSVs, only with `--csv`. They overwrite any existing files.
- short-lived private copies of locked SQLite databases, in a temporary folder that is deleted before exit.

---

## Limitations

These are the product boundary. A Table 1 record is an **artifact**, not proof that audio or video left the machine.

| Area | Does not detect or do |
| --- | --- |
| History | A full timeline. ConsentStore keeps the **last session per app**. CAM.db keeps more, but is often unreadable. |
| Below the capability broker | Kernel-mode or filter drivers, raw USB reads, or anything else that never goes through the Capability Access Manager leaves nothing in Table 1. |
| Injection | Code injected into a process that already holds the device is recorded under the host app (for example `teams.exe`). |
| Service accounts | Captures under `LocalSystem`, `LocalService` or `NetworkService` (`S-1-5-18/19/20`) are skipped by design. |
| Device binding | Which physical device an app used. Hardware IDs on Table 1 records are correlated, not measured. |
| Browsers | Which tab held a stream. Permissions held only in non-default profiles. Opera GX, Chrome Canary and Edge Beta/Dev. |
| Content and network | Whether audio was recorded, kept or sent anywhere. AudioCam reads no network data. |
| Policy overlays | Group Policy or MDM settings that the Settings app shows but the ConsentStore root does not. |

**Known issues:**
- **Virtual flag false positive.** Every Windows audio endpoint has an instance ID under `SWD\MMDEVAPI\`, and AudioCam treats any `SWD\` ID as virtual. So real microphones (for example "Microphone Array (Realtek(R) Audio)") appear in Table 2 as `Virtual: Yes`, with a "could be VB-Cable or covert capture software" note, and they're counted under **Devices** in At a glance. Check the device name before acting on that line.
- **CapabilityAccessManager.db** is usually `[Access Denied]` when not elevated on Windows 11, so the Live now and Review lines will often say "incomplete". That's accurate: the database holds history that ConsentStore doesn't.
- **Localised Windows:** the `pnputil` fallback parses English field names, so it returns nothing on a localised host.
- **Timestamps** outside 2000–2100 are discarded, not flagged.
- **The full user SID** is shown once, on the Privacy consent row. Table 1 shows the hive short form (`HKU\S-1-5-21-...-1002`).

---

## Reading the report

1. **Source status first.** `[Access Denied]` or `[Failed]` means a table below is incomplete, not empty.
2. **At a glance**, then **Privacy consent.** If a capability root is `Allow`, any desktop app could open it without a prompt.
3. **Table 1.** Look at:
   - each Publisher bracket;
   - paths in user-writable folders;
   - long sessions and unusual hours;
   - `LIVE` records.
4. **Table 2.** Look for enabled loopback and unexpected virtual devices (see the known issue above).
5. **Table 3,** if a browser appears in Table 1. A long browser session plus an unexpected `Allow` origin is the pattern to check.
6. **Run elevated** for a second pass. It adds HKLM detail, other users' hives and, where permitted, CAM.db.

### Example: what a capture implant would and would not leave

**Assumption:** no anti-forensics.

| How it captured | What AudioCam shows |
| --- | --- |
| Normal Windows audio or camera APIs | A Table 1 record. If the root consent is `Allow`, no prompt appeared, but the use is still recorded. A binary in `Temp` with `[not signed]` and a long overnight window is the strongest signal. |
| Injected into Teams, Zoom or a browser | A record attributed to the host app. Only the session's shape (length, timing) stands out. |
| Kernel or filter driver, raw USB | Nothing in Table 1. A rogue virtual device may appear in Table 2. |
| Service-account context | Recorded by Windows, but not shown (service hives are skipped). |
| A website with a standing grant | A browser record in Table 1 plus the origin in Table 3. Linking the two is up to the reader. |

---

## Output formats

**`--json` keys:** `generated_at`, `generated_at_iso`, `host`, `elevated`, `consent_summary`, `historical`, `access_traces`, `hardware_inventory`, `active`, `site_permissions`, `source_status`.

**`source_status` values:** each entry's `State` is `ok`, `absent` or `fail`. The console labels (Accessed, Access Denied, Failed) are derived from these.

**`historical`:** equals `access_traces`, plus `hardware_inventory` when `--inventory` is given.

**CSV columns:**

```text
audiocam_historical.csv       RecordKind, Source, Capability, Hive, AppType, Application, Developer,
                              DeveloperSource, SignatureStatus, VidPidObserved, VidPidCorrelated,
                              VidPidSource, Consent, LastStart, LastStop, LastStartISO, LastStopISO,
                              Duration, Notes
audiocam_active.csv           Type, Name, Make, Model, VidPidObserved, VidPidSource, InstanceId,
                              Status, Present, Backend, Virtual, Notes
audiocam_site_permissions.csv Browser, Profile, Origin, Capability, Setting, LastModified,
                              LastModifiedISO, Expires, ExtraProfiles
```

**Timestamps:** `LastStart` and `LastStop` are local display strings. Use the `*ISO` fields, which carry a UTC offset, to line up against other logs.

**Sensitive data:** output includes host names, user SIDs, full file paths and website origins. Treat reports as sensitive.

---

## Testing

```bash
python -m unittest discover -s tests -p "test_*.py"
```

There are 65 tests, and they run on any OS. Hand-built test data stands in for the registry, PowerShell and browser readers, while the processing and output code runs for real. The JSON and CSV output is checked byte for byte against copies saved from version 1.1.0.

Because the tests can't touch real Windows sources, bugs in those paths are the most likely to reach you. The virtual-flag issue above is an example. Confirm on a real host.

---

## Safety

AudioCam doesn't turn on capture, persist anything or send data off the host. Use it only on systems you are authorised to audit. The `Disable-PnpDevice` text printed next to Stereo Mix is informational and is never run.

## License

MIT. See [LICENSE](LICENSE).

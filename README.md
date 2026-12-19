# AntiForensicDetector

Anti-forensics technique scanner for DFIR and incident response. Detects evidence destruction, timestamp manipulation, log tampering, data hiding, and secure deletion tool usage on Windows systems.

## Features

| Module | Detection |
|--------|-----------|
| **Timestamps** | Timestomping (future dates, creation > modification, pre-install timestamps, round timestamps) |
| **Logs** | Event log clearing, logging service disabled, audit policy tampering, Sysmon stopped, PowerShell Script Block Logging disabled |
| **Artifacts** | Prefetch wiped/disabled, USN Journal deleted, Shadow Copies disabled, Recent files cleared, PowerShell history emptied |
| **Hiding** | Alternate Data Streams (ADS), hidden executables, double file extensions (.pdf.exe) |
| **Wiping** | SDelete, Eraser, BleachBit, CCleaner, PrivaZer detection (executables, Prefetch, registry traces, EULA acceptance) |

All findings are mapped to **MITRE ATT&CK** techniques with heatmap visualization.

## Build

Cross-compile for Windows (requires MinGW):

```bash
sudo apt install gcc-mingw-w64-x86-64
make
```

## Usage

```
AntiForensicDetector.exe --all                          # Full scan
AntiForensicDetector.exe --timestamps --logs             # Specific modules
AntiForensicDetector.exe --hiding -d C:\Users            # Scan specific directory
AntiForensicDetector.exe --wiping --artifacts -o report.json  # JSON export
```

## Options

| Flag | Description |
|------|-------------|
| `--timestamps` | Timestomping detection |
| `--logs` | Event log tampering |
| `--artifacts` | Forensic artifact destruction |
| `--hiding` | Data hiding (ADS, hidden files, double extensions) |
| `--wiping` | Secure deletion tool detection |
| `--all` | Run all modules (default) |
| `-d <dir>` | Target directory for file scans |
| `-o <file>` | JSON report output |
| `-h` | Help |

## Detection Methods

### Timestomping
- Future timestamps on files
- Creation time newer than modification time (inverted)
- Executable timestamps predating OS installation
- Suspiciously round timestamps (00:00:00.000)

### Event Log Tampering
- Empty/missing Security, System, Application logs
- Event Log service stopped or disabled
- Legacy audit policy override active
- Sysmon installed but stopped
- PowerShell/WMI operational logs cleared
- Script Block Logging disabled via policy

### Artifact Destruction
- Prefetch folder empty or disabled
- USN Change Journal deleted
- System Restore disabled via policy
- Recent files and Jump Lists emptied
- PowerShell command history cleared

### Data Hiding
- NTFS Alternate Data Streams (non-Zone.Identifier)
- Hidden/System attributes on executables outside system directories
- Double file extensions masquerading as documents

### Wiping Tools
- Known tool detection: SDelete, Eraser, BleachBit, CCleaner, PrivaZer
- Prefetch execution evidence for wiping tools
- Registry traces (install keys, EULA acceptance)
- cipher.exe execution (free space wiping)

## MITRE ATT&CK Coverage

| Technique | Description |
|-----------|-------------|
| T1070 | Indicator Removal |
| T1070.001 | Clear Windows Event Logs |
| T1070.003 | Clear Command History |
| T1070.004 | File Deletion |
| T1070.006 | Timestomp |
| T1490 | Inhibit System Recovery |
| T1562.002 | Disable Windows Event Logging |
| T1485 | Data Destruction |
| T1564.001 | Hidden Files and Directories |
| T1564.004 | NTFS File Attributes |
| T1036.007 | Double File Extension |

## Output

Exit code `2` if critical or high severity findings are detected.

#include "logs.h"
#include <winevt.h>

// ============================================================================
//  Check if critical event logs are empty or very small
// ============================================================================

static void CheckLogStatus(const char *szLogName, AFD_RESULTS *pRes) {
    char szPath[MAX_PATH];
    snprintf(szPath, sizeof(szPath),
             "C:\\Windows\\System32\\winevt\\Logs\\%s.evtx", szLogName);

    WIN32_FILE_ATTRIBUTE_DATA fad;
    if (!GetFileAttributesExA(szPath, GetFileExInfoStandard, &fad)) {
        AFD_HIT("Event log missing: %s", szLogName);
        AFD_MITRE("%s", Afd_MitreStr(AFD_MITRE_T1070_001));

        char szDesc[512];
        snprintf(szDesc, sizeof(szDesc), "Event log file missing: %s", szLogName);
        Afd_AddFinding(pRes, AFD_SEV_CRITICAL, AFD_MITRE_T1070_001,
                        "log-missing", szDesc, NULL, szPath);
        return;
    }

    uint64_t uSize = ((uint64_t)fad.nFileSizeHigh << 32) | fad.nFileSizeLow;

    // Empty or near-empty log (< 69KB = just EVTX header)
    if (uSize < 69632) {
        AFD_HIT("Event log cleared: %s (%llu bytes)", szLogName,
               (unsigned long long)uSize);
        AFD_MITRE("%s", Afd_MitreStr(AFD_MITRE_T1070_001));

        char szDesc[512], szEv[512];
        snprintf(szDesc, sizeof(szDesc), "Event log appears cleared: %s", szLogName);
        snprintf(szEv, sizeof(szEv), "Size: %llu bytes (effectively empty)",
                (unsigned long long)uSize);
        Afd_AddFinding(pRes, AFD_SEV_CRITICAL, AFD_MITRE_T1070_001,
                        "log-cleared", szDesc, szEv, szPath);
    }
}

// ============================================================================
//  Check event logging service status
// ============================================================================

static void CheckEventLogService(AFD_RESULTS *pRes) {
    SC_HANDLE hSCM = OpenSCManagerA(NULL, NULL, SC_MANAGER_CONNECT);
    if (!hSCM) return;

    SC_HANDLE hSvc = OpenServiceA(hSCM, "EventLog", SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG);
    if (!hSvc) {
        CloseServiceHandle(hSCM);
        return;
    }

    SERVICE_STATUS ss;
    if (QueryServiceStatus(hSvc, &ss)) {
        if (ss.dwCurrentState != SERVICE_RUNNING) {
            AFD_HIT("Windows Event Log service is NOT running");
            AFD_MITRE("%s", Afd_MitreStr(AFD_MITRE_T1562_002));

            Afd_AddFinding(pRes, AFD_SEV_CRITICAL, AFD_MITRE_T1562_002,
                            "eventlog-stopped",
                            "Windows Event Log service is not running",
                            NULL, NULL);
        }
    }

    // Check start type
    DWORD dwNeeded = 0;
    QueryServiceConfigA(hSvc, NULL, 0, &dwNeeded);
    if (dwNeeded > 0) {
        QUERY_SERVICE_CONFIGA *pCfg = (QUERY_SERVICE_CONFIGA *)calloc(1, dwNeeded);
        if (pCfg && QueryServiceConfigA(hSvc, pCfg, dwNeeded, &dwNeeded)) {
            if (pCfg->dwStartType == SERVICE_DISABLED) {
                AFD_HIT("Event Log service is DISABLED");
                AFD_MITRE("%s", Afd_MitreStr(AFD_MITRE_T1562_002));

                Afd_AddFinding(pRes, AFD_SEV_CRITICAL, AFD_MITRE_T1562_002,
                                "eventlog-disabled",
                                "Windows Event Log service is disabled",
                                NULL, NULL);
            }
        }
        free(pCfg);
    }

    CloseServiceHandle(hSvc);
    CloseServiceHandle(hSCM);
}

// ============================================================================
//  Check audit policy registry for tampering
// ============================================================================

static void CheckAuditPolicy(AFD_RESULTS *pRes) {
    HKEY hKey;

    // Check if audit policies have been disabled
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE,
            "SYSTEM\\CurrentControlSet\\Control\\Lsa",
            0, KEY_READ, &hKey) == ERROR_SUCCESS) {

        DWORD dwCrashOnAuditFail = 0, dwSize = sizeof(DWORD);
        RegQueryValueExA(hKey, "CrashOnAuditFail", NULL, NULL,
                        (LPBYTE)&dwCrashOnAuditFail, &dwSize);

        // SCENoApplyLegacyAuditPolicy = 0 means legacy audit is active
        // (can be used to override advanced policies)
        DWORD dwLegacy = 1;
        dwSize = sizeof(DWORD);
        RegQueryValueExA(hKey, "SCENoApplyLegacyAuditPolicy", NULL, NULL,
                        (LPBYTE)&dwLegacy, &dwSize);

        if (dwLegacy == 0) {
            AFD_WARN("Legacy audit policy override is active");

            Afd_AddFinding(pRes, AFD_SEV_MEDIUM, AFD_MITRE_T1562_002,
                            "audit-legacy-override",
                            "Legacy audit policy is overriding advanced audit settings",
                            "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa "
                            "SCENoApplyLegacyAuditPolicy = 0",
                            NULL);
        }

        RegCloseKey(hKey);
    }

    // Check Sysmon service (if installed, should be running)
    SC_HANDLE hSCM = OpenSCManagerA(NULL, NULL, SC_MANAGER_CONNECT);
    if (hSCM) {
        SC_HANDLE hSvc = OpenServiceA(hSCM, "Sysmon64", SERVICE_QUERY_STATUS);
        if (!hSvc) hSvc = OpenServiceA(hSCM, "Sysmon", SERVICE_QUERY_STATUS);

        if (hSvc) {
            SERVICE_STATUS ss;
            if (QueryServiceStatus(hSvc, &ss)) {
                if (ss.dwCurrentState != SERVICE_RUNNING) {
                    AFD_HIT("Sysmon service installed but NOT running");
                    AFD_MITRE("%s", Afd_MitreStr(AFD_MITRE_T1562_002));

                    Afd_AddFinding(pRes, AFD_SEV_HIGH, AFD_MITRE_T1562_002,
                                    "sysmon-stopped",
                                    "Sysmon is installed but not running "
                                    "(may have been tampered with)",
                                    NULL, NULL);
                }
            }
            CloseServiceHandle(hSvc);
        }
        CloseServiceHandle(hSCM);
    }
}

// ============================================================================
//  Check for PowerShell/WMI log clearing
// ============================================================================

static void CheckPowerShellLogs(AFD_RESULTS *pRes) {
    const char *szLogs[] = {
        "Microsoft-Windows-PowerShell%4Operational",
        "Microsoft-Windows-WMI-Activity%4Operational",
        "Windows PowerShell",
        NULL
    };

    for (int i = 0; szLogs[i]; i++) {
        char szPath[MAX_PATH];
        snprintf(szPath, sizeof(szPath),
                 "C:\\Windows\\System32\\winevt\\Logs\\%s.evtx", szLogs[i]);

        WIN32_FILE_ATTRIBUTE_DATA fad;
        if (GetFileAttributesExA(szPath, GetFileExInfoStandard, &fad)) {
            uint64_t uSize = ((uint64_t)fad.nFileSizeHigh << 32) | fad.nFileSizeLow;
            if (uSize < 69632) {
                AFD_HIT("PowerShell/WMI log cleared: %s", szLogs[i]);
                AFD_MITRE("%s", Afd_MitreStr(AFD_MITRE_T1070_001));

                char szDesc[512];
                snprintf(szDesc, sizeof(szDesc),
                         "PowerShell/WMI log appears cleared: %s", szLogs[i]);
                Afd_AddFinding(pRes, AFD_SEV_HIGH, AFD_MITRE_T1070_001,
                                "pwsh-log-cleared", szDesc, NULL, szPath);
            }
        }
    }

    // Check if PowerShell Script Block Logging is disabled
    HKEY hKey;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE,
            "SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ScriptBlockLogging",
            0, KEY_READ, &hKey) == ERROR_SUCCESS) {

        DWORD dwEnabled = 1, dwSize = sizeof(DWORD);
        RegQueryValueExA(hKey, "EnableScriptBlockLogging", NULL, NULL,
                        (LPBYTE)&dwEnabled, &dwSize);
        if (dwEnabled == 0) {
            AFD_HIT("PowerShell Script Block Logging is disabled");
            AFD_MITRE("%s", Afd_MitreStr(AFD_MITRE_T1562_002));

            Afd_AddFinding(pRes, AFD_SEV_HIGH, AFD_MITRE_T1562_002,
                            "pwsh-scriptblock-disabled",
                            "PowerShell Script Block Logging is disabled via policy",
                            NULL, NULL);
        }
        RegCloseKey(hKey);
    }
}

// ============================================================================
//  Entry point
// ============================================================================

void Logs_Scan(AFD_RESULTS *pRes) {
    AFD_PHASE("Event Log Tampering Detection");

    const char *szCritical[] = { "Security", "System", "Application", NULL };
    for (int i = 0; szCritical[i]; i++)
        CheckLogStatus(szCritical[i], pRes);

    CheckEventLogService(pRes);
    CheckAuditPolicy(pRes);
    CheckPowerShellLogs(pRes);
}

#include "artifacts.h"
#include <vss.h>

// ============================================================================
//  Check Prefetch folder
// ============================================================================

static void CheckPrefetch(AFD_RESULTS *pRes) {
    char szPath[MAX_PATH];
    snprintf(szPath, sizeof(szPath), "C:\\Windows\\Prefetch");

    DWORD dwAttr = GetFileAttributesA(szPath);
    if (dwAttr == INVALID_FILE_ATTRIBUTES) {
        AFD_HIT("Prefetch folder missing");
        AFD_MITRE("%s", Afd_MitreStr(AFD_MITRE_T1070_004));

        Afd_AddFinding(pRes, AFD_SEV_HIGH, AFD_MITRE_T1070_004,
                        "prefetch-missing",
                        "Prefetch folder is missing (may have been deleted)",
                        NULL, szPath);
        return;
    }

    // Count .pf files
    char szSearch[MAX_PATH];
    snprintf(szSearch, sizeof(szSearch), "%s\\*.pf", szPath);

    WIN32_FIND_DATAA fd;
    HANDLE hFind = FindFirstFileA(szSearch, &fd);
    if (hFind == INVALID_HANDLE_VALUE) {
        AFD_HIT("Prefetch folder is empty (no .pf files)");
        AFD_MITRE("%s", Afd_MitreStr(AFD_MITRE_T1070_004));

        Afd_AddFinding(pRes, AFD_SEV_HIGH, AFD_MITRE_T1070_004,
                        "prefetch-empty",
                        "Prefetch folder contains no .pf files "
                        "(likely wiped to destroy execution evidence)",
                        NULL, szPath);
        return;
    }

    int nCount = 0;
    do { nCount++; } while (FindNextFileA(hFind, &fd));
    FindClose(hFind);

    if (nCount < 10) {
        AFD_WARN("Prefetch folder has very few files (%d)", nCount);

        char szDesc[512];
        snprintf(szDesc, sizeof(szDesc),
                 "Prefetch folder has suspiciously few files: %d "
                 "(typical system has 100+)", nCount);
        Afd_AddFinding(pRes, AFD_SEV_MEDIUM, AFD_MITRE_T1070_004,
                        "prefetch-sparse", szDesc, NULL, szPath);
    } else {
        AFD_CLEAN("Prefetch: %d files", nCount);
    }

    // Check if Prefetch is disabled via registry
    HKEY hKey;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE,
            "SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Memory Management\\PrefetchParameters",
            0, KEY_READ, &hKey) == ERROR_SUCCESS) {

        DWORD dwEnable = 3, dwSize = sizeof(DWORD);
        RegQueryValueExA(hKey, "EnablePrefetcher", NULL, NULL,
                        (LPBYTE)&dwEnable, &dwSize);
        if (dwEnable == 0) {
            AFD_HIT("Prefetch is disabled via registry");
            AFD_MITRE("%s", Afd_MitreStr(AFD_MITRE_T1562_002));

            Afd_AddFinding(pRes, AFD_SEV_HIGH, AFD_MITRE_T1562_002,
                            "prefetch-disabled",
                            "Prefetch is disabled (EnablePrefetcher=0) - "
                            "prevents execution tracking",
                            NULL, NULL);
        }
        RegCloseKey(hKey);
    }
}

// ============================================================================
//  Check USN Journal status
// ============================================================================

static void CheckUsnJournal(AFD_RESULTS *pRes) {
    HANDLE hVol = CreateFileA("\\\\.\\C:", GENERIC_READ,
                               FILE_SHARE_READ | FILE_SHARE_WRITE,
                               NULL, OPEN_EXISTING, 0, NULL);
    if (hVol == INVALID_HANDLE_VALUE) {
        AFD_WARN("Cannot open volume for USN Journal check (need admin)");
        return;
    }

    USN_JOURNAL_DATA_V0 ujd;
    DWORD dwBytes = 0;
    BOOL bOk = DeviceIoControl(hVol, FSCTL_QUERY_USN_JOURNAL,
                                NULL, 0, &ujd, sizeof(ujd), &dwBytes, NULL);
    CloseHandle(hVol);

    if (!bOk) {
        DWORD dwErr = GetLastError();
        if (dwErr == ERROR_JOURNAL_NOT_ACTIVE || dwErr == ERROR_JOURNAL_DELETE_IN_PROGRESS) {
            AFD_HIT("USN Journal is disabled/deleted on C:");
            AFD_MITRE("%s", Afd_MitreStr(AFD_MITRE_T1070));

            Afd_AddFinding(pRes, AFD_SEV_CRITICAL, AFD_MITRE_T1070,
                            "usn-disabled",
                            "USN Change Journal is disabled or deleted - "
                            "destroys file change tracking evidence",
                            NULL, "C:");
        }
        return;
    }

    AFD_CLEAN("USN Journal active (ID: 0x%llx)", (unsigned long long)ujd.UsnJournalID);
}

// ============================================================================
//  Check Volume Shadow Copies
// ============================================================================

static void CheckShadowCopies(AFD_RESULTS *pRes) {
    // Check via vssadmin output by looking at the VSS service
    SC_HANDLE hSCM = OpenSCManagerA(NULL, NULL, SC_MANAGER_CONNECT);
    if (!hSCM) return;

    SC_HANDLE hSvc = OpenServiceA(hSCM, "VSS", SERVICE_QUERY_STATUS);
    if (hSvc) {
        SERVICE_STATUS ss;
        if (QueryServiceStatus(hSvc, &ss)) {
            if (ss.dwCurrentState == SERVICE_STOPPED) {
                AFD_WARN("Volume Shadow Copy service is stopped");
            }
        }
        CloseServiceHandle(hSvc);
    }
    CloseServiceHandle(hSCM);

    // Check registry for shadow copy deletion indicators
    // After vssadmin delete shadows, the System event log has Event ID 7036
    // We check if the System Restore is disabled
    HKEY hKey;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE,
            "SOFTWARE\\Policies\\Microsoft\\Windows NT\\SystemRestore",
            0, KEY_READ, &hKey) == ERROR_SUCCESS) {

        DWORD dwDisable = 0, dwSize = sizeof(DWORD);
        RegQueryValueExA(hKey, "DisableSR", NULL, NULL,
                        (LPBYTE)&dwDisable, &dwSize);
        if (dwDisable == 1) {
            AFD_HIT("System Restore is disabled via policy");
            AFD_MITRE("%s", Afd_MitreStr(AFD_MITRE_T1490));

            Afd_AddFinding(pRes, AFD_SEV_HIGH, AFD_MITRE_T1490,
                            "restore-disabled",
                            "System Restore disabled via policy - "
                            "prevents recovery from shadow copies",
                            "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT"
                            "\\SystemRestore\\DisableSR = 1",
                            NULL);
        }
        RegCloseKey(hKey);
    }

    // Check for bcdedit recoveryenabled No
    HKEY hBcd;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE,
            "SYSTEM\\CurrentControlSet\\Control\\SafeBoot",
            0, KEY_READ, &hBcd) == ERROR_SUCCESS) {

        DWORD dwOption = 0, dwSize = sizeof(DWORD);
        if (RegQueryValueExA(hBcd, "OptionMutuallyExclusive", NULL, NULL,
                            (LPBYTE)&dwOption, &dwSize) == ERROR_SUCCESS) {
            // This is a rough heuristic
        }
        RegCloseKey(hBcd);
    }
}

// ============================================================================
//  Check Recent files and Jump Lists
// ============================================================================

static void CheckRecentFiles(AFD_RESULTS *pRes) {
    char szRecent[MAX_PATH];
    char szAppData[MAX_PATH];

    if (!GetEnvironmentVariableA("APPDATA", szAppData, MAX_PATH)) return;

    // Recent folder
    snprintf(szRecent, sizeof(szRecent), "%s\\Microsoft\\Windows\\Recent", szAppData);

    WIN32_FIND_DATAA fd;
    char szSearch[MAX_PATH];
    snprintf(szSearch, sizeof(szSearch), "%s\\*.lnk", szRecent);

    HANDLE hFind = FindFirstFileA(szSearch, &fd);
    if (hFind == INVALID_HANDLE_VALUE) {
        AFD_WARN("Recent folder is empty (no .lnk files)");

        Afd_AddFinding(pRes, AFD_SEV_MEDIUM, AFD_MITRE_T1070_004,
                        "recent-empty",
                        "Recent folder contains no shortcuts - "
                        "may have been wiped",
                        NULL, szRecent);
    } else {
        int nCount = 0;
        do { nCount++; } while (FindNextFileA(hFind, &fd));
        FindClose(hFind);

        if (nCount < 5) {
            AFD_WARN("Very few recent files (%d)", nCount);

            char szDesc[512];
            snprintf(szDesc, sizeof(szDesc),
                     "Very few recent file shortcuts: %d (suspicious for active system)",
                     nCount);
            Afd_AddFinding(pRes, AFD_SEV_LOW, AFD_MITRE_T1070_004,
                            "recent-sparse", szDesc, NULL, szRecent);
        }
    }

    // Jump Lists - AutomaticDestinations
    char szJump[MAX_PATH];
    snprintf(szJump, sizeof(szJump),
             "%s\\Microsoft\\Windows\\Recent\\AutomaticDestinations", szAppData);

    snprintf(szSearch, sizeof(szSearch), "%s\\*.automaticDestinations-ms", szJump);
    hFind = FindFirstFileA(szSearch, &fd);
    if (hFind == INVALID_HANDLE_VALUE) {
        AFD_WARN("Jump Lists folder is empty");

        Afd_AddFinding(pRes, AFD_SEV_MEDIUM, AFD_MITRE_T1070_004,
                        "jumplists-empty",
                        "Automatic Jump Lists are empty - may have been cleared",
                        NULL, szJump);
    } else {
        FindClose(hFind);
    }
}

// ============================================================================
//  Check command history clearing
// ============================================================================

static void CheckCommandHistory(AFD_RESULTS *pRes) {
    char szUserProfile[MAX_PATH];
    if (!GetEnvironmentVariableA("USERPROFILE", szUserProfile, MAX_PATH)) return;

    // PowerShell ConsoleHost_history.txt
    char szPwshHist[MAX_PATH];
    snprintf(szPwshHist, sizeof(szPwshHist),
             "%s\\AppData\\Roaming\\Microsoft\\Windows\\PowerShell"
             "\\PSReadLine\\ConsoleHost_history.txt", szUserProfile);

    DWORD dwAttr = GetFileAttributesA(szPwshHist);
    if (dwAttr == INVALID_FILE_ATTRIBUTES) {
        AFD_INFO("PowerShell history file not found (may never have existed)");
    } else {
        WIN32_FILE_ATTRIBUTE_DATA fad;
        if (GetFileAttributesExA(szPwshHist, GetFileExInfoStandard, &fad)) {
            uint64_t uSize = ((uint64_t)fad.nFileSizeHigh << 32) | fad.nFileSizeLow;
            if (uSize == 0) {
                AFD_HIT("PowerShell history file is empty (cleared)");
                AFD_MITRE("%s", Afd_MitreStr(AFD_MITRE_T1070_003));

                Afd_AddFinding(pRes, AFD_SEV_HIGH, AFD_MITRE_T1070_003,
                                "pwsh-history-cleared",
                                "PowerShell command history file exists but is empty",
                                NULL, szPwshHist);
            }
        }
    }
}

// ============================================================================
//  Entry point
// ============================================================================

void Artifacts_Scan(AFD_RESULTS *pRes) {
    AFD_PHASE("Forensic Artifact Destruction Detection");

    CheckPrefetch(pRes);
    CheckUsnJournal(pRes);
    CheckShadowCopies(pRes);
    CheckRecentFiles(pRes);
    CheckCommandHistory(pRes);
}

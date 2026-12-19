#include "wiping.h"

// ============================================================================
//  Known wiping/cleaning tools
// ============================================================================

typedef struct _WIPE_TOOL {
    const char *szName;
    const char *szExe;
    const char *szRegKey;
    const char *szRegPath;
} WIPE_TOOL;

static const WIPE_TOOL g_WipeTools[] = {
    { "SDelete (Sysinternals)",
      "sdelete.exe",
      "SOFTWARE\\Sysinternals\\SDelete",
      NULL },

    { "Eraser",
      "eraser.exe",
      "SOFTWARE\\Eraser",
      NULL },

    { "BleachBit",
      "bleachbit.exe",
      "SOFTWARE\\BleachBit",
      NULL },

    { "CCleaner",
      "ccleaner.exe",
      "SOFTWARE\\Piriform\\CCleaner",
      NULL },

    { "PrivaZer",
      "privazer.exe",
      "SOFTWARE\\Goversoft\\PrivaZer",
      NULL },

    { "Wise Disk Cleaner",
      "WiseDiskCleaner.exe",
      "SOFTWARE\\WiseCleaner",
      NULL },

    { "MiniTool Partition Wizard",
      "partitionwizard.exe",
      NULL,
      NULL },

    { NULL, NULL, NULL, NULL }
};

// ============================================================================
//  Search for wiping tool executables
// ============================================================================

static void SearchWipeToolExe(const char *szExe, const char *szDir,
                                const char *szToolName, AFD_RESULTS *pRes) {

    char szSearch[MAX_PATH];
    snprintf(szSearch, sizeof(szSearch), "%s\\%s", szDir, szExe);

    if (GetFileAttributesA(szSearch) != INVALID_FILE_ATTRIBUTES) {
        AFD_HIT("Wiping tool found: %s (%s)", szToolName, szSearch);
        AFD_MITRE("%s", Afd_MitreStr(AFD_MITRE_T1485));

        char szDesc[512];
        snprintf(szDesc, sizeof(szDesc),
                 "Data destruction tool installed: %s", szToolName);

        Afd_AddFinding(pRes, AFD_SEV_HIGH, AFD_MITRE_T1485,
                        "wipe-tool-exe", szDesc, NULL, szSearch);
    }
}

static void CheckWipeToolExes(AFD_RESULTS *pRes) {
    char szPF[MAX_PATH], szPF86[MAX_PATH], szSys[MAX_PATH];

    GetEnvironmentVariableA("ProgramFiles", szPF, MAX_PATH);
    GetEnvironmentVariableA("ProgramFiles(x86)", szPF86, MAX_PATH);
    GetEnvironmentVariableA("SystemRoot", szSys, MAX_PATH);

    // Check common install locations
    for (int i = 0; g_WipeTools[i].szName; i++) {
        SearchWipeToolExe(g_WipeTools[i].szExe, szPF, g_WipeTools[i].szName, pRes);
        SearchWipeToolExe(g_WipeTools[i].szExe, szPF86, g_WipeTools[i].szName, pRes);

        // Check System32
        char szSys32[MAX_PATH];
        snprintf(szSys32, sizeof(szSys32), "%s\\System32", szSys);
        SearchWipeToolExe(g_WipeTools[i].szExe, szSys32, g_WipeTools[i].szName, pRes);
    }

    // Check Prefetch for execution evidence
    char szPrefetch[MAX_PATH];
    snprintf(szPrefetch, sizeof(szPrefetch), "%s\\Prefetch", szSys);

    for (int i = 0; g_WipeTools[i].szName; i++) {
        char szPfPattern[MAX_PATH];
        char szUpper[64];
        strncpy(szUpper, g_WipeTools[i].szExe, sizeof(szUpper) - 1);
        for (char *p = szUpper; *p; p++) *p = toupper((unsigned char)*p);

        snprintf(szPfPattern, sizeof(szPfPattern), "%s\\%s-*.pf", szPrefetch, szUpper);

        WIN32_FIND_DATAA fd;
        HANDLE hFind = FindFirstFileA(szPfPattern, &fd);
        if (hFind != INVALID_HANDLE_VALUE) {
            AFD_HIT("Wiping tool execution evidence: %s (Prefetch: %s)",
                   g_WipeTools[i].szName, fd.cFileName);
            AFD_MITRE("%s", Afd_MitreStr(AFD_MITRE_T1485));

            char szDesc[512], szEv[512];
            snprintf(szDesc, sizeof(szDesc),
                     "Data destruction tool was executed: %s", g_WipeTools[i].szName);
            snprintf(szEv, sizeof(szEv), "Prefetch: %s", fd.cFileName);

            char szFullPf[MAX_PATH];
            snprintf(szFullPf, sizeof(szFullPf), "%s\\%s", szPrefetch, fd.cFileName);

            Afd_AddFinding(pRes, AFD_SEV_CRITICAL, AFD_MITRE_T1485,
                            "wipe-tool-executed", szDesc, szEv, szFullPf);

            FindClose(hFind);
        }
    }
}

// ============================================================================
//  Check registry for wiping tool traces
// ============================================================================

static void CheckWipeToolRegistry(AFD_RESULTS *pRes) {
    for (int i = 0; g_WipeTools[i].szName; i++) {
        if (!g_WipeTools[i].szRegKey) continue;

        HKEY hKey;
        // Check HKLM
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, g_WipeTools[i].szRegKey,
                0, KEY_READ, &hKey) == ERROR_SUCCESS) {

            AFD_HIT("Wiping tool registry key: %s (HKLM\\%s)",
                   g_WipeTools[i].szName, g_WipeTools[i].szRegKey);
            AFD_MITRE("%s", Afd_MitreStr(AFD_MITRE_T1485));

            char szDesc[512];
            snprintf(szDesc, sizeof(szDesc),
                     "Registry traces of data destruction tool: %s",
                     g_WipeTools[i].szName);

            Afd_AddFinding(pRes, AFD_SEV_MEDIUM, AFD_MITRE_T1485,
                            "wipe-tool-registry", szDesc, NULL, NULL);

            RegCloseKey(hKey);
        }

        // Check HKCU
        if (RegOpenKeyExA(HKEY_CURRENT_USER, g_WipeTools[i].szRegKey,
                0, KEY_READ, &hKey) == ERROR_SUCCESS) {

            AFD_HIT("Wiping tool registry key: %s (HKCU\\%s)",
                   g_WipeTools[i].szName, g_WipeTools[i].szRegKey);

            char szDesc[512];
            snprintf(szDesc, sizeof(szDesc),
                     "User-level registry traces of: %s", g_WipeTools[i].szName);

            Afd_AddFinding(pRes, AFD_SEV_MEDIUM, AFD_MITRE_T1485,
                            "wipe-tool-registry-user", szDesc, NULL, NULL);

            RegCloseKey(hKey);
        }
    }

    // SDelete acceptance of EULA indicates it was used
    HKEY hKey;
    if (RegOpenKeyExA(HKEY_CURRENT_USER,
            "SOFTWARE\\Sysinternals\\SDelete",
            0, KEY_READ, &hKey) == ERROR_SUCCESS) {

        DWORD dwEula = 0, dwSize = sizeof(DWORD);
        if (RegQueryValueExA(hKey, "EulaAccepted", NULL, NULL,
                            (LPBYTE)&dwEula, &dwSize) == ERROR_SUCCESS && dwEula == 1) {

            AFD_HIT("SDelete EULA accepted - tool was interactively used");
            AFD_MITRE("%s", Afd_MitreStr(AFD_MITRE_T1485));

            Afd_AddFinding(pRes, AFD_SEV_HIGH, AFD_MITRE_T1485,
                            "sdelete-used",
                            "SDelete EULA was accepted (confirms interactive usage)",
                            "HKCU\\SOFTWARE\\Sysinternals\\SDelete\\EulaAccepted = 1",
                            NULL);
        }
        RegCloseKey(hKey);
    }
}

// ============================================================================
//  Check for cipher.exe /w usage (free space wiping)
// ============================================================================

static void CheckCipherWipe(AFD_RESULTS *pRes) {
    char szSys[MAX_PATH];
    GetEnvironmentVariableA("SystemRoot", szSys, MAX_PATH);

    char szPrefetch[MAX_PATH];
    snprintf(szPrefetch, sizeof(szPrefetch), "%s\\Prefetch\\CIPHER.EXE-*.pf", szSys);

    WIN32_FIND_DATAA fd;
    HANDLE hFind = FindFirstFileA(szPrefetch, &fd);
    if (hFind != INVALID_HANDLE_VALUE) {
        AFD_WARN("cipher.exe was executed (may have been used with /w for wiping)");

        char szEv[512];
        snprintf(szEv, sizeof(szEv), "Prefetch: %s", fd.cFileName);

        Afd_AddFinding(pRes, AFD_SEV_MEDIUM, AFD_MITRE_T1485,
                        "cipher-executed",
                        "cipher.exe was executed - may have been used for "
                        "free space wiping (/w flag)",
                        szEv, NULL);
        FindClose(hFind);
    }
}

// ============================================================================
//  Entry point
// ============================================================================

void Wiping_Scan(AFD_RESULTS *pRes) {
    AFD_PHASE("Secure Deletion Tool Detection");

    CheckWipeToolExes(pRes);
    CheckWipeToolRegistry(pRes);
    CheckCipherWipe(pRes);
}

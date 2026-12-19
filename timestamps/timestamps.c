#include "timestamps.h"

// ============================================================================
//  Get OS installation date from registry
// ============================================================================

static FILETIME GetInstallDate(void) {
    FILETIME ft = {0};
    HKEY hKey;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE,
            "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion",
            0, KEY_READ, &hKey) == ERROR_SUCCESS) {

        DWORD dwInstall = 0, dwSize = sizeof(dwInstall);
        if (RegQueryValueExA(hKey, "InstallDate", NULL, NULL,
                (LPBYTE)&dwInstall, &dwSize) == ERROR_SUCCESS) {
            // Unix timestamp to FILETIME
            uint64_t u = ((uint64_t)dwInstall + 11644473600ULL) * 10000000ULL;
            ft.dwLowDateTime  = (DWORD)(u & 0xFFFFFFFF);
            ft.dwHighDateTime = (DWORD)(u >> 32);
        }
        RegCloseKey(hKey);
    }
    return ft;
}

// ============================================================================
//  Check a single file for timestamp anomalies
// ============================================================================

static void CheckFileTimestamps(const char *szPath, FILETIME ftInstall,
                                 AFD_RESULTS *pRes) {

    HANDLE hFile = CreateFileA(szPath, GENERIC_READ, FILE_SHARE_READ,
                                NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    if (hFile == INVALID_HANDLE_VALUE) return;

    FILETIME ftCreate, ftAccess, ftWrite;
    if (!GetFileTime(hFile, &ftCreate, &ftAccess, &ftWrite)) {
        CloseHandle(hFile);
        return;
    }
    CloseHandle(hFile);

    char szCreate[32], szWrite[32];
    Afd_FtToStr(ftCreate, szCreate, sizeof(szCreate));
    Afd_FtToStr(ftWrite, szWrite, sizeof(szWrite));

    // --- Future timestamps ---
    if (Afd_IsFutureTime(ftCreate) || Afd_IsFutureTime(ftWrite)) {
        AFD_HIT("Future timestamp: %s", szPath);
        AFD_MITRE("%s", Afd_MitreStr(AFD_MITRE_T1070_006));

        char szDesc[512], szEv[512];
        snprintf(szDesc, sizeof(szDesc), "Future timestamp detected: %s", szPath);
        snprintf(szEv, sizeof(szEv), "Created: %s | Modified: %s", szCreate, szWrite);

        Afd_AddFinding(pRes, AFD_SEV_HIGH, AFD_MITRE_T1070_006,
                        "timestomp-future", szDesc, szEv, szPath);
        return;
    }

    // --- Creation time newer than modification time ---
    if (CompareFileTime(&ftCreate, &ftWrite) > 0) {
        double dDiff = Afd_FtDiffSec(ftCreate, ftWrite);
        if (dDiff > 60.0) { // Allow small clock skew
            AFD_HIT("Creation > Modification: %s (%.0fs delta)", szPath, dDiff);
            AFD_MITRE("%s", Afd_MitreStr(AFD_MITRE_T1070_006));

            char szDesc[512], szEv[512];
            snprintf(szDesc, sizeof(szDesc),
                     "Creation time newer than modification: %s", szPath);
            snprintf(szEv, sizeof(szEv),
                     "Created: %s | Modified: %s | Delta: %.0fs",
                     szCreate, szWrite, dDiff);

            Afd_AddFinding(pRes, AFD_SEV_HIGH, AFD_MITRE_T1070_006,
                            "timestomp-inversion", szDesc, szEv, szPath);
            return;
        }
    }

    // --- Timestamp before OS install ---
    if (Afd_FtToU64(ftInstall) > 0 && CompareFileTime(&ftWrite, &ftInstall) < 0) {
        // Only flag executables and scripts
        const char *szExt = PathFindExtensionA(szPath);
        if (szExt && (_stricmp(szExt, ".exe") == 0 || _stricmp(szExt, ".dll") == 0 ||
                      _stricmp(szExt, ".ps1") == 0 || _stricmp(szExt, ".bat") == 0 ||
                      _stricmp(szExt, ".vbs") == 0 || _stricmp(szExt, ".js") == 0)) {

            AFD_HIT("Pre-install timestamp on executable: %s", szPath);
            AFD_MITRE("%s", Afd_MitreStr(AFD_MITRE_T1070_006));

            char szDesc[512], szEv[512];
            char szInstStr[32];
            Afd_FtToStr(ftInstall, szInstStr, sizeof(szInstStr));
            snprintf(szDesc, sizeof(szDesc),
                     "Executable timestamp predates OS install: %s", szPath);
            snprintf(szEv, sizeof(szEv),
                     "File modified: %s | OS installed: %s", szWrite, szInstStr);

            Afd_AddFinding(pRes, AFD_SEV_MEDIUM, AFD_MITRE_T1070_006,
                            "timestomp-preinstall", szDesc, szEv, szPath);
        }
    }

    // --- Suspicious round timestamps (exactly midnight, 0 nanoseconds) ---
    SYSTEMTIME st;
    FileTimeToSystemTime(&ftCreate, &st);
    if (st.wHour == 0 && st.wMinute == 0 && st.wSecond == 0 &&
        st.wMilliseconds == 0) {
        // Check modification too
        SYSTEMTIME stw;
        FileTimeToSystemTime(&ftWrite, &stw);
        if (stw.wHour == 0 && stw.wMinute == 0 && stw.wSecond == 0 &&
            stw.wMilliseconds == 0) {

            const char *szExt = PathFindExtensionA(szPath);
            if (szExt && (_stricmp(szExt, ".exe") == 0 || _stricmp(szExt, ".dll") == 0)) {

                AFD_WARN("Round timestamps (midnight): %s", szPath);

                char szDesc[512];
                snprintf(szDesc, sizeof(szDesc),
                         "Suspiciously round timestamps (00:00:00.000): %s", szPath);

                Afd_AddFinding(pRes, AFD_SEV_LOW, AFD_MITRE_T1070_006,
                                "timestomp-round", szDesc, NULL, szPath);
            }
        }
    }
}

// ============================================================================
//  Recursive directory scan
// ============================================================================

static void ScanDirectory(const char *szDir, FILETIME ftInstall,
                           AFD_RESULTS *pRes, int nDepth) {
    if (nDepth > 10) return;

    char szSearch[MAX_PATH];
    snprintf(szSearch, sizeof(szSearch), "%s\\*", szDir);

    WIN32_FIND_DATAA fd;
    HANDLE hFind = FindFirstFileA(szSearch, &fd);
    if (hFind == INVALID_HANDLE_VALUE) return;

    do {
        if (fd.cFileName[0] == '.') continue;

        char szFull[MAX_PATH];
        snprintf(szFull, sizeof(szFull), "%s\\%s", szDir, fd.cFileName);

        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            ScanDirectory(szFull, ftInstall, pRes, nDepth + 1);
        } else {
            CheckFileTimestamps(szFull, ftInstall, pRes);
        }
    } while (FindNextFileA(hFind, &fd));

    FindClose(hFind);
}

// ============================================================================
//  Entry point
// ============================================================================

void Timestamps_Scan(const char *szDir, AFD_RESULTS *pRes) {
    AFD_PHASE("Timestomping Detection");

    FILETIME ftInstall = GetInstallDate();
    char szInstStr[32];
    if (Afd_FtToU64(ftInstall) > 0) {
        Afd_FtToStr(ftInstall, szInstStr, sizeof(szInstStr));
        AFD_INFO("OS install date: %s", szInstStr);
    }

    const char *szTarget = szDir;
    if (!szTarget || !szTarget[0]) szTarget = "C:\\";

    AFD_INFO("Scanning: %s", szTarget);
    ScanDirectory(szTarget, ftInstall, pRes, 0);
}

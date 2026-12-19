#include "hiding.h"

// ============================================================================
//  Scan for Alternate Data Streams
// ============================================================================

static void CheckADS(const char *szPath, AFD_RESULTS *pRes) {
    WIN32_FIND_STREAM_DATA fsd;
    HANDLE hStream = FindFirstStreamW(
        (LPCWSTR)NULL, FindStreamInfoStandard, &fsd, 0);

    // Use wide string version
    WCHAR szWide[MAX_PATH];
    MultiByteToWideChar(CP_ACP, 0, szPath, -1, szWide, MAX_PATH);

    hStream = FindFirstStreamW(szWide, FindStreamInfoStandard, &fsd, 0);
    if (hStream == INVALID_HANDLE_VALUE) return;

    int nStreams = 0;
    do {
        // Skip the default $DATA stream
        if (wcscmp(fsd.cStreamName, L"::$DATA") == 0) continue;

        // Skip common legitimate streams
        if (wcsstr(fsd.cStreamName, L":Zone.Identifier:") != NULL) continue;
        if (wcsstr(fsd.cStreamName, L":encryptable:") != NULL) continue;
        if (wcsstr(fsd.cStreamName, L":favicon:") != NULL) continue;

        nStreams++;

        AFD_HIT("Alternate Data Stream: %s%S (%lld bytes)",
               szPath, fsd.cStreamName, fsd.StreamSize.QuadPart);
        AFD_MITRE("%s", Afd_MitreStr(AFD_MITRE_T1564_004));

        char szDesc[512], szEv[512];
        snprintf(szDesc, sizeof(szDesc),
                 "Hidden Alternate Data Stream on: %s", szPath);

        char szStreamName[256];
        WideCharToMultiByte(CP_ACP, 0, fsd.cStreamName, -1,
                            szStreamName, sizeof(szStreamName), NULL, NULL);
        snprintf(szEv, sizeof(szEv),
                 "Stream: %s | Size: %lld bytes",
                 szStreamName, fsd.StreamSize.QuadPart);

        AFD_SEVERITY sev = AFD_SEV_MEDIUM;
        if (fsd.StreamSize.QuadPart > 1024) sev = AFD_SEV_HIGH;

        Afd_AddFinding(pRes, sev, AFD_MITRE_T1564_004,
                        "ads-hidden", szDesc, szEv, szPath);

    } while (FindNextStreamW(hStream, &fsd));

    FindClose(hStream);
}

// ============================================================================
//  Check for hidden/system attribute abuse
// ============================================================================

static void CheckHiddenExecutables(const char *szPath, DWORD dwAttr,
                                     AFD_RESULTS *pRes) {

    if (!(dwAttr & FILE_ATTRIBUTE_HIDDEN) && !(dwAttr & FILE_ATTRIBUTE_SYSTEM))
        return;

    const char *szExt = PathFindExtensionA(szPath);
    if (!szExt) return;

    // Flag hidden executables
    if (_stricmp(szExt, ".exe") == 0 || _stricmp(szExt, ".dll") == 0 ||
        _stricmp(szExt, ".scr") == 0 || _stricmp(szExt, ".bat") == 0 ||
        _stricmp(szExt, ".cmd") == 0 || _stricmp(szExt, ".ps1") == 0 ||
        _stricmp(szExt, ".vbs") == 0 || _stricmp(szExt, ".js") == 0 ||
        _stricmp(szExt, ".hta") == 0) {

        // Skip known system locations
        if (_strnicmp(szPath, "C:\\Windows\\", 11) == 0) return;
        if (_strnicmp(szPath, "C:\\Program Files", 16) == 0) return;

        const char *szAttrStr = (dwAttr & FILE_ATTRIBUTE_SYSTEM) ? "Hidden+System" : "Hidden";

        AFD_HIT("Hidden executable: %s [%s]", szPath, szAttrStr);
        AFD_MITRE("%s", Afd_MitreStr(AFD_MITRE_T1564_001));

        char szDesc[512], szEv[512];
        snprintf(szDesc, sizeof(szDesc),
                 "Hidden executable found: %s", szPath);
        snprintf(szEv, sizeof(szEv), "Attributes: %s", szAttrStr);

        Afd_AddFinding(pRes, AFD_SEV_HIGH, AFD_MITRE_T1564_001,
                        "hidden-executable", szDesc, szEv, szPath);
    }
}

// ============================================================================
//  Check for double file extensions
// ============================================================================

static void CheckDoubleExtension(const char *szPath, AFD_RESULTS *pRes) {
    const char *szFile = PathFindFileNameA(szPath);
    if (!szFile) return;

    // Find second-to-last dot
    const char *pLast = strrchr(szFile, '.');
    if (!pLast || pLast == szFile) return;

    // Look for another dot before the last one
    const char *pPrev = NULL;
    for (const char *p = szFile; p < pLast; p++) {
        if (*p == '.') pPrev = p;
    }

    if (!pPrev) return;

    // Check if the real extension is executable
    if (_stricmp(pLast, ".exe") == 0 || _stricmp(pLast, ".scr") == 0 ||
        _stricmp(pLast, ".bat") == 0 || _stricmp(pLast, ".cmd") == 0 ||
        _stricmp(pLast, ".com") == 0 || _stricmp(pLast, ".pif") == 0 ||
        _stricmp(pLast, ".hta") == 0 || _stricmp(pLast, ".vbs") == 0 ||
        _stricmp(pLast, ".js") == 0  || _stricmp(pLast, ".ps1") == 0) {

        // Check if the fake extension looks like a document
        char szFake[32] = {0};
        size_t nLen = pLast - pPrev;
        if (nLen < sizeof(szFake))
            strncpy(szFake, pPrev, nLen);

        if (_stricmp(szFake, ".pdf") == 0 || _stricmp(szFake, ".doc") == 0 ||
            _stricmp(szFake, ".docx") == 0 || _stricmp(szFake, ".xls") == 0 ||
            _stricmp(szFake, ".xlsx") == 0 || _stricmp(szFake, ".txt") == 0 ||
            _stricmp(szFake, ".jpg") == 0 || _stricmp(szFake, ".png") == 0 ||
            _stricmp(szFake, ".mp4") == 0 || _stricmp(szFake, ".zip") == 0) {

            AFD_HIT("Double extension: %s", szFile);
            AFD_MITRE("%s", Afd_MitreStr(AFD_MITRE_T1036_007));

            char szDesc[512];
            snprintf(szDesc, sizeof(szDesc),
                     "Double file extension detected: %s "
                     "(masquerading as %s but actually %s)",
                     szFile, szFake, pLast);

            Afd_AddFinding(pRes, AFD_SEV_HIGH, AFD_MITRE_T1036_007,
                            "double-extension", szDesc, NULL, szPath);
        }
    }
}

// ============================================================================
//  Recursive directory scan
// ============================================================================

static void ScanDirectory(const char *szDir, AFD_RESULTS *pRes, int nDepth) {
    if (nDepth > 8) return;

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
            ScanDirectory(szFull, pRes, nDepth + 1);
        } else {
            CheckADS(szFull, pRes);
            CheckHiddenExecutables(szFull, fd.dwFileAttributes, pRes);
            CheckDoubleExtension(szFull, pRes);
        }
    } while (FindNextFileA(hFind, &fd));

    FindClose(hFind);
}

// ============================================================================
//  Entry point
// ============================================================================

void Hiding_Scan(const char *szDir, AFD_RESULTS *pRes) {
    AFD_PHASE("Data Hiding Detection");

    const char *szTarget = szDir;
    if (!szTarget || !szTarget[0]) szTarget = "C:\\Users";

    AFD_INFO("Scanning: %s", szTarget);
    ScanDirectory(szTarget, pRes, 0);
}

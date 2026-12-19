#ifndef AFD_COMMON_H
#define AFD_COMMON_H

#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <shlwapi.h>
#include <time.h>

// ============================================================================
//  AntiForensicDetector - common types, macros, MITRE mappings
// ============================================================================

#define AFD_ZERO(p, sz)  memset((p), 0, (sz))

// ANSI color output (red/amber theme for anti-forensics detection)
#define AFD_OK(fmt, ...)    printf("  [\033[38;5;82m+\033[0m] " fmt "\n", ##__VA_ARGS__)
#define AFD_ERR(fmt, ...)   printf("  [\033[38;5;196m!\033[0m] " fmt "\n", ##__VA_ARGS__)
#define AFD_INFO(fmt, ...)  printf("  [\033[38;5;245m*\033[0m] " fmt "\n", ##__VA_ARGS__)
#define AFD_WARN(fmt, ...)  printf("  [\033[38;5;220m~\033[0m] " fmt "\n", ##__VA_ARGS__)
#define AFD_PHASE(fmt, ...) printf("\n  [\033[38;5;208m>\033[0m] " fmt "\n", ##__VA_ARGS__)
#define AFD_HIT(fmt, ...)   printf("  [\033[38;5;196mHIT\033[0m] " fmt "\n", ##__VA_ARGS__)
#define AFD_CLEAN(fmt, ...) printf("  [\033[38;5;82mOK\033[0m] " fmt "\n", ##__VA_ARGS__)
#define AFD_MITRE(fmt, ...) printf("        \033[38;5;245mMITRE: " fmt "\033[0m\n", ##__VA_ARGS__)

// Severity levels
typedef enum {
    AFD_SEV_INFO     = 0,
    AFD_SEV_LOW      = 1,
    AFD_SEV_MEDIUM   = 2,
    AFD_SEV_HIGH     = 3,
    AFD_SEV_CRITICAL = 4
} AFD_SEVERITY;

// MITRE ATT&CK technique IDs (Defense Evasion / Anti-Forensics)
typedef enum {
    AFD_MITRE_NONE           = 0,
    AFD_MITRE_T1070,         // Indicator Removal
    AFD_MITRE_T1070_001,     // Clear Windows Event Logs
    AFD_MITRE_T1070_003,     // Clear Command History
    AFD_MITRE_T1070_004,     // File Deletion
    AFD_MITRE_T1070_006,     // Timestomp
    AFD_MITRE_T1070_009,     // Clear Persistence
    AFD_MITRE_T1564_001,     // Hidden Files and Directories
    AFD_MITRE_T1564_004,     // NTFS File Attributes (ADS)
    AFD_MITRE_T1490,         // Inhibit System Recovery
    AFD_MITRE_T1562_002,     // Disable Windows Event Logging
    AFD_MITRE_T1485,         // Data Destruction
    AFD_MITRE_T1027,         // Obfuscated Files or Information
    AFD_MITRE_T1036_007,     // Double File Extension
} AFD_MITRE_ID;

static inline const char *Afd_MitreStr(AFD_MITRE_ID id) {
    switch (id) {
        case AFD_MITRE_T1070:     return "T1070 - Indicator Removal";
        case AFD_MITRE_T1070_001: return "T1070.001 - Clear Windows Event Logs";
        case AFD_MITRE_T1070_003: return "T1070.003 - Clear Command History";
        case AFD_MITRE_T1070_004: return "T1070.004 - File Deletion";
        case AFD_MITRE_T1070_006: return "T1070.006 - Timestomp";
        case AFD_MITRE_T1070_009: return "T1070.009 - Clear Persistence";
        case AFD_MITRE_T1564_001: return "T1564.001 - Hidden Files and Directories";
        case AFD_MITRE_T1564_004: return "T1564.004 - NTFS File Attributes";
        case AFD_MITRE_T1490:     return "T1490 - Inhibit System Recovery";
        case AFD_MITRE_T1562_002: return "T1562.002 - Disable Event Logging";
        case AFD_MITRE_T1485:     return "T1485 - Data Destruction";
        case AFD_MITRE_T1027:     return "T1027 - Obfuscated Files";
        case AFD_MITRE_T1036_007: return "T1036.007 - Double File Extension";
        default: return "N/A";
    }
}

// Finding entry
typedef struct _AFD_FINDING {
    AFD_SEVERITY  Severity;
    AFD_MITRE_ID  MitreId;
    char          szCategory[48];
    char          szDescription[512];
    char          szEvidence[512];
    char          szPath[MAX_PATH];
} AFD_FINDING;

#define AFD_MAX_FINDINGS 512

// Results container
typedef struct _AFD_RESULTS {
    AFD_FINDING  Findings[AFD_MAX_FINDINGS];
    uint32_t     dwCount;
    uint32_t     dwCritical;
    uint32_t     dwHigh;
    uint32_t     dwMedium;
    uint32_t     dwLow;
} AFD_RESULTS;

static inline void Afd_AddFinding(AFD_RESULTS *pRes, AFD_SEVERITY sev,
                                    AFD_MITRE_ID mitre, const char *szCat,
                                    const char *szDesc, const char *szEvidence,
                                    const char *szPath) {
    if (pRes->dwCount >= AFD_MAX_FINDINGS) return;
    AFD_FINDING *f = &pRes->Findings[pRes->dwCount++];
    f->Severity = sev;
    f->MitreId  = mitre;
    strncpy(f->szCategory, szCat, sizeof(f->szCategory) - 1);
    strncpy(f->szDescription, szDesc, sizeof(f->szDescription) - 1);
    if (szEvidence)
        strncpy(f->szEvidence, szEvidence, sizeof(f->szEvidence) - 1);
    if (szPath)
        strncpy(f->szPath, szPath, sizeof(f->szPath) - 1);
    switch (sev) {
        case AFD_SEV_CRITICAL: pRes->dwCritical++; break;
        case AFD_SEV_HIGH:     pRes->dwHigh++; break;
        case AFD_SEV_MEDIUM:   pRes->dwMedium++; break;
        case AFD_SEV_LOW:      pRes->dwLow++; break;
        default: break;
    }
}

// Scan options
typedef struct _AFD_OPTIONS {
    int bTimestamps;
    int bLogs;
    int bArtifacts;
    int bHiding;
    int bWiping;
    int bAll;
    char szTargetDir[MAX_PATH];
    char szJsonOutput[MAX_PATH];
} AFD_OPTIONS;

// FILETIME helpers
static inline uint64_t Afd_FtToU64(FILETIME ft) {
    return ((uint64_t)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
}

static inline void Afd_FtToStr(FILETIME ft, char *szOut, size_t nLen) {
    SYSTEMTIME st;
    FileTimeToSystemTime(&ft, &st);
    snprintf(szOut, nLen, "%04d-%02d-%02d %02d:%02d:%02d",
             st.wYear, st.wMonth, st.wDay,
             st.wHour, st.wMinute, st.wSecond);
}

static inline int Afd_IsFutureTime(FILETIME ft) {
    FILETIME ftNow;
    GetSystemTimeAsFileTime(&ftNow);
    return CompareFileTime(&ft, &ftNow) > 0;
}

// Seconds between two FILETIMEs
static inline double Afd_FtDiffSec(FILETIME a, FILETIME b) {
    int64_t diff = (int64_t)Afd_FtToU64(a) - (int64_t)Afd_FtToU64(b);
    if (diff < 0) diff = -diff;
    return (double)diff / 10000000.0;
}

#endif // AFD_COMMON_H

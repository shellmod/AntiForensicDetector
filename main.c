#include "core/common.h"
#include "timestamps/timestamps.h"
#include "logs/logs.h"
#include "artifacts/artifacts.h"
#include "hiding/hiding.h"
#include "wiping/wiping.h"
#include "report/report.h"

// ============================================================================
//  AntiForensicDetector - Anti-Forensics Technique Scanner
// ============================================================================

static void PrintBanner(void) {
    printf("\n");
    printf("  \033[38;5;208m    _          _   _ _____                        _      \033[0m\n");
    printf("  \033[38;5;208m   / \\   _ __ | |_(_)  ___|__  _ __ ___ _ __  __(_) ___ \033[0m\n");
    printf("  \033[38;5;208m  / _ \\ | '_ \\| __| | |_ / _ \\| '__/ _ \\ '_ \\/ __| |/ __|\033[0m\n");
    printf("  \033[38;5;208m / ___ \\| | | | |_| |  _| (_) | | |  __/ | | \\__ \\ | (__ \033[0m\n");
    printf("  \033[38;5;208m/_/   \\_\\_| |_|\\__|_|_|  \\___/|_|  \\___|_| |_|___/_|\\___|\033[0m\n");
    printf("  \033[38;5;208m ____       _            _                               \033[0m\n");
    printf("  \033[38;5;208m|  _ \\  ___| |_ ___  ___| |_ ___  _ __                   \033[0m\n");
    printf("  \033[38;5;208m| | | |/ _ \\ __/ _ \\/ __| __/ _ \\| '__|                  \033[0m\n");
    printf("  \033[38;5;208m| |_| |  __/ ||  __/ (__| || (_) | |                     \033[0m\n");
    printf("  \033[38;5;208m|____/ \\___|\\__\\___|\\___|\\__\\___/|_|                     \033[0m\n");
    printf("\n");
    printf("  \033[38;5;245m  Anti-Forensics Technique Scanner for DFIR\033[0m\n");
    printf("  \033[38;5;245m  v1.0 | MITRE ATT&CK Mapped\033[0m\n\n");
}

static void PrintUsage(const char *szExe) {
    printf("  Usage: %s [options]\n\n", szExe);
    printf("  Modules:\n");
    printf("    --timestamps   Timestomping detection\n");
    printf("    --logs         Event log tampering\n");
    printf("    --artifacts    Forensic artifact destruction\n");
    printf("    --hiding       Data hiding (ADS, hidden files, double extensions)\n");
    printf("    --wiping       Secure deletion tool detection\n");
    printf("    --all          Run all modules (default)\n\n");
    printf("  Options:\n");
    printf("    -d <dir>       Target directory for file scans (default: C:\\)\n");
    printf("    -o <file>      JSON report output\n");
    printf("    -h             Show this help\n\n");
    printf("  Examples:\n");
    printf("    %s --all\n", szExe);
    printf("    %s --timestamps --logs -d C:\\Users\n", szExe);
    printf("    %s --wiping --artifacts -o report.json\n\n", szExe);
}

int main(int argc, char *argv[]) {

    PrintBanner();

    AFD_OPTIONS opts;
    AFD_ZERO(&opts, sizeof(opts));

    // Parse arguments
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--timestamps") == 0) opts.bTimestamps = 1;
        else if (strcmp(argv[i], "--logs") == 0)  opts.bLogs = 1;
        else if (strcmp(argv[i], "--artifacts") == 0) opts.bArtifacts = 1;
        else if (strcmp(argv[i], "--hiding") == 0) opts.bHiding = 1;
        else if (strcmp(argv[i], "--wiping") == 0) opts.bWiping = 1;
        else if (strcmp(argv[i], "--all") == 0)   opts.bAll = 1;
        else if (strcmp(argv[i], "-d") == 0 && i + 1 < argc)
            strncpy(opts.szTargetDir, argv[++i], MAX_PATH - 1);
        else if (strcmp(argv[i], "-o") == 0 && i + 1 < argc)
            strncpy(opts.szJsonOutput, argv[++i], MAX_PATH - 1);
        else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            PrintUsage(argv[0]);
            return 0;
        }
    }

    // Default: run all modules
    if (!opts.bTimestamps && !opts.bLogs && !opts.bArtifacts &&
        !opts.bHiding && !opts.bWiping)
        opts.bAll = 1;

    // System info
    DWORD dwSize = MAX_COMPUTERNAME_LENGTH + 1;
    char szHost[MAX_COMPUTERNAME_LENGTH + 1] = {0};
    GetComputerNameA(szHost, &dwSize);

    char szUser[256] = {0};
    dwSize = sizeof(szUser);
    GetUserNameA(szUser, &dwSize);

    AFD_INFO("Host: %s | User: %s", szHost, szUser);

    // Allocate results
    AFD_RESULTS *pRes = (AFD_RESULTS *)calloc(1, sizeof(AFD_RESULTS));
    if (!pRes) {
        AFD_ERR("Memory allocation failed");
        return 1;
    }

    // Run selected modules
    if (opts.bAll || opts.bTimestamps)
        Timestamps_Scan(opts.szTargetDir, pRes);

    if (opts.bAll || opts.bLogs)
        Logs_Scan(pRes);

    if (opts.bAll || opts.bArtifacts)
        Artifacts_Scan(pRes);

    if (opts.bAll || opts.bHiding)
        Hiding_Scan(opts.szTargetDir, pRes);

    if (opts.bAll || opts.bWiping)
        Wiping_Scan(pRes);

    // Report
    Report_PrintSummary(pRes);
    Report_PrintMitreHeatmap(pRes);

    if (opts.szJsonOutput[0])
        Report_ExportJson(pRes, opts.szJsonOutput);

    int nRet = (pRes->dwCritical > 0 || pRes->dwHigh > 0) ? 2 : 0;
    free(pRes);

    return nRet;
}

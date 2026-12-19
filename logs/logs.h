#ifndef AFD_LOGS_H
#define AFD_LOGS_H

#include "../core/common.h"

// ============================================================================
//  Event Log Tampering Detector
//
//  Detects:
//    - Cleared event logs (empty Security/System/Application)
//    - Event log service stopped/disabled
//    - Gaps in event log sequences (selective deletion)
//    - Log file size anomalies (truncated)
//    - Registry keys disabling audit policies
//    - Cleared PowerShell/WMI logs
// ============================================================================

void Logs_Scan(AFD_RESULTS *pRes);

#endif // AFD_LOGS_H

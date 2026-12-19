#ifndef AFD_ARTIFACTS_H
#define AFD_ARTIFACTS_H

#include "../core/common.h"

// ============================================================================
//  Forensic Artifact Destruction Detector
//
//  Detects:
//    - Prefetch folder emptied/deleted
//    - USN Journal disabled or cleared
//    - Volume Shadow Copies deleted
//    - Recent files / Jump Lists wiped
//    - Browser history/cache cleared
//    - Recycle Bin emptied suspiciously
//    - $MFT / $LogFile anomalies
// ============================================================================

void Artifacts_Scan(AFD_RESULTS *pRes);

#endif // AFD_ARTIFACTS_H

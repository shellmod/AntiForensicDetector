#ifndef AFD_HIDING_H
#define AFD_HIDING_H

#include "../core/common.h"

// ============================================================================
//  Data Hiding Detector
//
//  Detects:
//    - Alternate Data Streams (ADS) on files
//    - Hidden/System attribute abuse on executables
//    - Double file extensions (e.g., .pdf.exe)
//    - Files hidden in system directories
//    - Executable files disguised with non-executable extensions
// ============================================================================

void Hiding_Scan(const char *szDir, AFD_RESULTS *pRes);

#endif // AFD_HIDING_H

#ifndef AFD_TIMESTAMPS_H
#define AFD_TIMESTAMPS_H

#include "../core/common.h"

// ============================================================================
//  Timestomping Detector
//
//  Detects timestamp manipulation:
//    - $STANDARD_INFORMATION vs $FILE_NAME mismatch (MFT)
//    - Future timestamps
//    - Timestamps before OS installation date
//    - Mass identical timestamps (bulk timestomp)
//    - Suspicious round timestamps (00:00:00.000)
//    - Creation time newer than modification time
// ============================================================================

void Timestamps_Scan(const char *szDir, AFD_RESULTS *pRes);

#endif // AFD_TIMESTAMPS_H

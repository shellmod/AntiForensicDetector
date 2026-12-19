#ifndef AFD_WIPING_H
#define AFD_WIPING_H

#include "../core/common.h"

// ============================================================================
//  Secure Deletion Tool Detector
//
//  Detects:
//    - Known wiping tool artifacts (SDelete, Eraser, BleachBit, CCleaner)
//    - Cipher.exe /w execution evidence
//    - Registry traces of data destruction tools
//    - $I30 index entries pointing to deleted files
//    - MFT entries with zero-length $DATA but valid filename
// ============================================================================

void Wiping_Scan(AFD_RESULTS *pRes);

#endif // AFD_WIPING_H

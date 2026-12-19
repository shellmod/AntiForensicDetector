#ifndef AFD_REPORT_H
#define AFD_REPORT_H

#include "../core/common.h"

void Report_PrintSummary(AFD_RESULTS *pRes);
void Report_PrintMitreHeatmap(AFD_RESULTS *pRes);
int  Report_ExportJson(AFD_RESULTS *pRes, const char *szPath);

#endif // AFD_REPORT_H

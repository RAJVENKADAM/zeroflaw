package com.amux.zeroflaw.scan;

import com.amux.zeroflaw.model.FindingDetail;
import com.amux.zeroflaw.security.RawFinding;

import java.util.List;

public interface RemediationProvider {
    List<FindingDetail> remediations(List<RawFinding> findings);

    String executiveSummary(List<RawFinding> findings);
}

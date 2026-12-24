package com.amux.zeroflaw.scan;

import com.amux.zeroflaw.model.FindingDetail;

import java.util.List;

public record ScanResponse(
        String scanId,
        String status,
        int vulnerabilityCount,
        boolean reportUnlocked,
        List<FindingDetail> findings
) {
}

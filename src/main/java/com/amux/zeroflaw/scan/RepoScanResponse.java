package com.amux.zeroflaw.scan;

import com.amux.zeroflaw.model.FindingDetail;

import java.util.List;

public record RepoScanResponse(
        String scanId,
        String status,
        String repoFullName,
        int filesScanned,
        List<String> vulnerableFilePaths,
        boolean reportUnlocked,
        List<FindingDetail> findings,
        List<FindingPreview> findingPreviews,
        long scanDurationMs
) {
    public record FindingPreview(String filePath, Integer line, String sink,
                                 String exploitExample, String secureCodeFix) {}
}

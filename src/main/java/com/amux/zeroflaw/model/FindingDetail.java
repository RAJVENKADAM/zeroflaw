package com.amux.zeroflaw.model;

public record FindingDetail(
        int line,
        int column,
        String sink,
        String ruleId,
        String severity,
        String whyItIsUnsafe,
        String exploitExample,
        String secureCodeFix,
        String filePath
) {
    public FindingDetail(int line, int column, String sink, String ruleId, String severity,
                         String whyItIsUnsafe, String exploitExample, String secureCodeFix) {
        this(line, column, sink, ruleId, severity, whyItIsUnsafe, exploitExample,
                secureCodeFix, "snippet");
    }
}

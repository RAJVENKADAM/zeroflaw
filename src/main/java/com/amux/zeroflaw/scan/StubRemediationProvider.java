package com.amux.zeroflaw.scan;

import com.amux.zeroflaw.model.FindingDetail;
import com.amux.zeroflaw.security.RawFinding;

import java.util.List;

public class StubRemediationProvider implements RemediationProvider {
    @Override
    public List<FindingDetail> remediations(List<RawFinding> findings) {
        return findings.stream()
                .map(finding -> new FindingDetail(
                        finding.line(),
                        finding.column(),
                        finding.sink(),
                        finding.ruleId(),
                        "HIGH",
                        "Dynamic SQL content can allow attacker-controlled input to alter the query.",
                        "Untrusted input such as ' OR 1=1 -- may change the query's predicate.",
                        "Use a parameterized/prepared statement and bind the untrusted value."
                ))
                .toList();
    }

    @Override
    public String executiveSummary(List<RawFinding> findings) {
        return findings.isEmpty()
                ? "No SQL injection vulnerabilities were detected."
                : findings.size() + " deterministic SQL injection finding(s) require remediation.";
    }
}

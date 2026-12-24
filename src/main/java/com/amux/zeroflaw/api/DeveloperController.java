package com.amux.zeroflaw.api;

import com.amux.zeroflaw.model.ScanRecord;
import com.amux.zeroflaw.model.ScanRecordRepository;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.bind.annotation.*;

import java.util.LinkedHashMap;
import java.util.Map;

@RestController
@RequestMapping("/api/v1/developer")
public class DeveloperController {
    private final ScanRecordRepository scans;

    public DeveloperController(ScanRecordRepository scans) {
        this.scans = scans;
    }

    @GetMapping("/history")
    public Map<String, Object> history(@RequestParam(defaultValue = "0") int page,
                                       @RequestParam(defaultValue = "20") int size) {
        String userId = currentUserId();
        Page<ScanRecord> records = scans.findByUserId(
                userId, PageRequest.of(Math.max(0, page), Math.min(100, Math.max(1, size)),
                        Sort.by(Sort.Direction.DESC, "createdAt")));
        long safe = records.stream().filter(r -> r.status() == ScanRecord.Status.SAFE).count();
        long vulnerable = records.stream().filter(r -> r.status() == ScanRecord.Status.VULNERABLE).count();
        Map<String, Object> response = new LinkedHashMap<>();
        response.put("items", records.getContent().stream().map(record -> {
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("scanId", record.id());
            item.put("status", record.status().name());
            item.put("language", record.language());
            item.put("inputType", record.inputType().name());
            item.put("vulnerabilityCount", record.vulnerabilityCount());
            item.put("scanDurationMs", record.scanDurationMs());
            item.put("createdAt", record.createdAt());
            if (record.repoFullName() != null) {
                item.put("repoFullName", record.repoFullName());
                item.put("repoBranch", record.repoBranch());
                item.put("filesScanned", record.filesScanned());
                item.put("vulnerableFiles", record.vulnerableFiles());
                item.put("sourceType", record.commitHash() == null
                        ? record.inputType().name() : "CLI");
                if (record.commitHash() != null) {
                    item.put("commitHash", record.commitHash());
                    item.put("securityScore", record.securityScore());
                    item.put("findings", record.cliFindings());
                }
            }
            return item;
        }).collect(java.util.stream.Collectors.toList()));
        response.put("page", records.getNumber());
        response.put("size", records.getSize());
        response.put("totalElements", records.getTotalElements());
        response.put("totalPages", records.getTotalPages());
        response.put("stats", Map.of(
                "safe", safe,
                "vulnerable", vulnerable,
                "safeRatio", records.getNumberOfElements() == 0 ? 0.0
                        : (double) safe / records.getNumberOfElements(),
                "vulnerableRatio", records.getNumberOfElements() == 0 ? 0.0
                        : (double) vulnerable / records.getNumberOfElements()));
        return response;
    }

    private String currentUserId() {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        if (authentication == null || authentication.getPrincipal() == null) {
            throw new SecurityException("Authentication required");
        }
        return String.valueOf(authentication.getPrincipal());
    }
}

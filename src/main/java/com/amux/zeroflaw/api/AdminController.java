package com.amux.zeroflaw.api;

import com.amux.zeroflaw.model.*;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import org.springframework.web.bind.annotation.*;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

@RestController
@RequestMapping("/api/v1/admin")
public class AdminController {
    private final SecurityEngineConfigRepository engines;
    private final ScanRecordRepository scans;
    private final SubscriptionRepository subscriptions;

    public AdminController(SecurityEngineConfigRepository engines,
                           ScanRecordRepository scans,
                           SubscriptionRepository subscriptions) {
        this.engines = engines;
        this.scans = scans;
        this.subscriptions = subscriptions;
    }

    public record EngineRequest(@NotBlank String engineCode,
                                @NotBlank String name,
                                String description,
                                boolean isActive,
                                String version) {}

    @GetMapping("/engines")
    public List<SecurityEngineConfig> engines() {
        return engines.findAll();
    }

    @PostMapping("/engines")
    public SecurityEngineConfig registerEngine(@Valid @RequestBody EngineRequest request) {
        String code = request.engineCode().trim().toUpperCase();
        if (engines.findByEngineCode(code).isPresent()) {
            throw new IllegalArgumentException("Engine already exists");
        }
        return engines.save(new SecurityEngineConfig(
                null, code, request.name(), request.description(),
                request.isActive(), request.version() == null ? "1.0.0" : request.version(),
                Instant.now()));
    }

    @PatchMapping("/engines/{engineCode}/toggle")
    public SecurityEngineConfig toggle(@PathVariable String engineCode) {
        SecurityEngineConfig engine = engines.findByEngineCode(engineCode.toUpperCase())
                .orElseThrow(() -> new IllegalArgumentException("Engine not found"));
        return engines.save(new SecurityEngineConfig(
                engine.id(), engine.engineCode(), engine.name(), engine.description(),
                !engine.isActive(), engine.version(), engine.createdAt()));
    }

    @GetMapping("/metrics")
    public Map<String, Object> metrics() {
        List<ScanRecord> allScans = scans.findAll();
        long safe = allScans.stream().filter(r -> r.status() == ScanRecord.Status.SAFE).count();
        long vulnerable = allScans.stream().filter(r -> r.status() == ScanRecord.Status.VULNERABLE).count();
        List<Subscription> allSubscriptions = subscriptions.findAll();
        long activeSubscribers = allSubscriptions.stream()
                .filter(s -> s.status() == Subscription.Status.ACTIVE
                        && (s.expiresAt() == null || s.expiresAt().isAfter(Instant.now())))
                .count();
        int quotaUsed = allSubscriptions.stream().mapToInt(Subscription::scansUsedThisCycle).sum();
        int quotaTotal = allSubscriptions.stream().mapToInt(Subscription::monthlyScanQuota).sum();
        Map<String, Object> response = new LinkedHashMap<>();
        response.put("totalActiveSubscribers", activeSubscribers);
        response.put("totalScansRun", allScans.size());
        response.put("safeScans", safe);
        response.put("vulnerableScans", vulnerable);
        response.put("scanDistribution", Map.of("SAFE", safe, "VULNERABLE", vulnerable));
        response.put("quotaUtilization", quotaTotal == 0 ? 0.0 : (double) quotaUsed / quotaTotal);
        response.put("quotaUsed", quotaUsed);
        response.put("quotaTotal", quotaTotal);
        return response;
    }
}

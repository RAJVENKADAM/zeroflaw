package com.amux.zeroflaw.model;

import org.springframework.data.annotation.Id;
import org.springframework.data.mongodb.core.mapping.Document;

import java.math.BigDecimal;
import java.time.Instant;

@Document("subscriptions")
public record Subscription(
        @Id String id,
        String userId,
        String engineCode,
        BigDecimal planAmountInr,
        BigDecimal planAmountUsd,
        String currency,
        Status status,
        int monthlyScanQuota,
        int scansUsedThisCycle,
        String razorpaySubId,
        Instant startsAt,
        Instant expiresAt
) {
    public enum Status { ACTIVE, EXPIRED, PENDING, CANCELLED }
}

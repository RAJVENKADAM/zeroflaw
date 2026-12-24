package com.amux.zeroflaw.billing;

import com.amux.zeroflaw.model.*;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.bind.annotation.*;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.math.BigDecimal;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;
import java.util.HexFormat;

@RestController
@RequestMapping("/api/v1/billing")
public class BillingController {
    private final UserRepository users;
    private final SubscriptionRepository subscriptions;
    private final boolean sandboxMode;
    private final String razorpayKeyId;
    private final String razorpayKeySecret;

    public BillingController(UserRepository users,
                             SubscriptionRepository subscriptions,
                             @Value("${zeroflaw.billing.sandbox-mode:true}") boolean sandboxMode,
                             @Value("${zeroflaw.razorpay.key-id:}") String razorpayKeyId,
                             @Value("${zeroflaw.razorpay.key-secret:}") String razorpayKeySecret) {
        this.users = users;
        this.subscriptions = subscriptions;
        this.sandboxMode = sandboxMode;
        this.razorpayKeyId = razorpayKeyId;
        this.razorpayKeySecret = razorpayKeySecret;
    }

    public record VerifyRequest(String orderId, String paymentId, String signature, String sandboxToken) {}
    public record WebhookRequest(String orderId, String paymentId, String sandboxToken,
                                 String signature, String event) {}

    @PostMapping("/create-order")
    public Map<String, Object> createOrder(@RequestBody(required = false) Map<String, Object> body) {
        String userId = currentUserId();
        User user = users.findById(userId).orElseThrow(() -> new SecurityException("Developer not found"));
        boolean india = "IN".equalsIgnoreCase(user.countryCode());
        BigDecimal amount = india ? new BigDecimal("100.00") : new BigDecimal("2.00");
        String currency = india ? "INR" : "USD";
        long paiseOrCents = india ? 10000L : 200L;

        String orderId = "sandbox-" + UUID.randomUUID();
        if (!sandboxMode && !razorpayKeyId.isBlank() && !razorpayKeySecret.isBlank()) {
            try {
                String json = "{\"amount\":" + paiseOrCents + ",\"currency\":\"" + currency
                        + "\",\"receipt\":\"zeroflaw-" + userId + "\"}";
                HttpRequest request = HttpRequest.newBuilder()
                        .uri(URI.create("https://api.razorpay.com/v1/orders"))
                        .header("Authorization", "Basic " + Base64.getEncoder()
                                .encodeToString((razorpayKeyId + ":" + razorpayKeySecret).getBytes(StandardCharsets.UTF_8)))
                        .header("Content-Type", "application/json")
                        .POST(HttpRequest.BodyPublishers.ofString(json))
                        .build();
                HttpResponse<String> response = HttpClient.newHttpClient()
                        .send(request, HttpResponse.BodyHandlers.ofString());
                if (response.statusCode() >= 200 && response.statusCode() < 300) {
                    orderId = response.body().replaceAll("(?s).*\"id\"\\s*:\\s*\"([^\"]+)\".*", "$1");
                } else {
                    throw new IllegalStateException("Razorpay order creation failed");
                }
            } catch (Exception exception) {
                throw new IllegalStateException("Razorpay order creation failed", exception);
            }
        }

        Subscription pending = subscriptions.findByUserId(userId).orElse(null);
        Subscription subscription = new Subscription(
                pending == null ? null : pending.id(), userId, "SQLI_GUARD",
                india ? amount : new BigDecimal("100.00"),
                india ? new BigDecimal("2.00") : amount,
                currency, Subscription.Status.PENDING, 150, 0, orderId,
                Instant.now(), null);
        subscriptions.save(subscription);

        Map<String, Object> response = new LinkedHashMap<>();
        response.put("orderId", orderId);
        response.put("amount", amount);
        response.put("currency", currency);
        response.put("monthlyScanQuota", 150);
        response.put("sandbox", sandboxMode);
        if (sandboxMode) {
            response.put("sandboxToken", "sandbox-" + UUID.nameUUIDFromBytes(orderId.getBytes(StandardCharsets.UTF_8)));
        } else {
            response.put("keyId", razorpayKeyId);
        }
        return response;
    }

    @PostMapping("/verify")
    public Map<String, Object> verify(@RequestBody @Valid VerifyRequest request) {
        String userId = currentUserId();
        Subscription subscription = subscriptions.findByUserId(userId)
                .orElseThrow(() -> new IllegalArgumentException("Subscription order not found"));
        boolean valid = sandboxMode
                ? request.sandboxToken() != null
                    && request.sandboxToken().startsWith("sandbox-")
                : verifyRazorpaySignature(subscription.razorpaySubId(), request.paymentId(), request.signature());
        if (!valid) {
            throw new SecurityException("Invalid payment verification");
        }
        return activate(subscription);
    }

    @PostMapping("/webhook")
    public Map<String, Object> webhook(@RequestHeader(value = "X-Razorpay-Signature", required = false) String signature,
                                       @RequestBody(required = false) Map<String, Object> body) {
        String userId = currentUserId();
        Subscription subscription = subscriptions.findByUserId(userId)
                .orElseThrow(() -> new IllegalArgumentException("Subscription order not found"));
        boolean valid = sandboxMode
                || (signature != null && verifyWebhookSignature(body == null ? "" : body.toString(), signature));
        if (!valid) {
            throw new SecurityException("Invalid webhook signature");
        }
        return activate(subscription);
    }

    @GetMapping("/status")
    public Map<String, Object> status() {
        String userId = currentUserId();
        Subscription subscription = subscriptions.findByUserId(userId).orElse(null);
        boolean active = subscription != null
                && subscription.status() == Subscription.Status.ACTIVE
                && (subscription.expiresAt() == null || subscription.expiresAt().isAfter(Instant.now()));
        Map<String, Object> response = new LinkedHashMap<>();
        response.put("active", active);
        response.put("status", subscription == null ? "NONE" : subscription.status().name());
        response.put("currency", subscription == null ? null : subscription.currency());
        response.put("planAmount", subscription == null ? null
                : ("INR".equals(subscription.currency()) ? subscription.planAmountInr() : subscription.planAmountUsd()));
        response.put("monthlyScanQuota", subscription == null ? 0 : subscription.monthlyScanQuota());
        response.put("scansUsedThisCycle", subscription == null ? 0 : subscription.scansUsedThisCycle());
        response.put("remainingScanQuota", subscription == null ? 0
                : Math.max(0, subscription.monthlyScanQuota() - subscription.scansUsedThisCycle()));
        response.put("remainingDays", active ? Math.max(0,
                (subscription.expiresAt().toEpochMilli() - Instant.now().toEpochMilli()) / 86_400_000L) : 0);
        response.put("expiresAt", subscription == null ? null : subscription.expiresAt());
        return response;
    }

    private Map<String, Object> activate(Subscription subscription) {
        Subscription activated = new Subscription(
                subscription.id(), subscription.userId(), subscription.engineCode(),
                subscription.planAmountInr(), subscription.planAmountUsd(), subscription.currency(),
                Subscription.Status.ACTIVE, 150, 0, subscription.razorpaySubId(),
                Instant.now(), Instant.now().plusSeconds(30L * 24 * 60 * 60));
        subscriptions.save(activated);
        Map<String, Object> response = new LinkedHashMap<>();
        response.put("active", true);
        response.put("status", "ACTIVE");
        response.put("currency", activated.currency());
        response.put("planAmount", "INR".equals(activated.currency())
                ? activated.planAmountInr() : activated.planAmountUsd());
        response.put("monthlyScanQuota", 150);
        response.put("scansUsedThisCycle", 0);
        response.put("remainingScanQuota", 150);
        response.put("remainingDays", 30);
        response.put("expiresAt", activated.expiresAt());
        return response;
    }

    private boolean verifyRazorpaySignature(String orderId, String paymentId, String signature) {
        if (orderId == null || paymentId == null || signature == null || razorpayKeySecret.isBlank()) {
            return false;
        }
        String expected = hmac(razorpayKeySecret, orderId + "|" + paymentId);
        return constantEquals(expected, signature);
    }

    private boolean verifyWebhookSignature(String payload, String signature) {
        if (razorpayKeySecret.isBlank()) return false;
        return constantEquals(hmac(razorpayKeySecret, payload), signature);
    }

    private String hmac(String secret, String data) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
            return HexFormat.of().formatHex(mac.doFinal(data.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception exception) {
            throw new IllegalStateException("HMAC unavailable");
        }
    }

    private boolean constantEquals(String left, String right) {
        if (left == null || right == null) return false;
        return java.security.MessageDigest.isEqual(
                left.getBytes(StandardCharsets.UTF_8),
                right.getBytes(StandardCharsets.UTF_8));
    }

    private String currentUserId() {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        if (authentication == null || authentication.getPrincipal() == null) {
            throw new SecurityException("Authentication required");
        }
        return String.valueOf(authentication.getPrincipal());
    }
}

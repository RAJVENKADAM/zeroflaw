package com.amux.zeroflaw;

import com.amux.zeroflaw.auth.AuthController;
import com.amux.zeroflaw.auth.JwtService;
import com.amux.zeroflaw.billing.BillingController;
import com.amux.zeroflaw.api.AdminController;
import com.amux.zeroflaw.model.*;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

class Module4Test {
    @AfterEach
    void clearSecurityContext() {
        SecurityContextHolder.clearContext();
    }

    @Test
    void registerThenLoginCreatesJwtAndValidatesPassword() {
        UserRepository users = mock(UserRepository.class);
        SubscriptionRepository subscriptions = mock(SubscriptionRepository.class);
        PasswordEncoder encoder = mock(PasswordEncoder.class);
        JwtService jwt = new JwtService("ThisIsADevelopmentJwtSecretWithEnoughLength123!", 86_400_000);
        AuthController controller = new AuthController(users, subscriptions, encoder, jwt);

        when(users.findByEmail("dev@example.com")).thenReturn(Optional.empty());
        when(encoder.encode("secret")).thenReturn("hash");
        when(users.save(any(User.class))).thenAnswer(invocation -> invocation.getArgument(0));
        when(encoder.matches("secret", "hash")).thenReturn(true);

        Map<String, Object> registration = controller.register(
                new AuthController.RegisterRequest("Dev User", "Dev@example.com", "secret", "IN"));
        assertThat(registration).containsKeys("token", "user");

        User saved = new User("user-1", "dev@example.com", "hash", "Dev User",
                User.Role.DEVELOPER, "IN", Instant.now());
        when(users.findByEmail("dev@example.com")).thenReturn(Optional.of(saved));
        when(subscriptions.findByUserId("user-1")).thenReturn(Optional.empty());

        Map<String, Object> login = controller.login(
                new AuthController.LoginRequest("dev@example.com", "secret"));
        assertThat(login.get("token")).isInstanceOf(String.class);
        assertThat(login.get("activeSubscription")).isEqualTo(false);
    }

    @Test
    void sandboxBillingCreatesInrOrderAndActivatesSubscription() {
        UserRepository users = mock(UserRepository.class);
        SubscriptionRepository subscriptions = mock(SubscriptionRepository.class);
        BillingController controller = new BillingController(
                users, subscriptions, true, "", "");
        User developer = new User("developer-1", "dev@example.com", "hash", "Dev",
                User.Role.DEVELOPER, "IN", Instant.now());
        when(users.findById("developer-1")).thenReturn(Optional.of(developer));
        when(subscriptions.save(any(Subscription.class))).thenAnswer(invocation -> invocation.getArgument(0));

        setPrincipal("developer-1", "DEVELOPER");
        Map<String, Object> order = controller.createOrder(Map.of());
        assertThat(order.get("currency")).isEqualTo("INR");
        assertThat(order.get("sandbox")).isEqualTo(true);
        assertThat(order.get("monthlyScanQuota")).isEqualTo(150);

        Subscription pending = new Subscription(
                "subscription-1", "developer-1", "SQLI_GUARD",
                java.math.BigDecimal.valueOf(100), java.math.BigDecimal.valueOf(2),
                "INR", Subscription.Status.PENDING, 150, 0,
                "sandbox-order", Instant.now(), null);
        when(subscriptions.findByUserId("developer-1")).thenReturn(Optional.of(pending));
        Map<String, Object> status = controller.verify(new BillingController.VerifyRequest(
                "sandbox-order", null, null, "sandbox-token"));
        assertThat(status.get("active")).isEqualTo(true);
        assertThat(status.get("remainingScanQuota")).isEqualTo(150);
    }

    @Test
    void adminCanToggleEngineAndReadMetrics() {
        SecurityEngineConfigRepository engines = mock(SecurityEngineConfigRepository.class);
        ScanRecordRepository scans = mock(ScanRecordRepository.class);
        SubscriptionRepository subscriptions = mock(SubscriptionRepository.class);
        AdminController controller = new AdminController(engines, scans, subscriptions);

        SecurityEngineConfig active = new SecurityEngineConfig(
                "engine-1", "SQLI_GUARD", "SQL Injection Guard", "Guard",
                true, "1.0.0", Instant.now());
        when(engines.findByEngineCode("SQLI_GUARD")).thenReturn(Optional.of(active));
        when(engines.save(any(SecurityEngineConfig.class))).thenAnswer(invocation -> invocation.getArgument(0));
        SecurityEngineConfig toggled = controller.toggle("SQLI_GUARD");
        assertThat(toggled.isActive()).isFalse();

        ScanRecord safe = new ScanRecord("safe-1", "dev", null, "SQLI_GUARD", "JAVA",
                ScanRecord.InputType.PASTE, ScanRecord.Status.SAFE, 0, 10, Instant.now());
        ScanRecord vulnerable = new ScanRecord("bad-1", "dev", null, "SQLI_GUARD", "JAVA",
                ScanRecord.InputType.PASTE, ScanRecord.Status.VULNERABLE, 1, 10, Instant.now());
        when(scans.findAll()).thenReturn(List.of(safe, vulnerable));
        when(subscriptions.findAll()).thenReturn(List.of());
        Map<String, Object> metrics = controller.metrics();
        assertThat(metrics.get("totalScansRun")).isEqualTo(2);
        assertThat(metrics.get("safeScans")).isEqualTo(1L);
        assertThat(metrics.get("vulnerableScans")).isEqualTo(1L);
    }

    private void setPrincipal(String userId, String role) {
        SecurityContextHolder.getContext().setAuthentication(
                new UsernamePasswordAuthenticationToken(
                        userId, null,
                        List.of(new SimpleGrantedAuthority("ROLE_" + role))));
    }
}

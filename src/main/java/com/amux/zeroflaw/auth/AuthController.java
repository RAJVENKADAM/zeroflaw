package com.amux.zeroflaw.auth;

import com.amux.zeroflaw.model.Subscription;
import com.amux.zeroflaw.model.SubscriptionRepository;
import com.amux.zeroflaw.model.User;
import com.amux.zeroflaw.model.UserRepository;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import org.springframework.http.HttpStatus;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.web.bind.annotation.*;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;

@RestController
@RequestMapping("/api/v1/auth")
public class AuthController {
    private final UserRepository users;
    private final SubscriptionRepository subscriptions;
    private final PasswordEncoder passwordEncoder;
    private final JwtService jwtService;

    public AuthController(UserRepository users,
                          SubscriptionRepository subscriptions,
                          PasswordEncoder passwordEncoder,
                          JwtService jwtService) {
        this.users = users;
        this.subscriptions = subscriptions;
        this.passwordEncoder = passwordEncoder;
        this.jwtService = jwtService;
    }

    public record RegisterRequest(
            @NotBlank String fullName,
            @Email @NotBlank String email,
            @NotBlank String password,
            @NotBlank String countryCode) {}

    public record LoginRequest(@Email @NotBlank String email,
                               @NotBlank String password) {}

    @PostMapping("/register")
    public Map<String, Object> register(@Valid @RequestBody RegisterRequest request) {
        String email = request.email().trim().toLowerCase();
        if (users.findByEmail(email).isPresent()) {
            throw new IllegalArgumentException("Email is already registered");
        }
        User user = users.save(new User(
                UUID.randomUUID().toString(), email,
                passwordEncoder.encode(request.password()), request.fullName().trim(),
                User.Role.DEVELOPER, request.countryCode().trim().toUpperCase(),
                Instant.now()));
        return authResponse(user);
    }

    @PostMapping("/login")
    public Map<String, Object> login(@Valid @RequestBody LoginRequest request) {
        String email = request.email().trim().toLowerCase();
        User user = users.findByEmail(email)
                .orElseThrow(() -> new SecurityException("Invalid credentials"));
        if (!passwordEncoder.matches(request.password(), user.passwordHash())) {
            throw new SecurityException("Invalid credentials");
        }
        Map<String, Object> response = authResponse(user);
        Subscription subscription = subscriptions.findByUserId(user.id()).orElse(null);
        boolean active = subscription != null
                && subscription.status() == Subscription.Status.ACTIVE
                && (subscription.expiresAt() == null || subscription.expiresAt().isAfter(Instant.now()))
                && subscription.scansUsedThisCycle() < subscription.monthlyScanQuota();
        response.put("activeSubscription", active);
        return response;
    }

    private Map<String, Object> authResponse(User user) {
        Map<String, Object> response = new LinkedHashMap<>();
        response.put("token", jwtService.generate(user));
        Map<String, Object> profile = new LinkedHashMap<>();
        profile.put("id", user.id());
        profile.put("fullName", user.fullName());
        profile.put("email", user.email());
        profile.put("role", user.role().name());
        profile.put("countryCode", user.countryCode());
        response.put("user", profile);
        return response;
    }
}

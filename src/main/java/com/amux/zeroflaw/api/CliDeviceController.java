package com.amux.zeroflaw.api;

import com.amux.zeroflaw.auth.CliDeviceAuthorizationService;
import com.amux.zeroflaw.auth.JwtService;
import com.amux.zeroflaw.model.User;
import com.amux.zeroflaw.model.UserRepository;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

@RestController
@RequestMapping("/api/cli/device")
public class CliDeviceController {
    private final CliDeviceAuthorizationService devices;
    private final UserRepository users;
    private final JwtService jwtService;
    private final String frontendUrl;

    public record TokenRequest(@NotBlank String deviceCode) {}
    public record ApprovalRequest(@NotBlank String userCode) {}
    public record TokenResponse(String accessToken, long expiresIn) {}

    public CliDeviceController(CliDeviceAuthorizationService devices, UserRepository users,
                               JwtService jwtService,
                               @Value("${zeroflaw.frontend-url:http://localhost:5173}") String frontendUrl) {
        this.devices = devices;
        this.users = users;
        this.jwtService = jwtService;
        this.frontendUrl = frontendUrl;
    }

    @PostMapping("/code")
    public Map<String, Object> createCode() {
        CliDeviceAuthorizationService.DeviceCode code = devices.create();
        return Map.of("deviceCode", code.deviceCode(), "userCode", code.userCode(),
                "verificationUri", frontendUrl + "/cli/approve?user_code=" + code.userCode(),
                "expiresIn", code.expiresIn(), "interval", code.interval());
    }

    @PostMapping("/token")
    public ResponseEntity<?> token(@Valid @RequestBody TokenRequest request) {
        CliDeviceAuthorizationService.PollResult result = devices.poll(request.deviceCode());
        return switch (result.state()) {
            case PENDING -> ResponseEntity.status(428).body(Map.of("error", "authorization_pending"));
            case EXPIRED -> ResponseEntity.status(HttpStatus.GONE).body(Map.of("error", "device_code_expired"));
            case APPROVED -> {
                User user = users.findById(result.userId())
                        .orElseThrow(() -> new IllegalStateException("Authorized account no longer exists"));
                yield ResponseEntity.ok(new TokenResponse(
                        jwtService.generate(user), jwtService.expirationSeconds()));
            }
        };
    }

    @PostMapping("/approve")
    public Map<String, Boolean> approve(@Valid @RequestBody ApprovalRequest request,
                                        Authentication authentication) {
        if (authentication == null || !(authentication.getPrincipal() instanceof String userId)) {
            throw new SecurityException("Sign in to approve this CLI connection");
        }
        if (!devices.approve(request.userCode().trim().toUpperCase(), userId)) {
            throw new IllegalArgumentException("CLI authorization code is invalid, expired, or already used");
        }
        return Map.of("approved", true);
    }
}

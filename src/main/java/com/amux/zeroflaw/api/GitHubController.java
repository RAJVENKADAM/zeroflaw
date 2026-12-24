package com.amux.zeroflaw.api;

import com.amux.zeroflaw.github.GitHubService;
import com.amux.zeroflaw.github.GitHubService.Repository;
import com.amux.zeroflaw.model.User;
import com.amux.zeroflaw.model.UserRepository;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

@RestController
@RequestMapping("/api/v1/github")
public class GitHubController {
    private final GitHubService github;
    private final UserRepository users;
    private final ConcurrentHashMap<String, PendingState> pendingStates = new ConcurrentHashMap<>();

    private record PendingState(String userId, Instant expiresAt) {}
    public record CallbackRequest(@NotBlank String code, @NotBlank String state) {}

    public GitHubController(GitHubService github, UserRepository users) {
        this.github = github;
        this.users = users;
    }

    @GetMapping("/connect-url")
    public Map<String, Object> connectUrl(Authentication authentication) {
        if (!github.isOAuthConfigured()) {
            return Map.of("configured", false, "status", github.oauthNotConfiguredMessage());
        }
        String state = UUID.randomUUID().toString();
        pendingStates.entrySet().removeIf(entry -> entry.getValue().expiresAt().isBefore(Instant.now()));
        pendingStates.put(state, new PendingState(userId(authentication), Instant.now().plusSeconds(600)));
        return Map.of("configured", true, "authorizeUrl", github.buildOAuthAuthorizeUrl(state));
    }

    @PostMapping("/callback")
    public Map<String, Object> callback(@Valid @RequestBody CallbackRequest request,
                                        Authentication authentication) {
        String userId = userId(authentication);
        PendingState pending = pendingStates.remove(request.state());
        if (pending == null || !pending.userId().equals(userId)
                || pending.expiresAt().isBefore(Instant.now())) {
            throw new IllegalArgumentException("GitHub OAuth state is invalid or expired");
        }
        String token = github.exchangeCodeForToken(request.code());
        String username = github.getGitHubUsername(token);
        User user = users.findById(userId)
                .orElseThrow(() -> new IllegalArgumentException("Developer account not found"));
        users.save(new User(user.id(), user.email(), user.passwordHash(), user.fullName(),
                user.role(), user.countryCode(), user.createdAt(), github.encryptToken(token), username));
        return Map.of("connected", true, "githubUsername", username);
    }

    @GetMapping("/repos")
    public List<Repository> repositories(Authentication authentication) {
        User user = currentUser(authentication);
        if (user.githubAccessToken() == null || user.githubAccessToken().isBlank()) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "GitHub is not connected");
        }
        return github.listUserRepositories(github.decryptToken(user.githubAccessToken()));
    }

    @DeleteMapping("/disconnect")
    public Map<String, Boolean> disconnect(Authentication authentication) {
        User user = currentUser(authentication);
        users.save(new User(user.id(), user.email(), user.passwordHash(), user.fullName(),
                user.role(), user.countryCode(), user.createdAt(), null, null));
        return Map.of("connected", false);
    }

    @GetMapping("/connection")
    public Map<String, Object> connection(Authentication authentication) {
        User user = currentUser(authentication);
        return Map.of("connected", user.githubAccessToken() != null
                && !user.githubAccessToken().isBlank(),
                "githubUsername", user.githubUsername() == null ? "" : user.githubUsername());
    }

    private User currentUser(Authentication authentication) {
        return users.findById(userId(authentication))
                .orElseThrow(() -> new IllegalArgumentException("Developer account not found"));
    }

    private String userId(Authentication authentication) {
        if (authentication == null || !(authentication.getPrincipal() instanceof String principal)) {
            throw new SecurityException("Developer authentication required");
        }
        return principal;
    }
}

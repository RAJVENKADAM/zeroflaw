package com.amux.zeroflaw.auth;

import org.springframework.stereotype.Service;

import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

@Service
public class CliDeviceAuthorizationService {
    private static final long EXPIRATION_SECONDS = 600;
    private static final char[] CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789".toCharArray();
    private final SecureRandom random = new SecureRandom();
    private final Map<String, DeviceSession> sessions = new ConcurrentHashMap<>();

    public record DeviceCode(String deviceCode, String userCode, long expiresIn, long interval) {}
    public enum PollState { PENDING, APPROVED, EXPIRED }
    public record PollResult(PollState state, String userId) {}

    public synchronized DeviceCode create() {
        removeExpired();
        if (sessions.size() >= 10_000) {
            throw new IllegalStateException("Too many pending CLI authorizations");
        }
        String deviceCode;
        do {
            byte[] secret = new byte[32];
            random.nextBytes(secret);
            deviceCode = Base64.getUrlEncoder().withoutPadding().encodeToString(secret);
        } while (sessions.containsKey(deviceCode));

        String userCode;
        do {
            userCode = createUserCode();
        } while (userCodeExists(userCode));
        sessions.put(deviceCode, new DeviceSession(userCode,
                Instant.now().plusSeconds(EXPIRATION_SECONDS), null));
        return new DeviceCode(deviceCode, userCode, EXPIRATION_SECONDS, 3);
    }

    public synchronized boolean approve(String userCode, String userId) {
        removeExpired();
        for (Map.Entry<String, DeviceSession> entry : sessions.entrySet()) {
            DeviceSession session = entry.getValue();
            if (session.userCode().equalsIgnoreCase(userCode) && session.userId() == null) {
                sessions.put(entry.getKey(), new DeviceSession(
                        session.userCode(), session.expiresAt(), userId));
                return true;
            }
        }
        return false;
    }

    public synchronized PollResult poll(String deviceCode) {
        removeExpired();
        DeviceSession session = sessions.get(deviceCode);
        if (session == null) return new PollResult(PollState.EXPIRED, null);
        if (session.userId() == null) return new PollResult(PollState.PENDING, null);
        sessions.remove(deviceCode);
        return new PollResult(PollState.APPROVED, session.userId());
    }

    private String createUserCode() {
        StringBuilder code = new StringBuilder(8);
        for (int i = 0; i < 8; i++) code.append(CODE_ALPHABET[random.nextInt(CODE_ALPHABET.length)]);
        return code.toString();
    }

    private boolean userCodeExists(String userCode) {
        return sessions.values().stream().anyMatch(session -> session.userCode().equals(userCode));
    }

    private void removeExpired() {
        Instant now = Instant.now();
        sessions.entrySet().removeIf(entry -> entry.getValue().expiresAt().isBefore(now));
    }

    private record DeviceSession(String userCode, Instant expiresAt, String userId) {}
}

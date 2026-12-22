package com.biblesechel.backend.auth;

import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import org.springframework.stereotype.Component;

@Component
public class SessionStore {
    private final Map<String, Entry> sessions = new ConcurrentHashMap<>();
    private final SecureRandom random = new SecureRandom();
    private final Duration duration;

    public SessionStore(CognitoSettings settings) { duration = Duration.ofDays(settings.sessionDurationDays()); }

    public String create(String refreshToken) {
        sessions.entrySet().removeIf(entry -> entry.getValue().expiresAt().isBefore(Instant.now()));
        byte[] bytes = new byte[32];
        random.nextBytes(bytes);
        String id = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
        update(id, refreshToken);
        return id;
    }

    public String get(String id) {
        if (id == null) return null;
        Entry entry = sessions.get(id);
        if (entry == null) return null;
        if (entry.expiresAt().isBefore(Instant.now())) { sessions.remove(id, entry); return null; }
        return entry.refreshToken();
    }

    public void update(String id, String token) {
        if (id != null && token != null) sessions.put(id, new Entry(token, Instant.now().plus(duration)));
    }

    public void remove(String id) { if (id != null) sessions.remove(id); }
    private record Entry(String refreshToken, Instant expiresAt) {}
}

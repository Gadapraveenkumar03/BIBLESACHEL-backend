package com.biblesechel.backend.auth;

import java.time.Duration;
import java.util.Map;
import jakarta.validation.Valid;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseCookie;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

import static com.biblesechel.backend.auth.AuthModels.*;

@RestController
public class AuthController {
    private static final String COOKIE = "biblesechel_session";
    private final CognitoAuthService auth;
    private final SessionStore sessions;
    private final CognitoSettings settings;

    public AuthController(CognitoAuthService auth, SessionStore sessions, CognitoSettings settings) {
        this.auth = auth; this.sessions = sessions; this.settings = settings;
    }

    @GetMapping("/auth/csrf")
    public Map<String, String> csrf(CsrfToken token) { return Map.of("headerName", token.getHeaderName(), "token", token.getToken()); }

    @PostMapping("/auth/signup")
    public SignupResult signup(@Valid @RequestBody SignupRequest request) { return auth.signup(request); }

    @PostMapping("/auth/confirm-signup")
    public ResponseEntity<Void> confirm(@Valid @RequestBody VerificationRequest request) {
        auth.confirm(request); return ResponseEntity.noContent().build();
    }

    @PostMapping("/auth/resend-code")
    public SignupResult resend(@Valid @RequestBody UsernameRequest request) { return auth.resend(request); }

    @PostMapping("/auth/forgot-password")
    public SignupResult forgot(@Valid @RequestBody UsernameRequest request) { return auth.forgot(request); }

    @PostMapping("/auth/reset-password")
    public ResponseEntity<Void> reset(@Valid @RequestBody ResetRequest request) {
        auth.reset(request); return ResponseEntity.noContent().build();
    }

    @PostMapping("/auth/login")
    public ResponseEntity<SessionResult> login(@Valid @RequestBody LoginRequest request,
            @CookieValue(name = COOKIE, required = false) String oldSession) {
        return startSession(auth.login(request), oldSession);
    }

    @PostMapping("/auth/apple")
    public ResponseEntity<SessionResult> apple(@Valid @RequestBody AppleLoginRequest request,
            @CookieValue(name = COOKIE, required = false) String oldSession) {
        return startSession(auth.loginWithApple(request.identityToken()), oldSession);
    }

    @DeleteMapping("/auth/account")
    public ResponseEntity<Void> deleteAccount(@CookieValue(name = COOKIE, required = false) String sessionId) {
        String token = sessions.get(sessionId);
        if (token == null) throw new AuthException(HttpStatus.UNAUTHORIZED, "SESSION_EXPIRED", "Please log in again.");
        auth.deleteAccount(auth.refresh(token).accessToken());
        sessions.remove(sessionId);
        return ResponseEntity.noContent().headers(cookie(null, true)).build();
    }

    @PostMapping("/auth/refresh")
    public ResponseEntity<?> refresh(@Valid @RequestBody RefreshRequest request,
            @CookieValue(name = COOKIE, required = false) String sessionId) {
        if (request.refreshToken() != null && !request.refreshToken().isBlank()) throw new AuthException(HttpStatus.BAD_REQUEST, "INVALID_INPUT", "Use the session cookie to refresh.");
        String token = sessions.get(sessionId);
        if (token == null) throw new AuthException(HttpStatus.UNAUTHORIZED, "SESSION_EXPIRED", "Please log in again.");
        SessionResult session;
        try { session = auth.refresh(token); } catch (AuthException exception) {
            if (exception.status() == HttpStatus.UNAUTHORIZED && sessionId != null) {
                sessions.remove(sessionId);
                return ResponseEntity.status(exception.status()).headers(cookie(null, true)).body(new ErrorResult(exception.code(), exception.getMessage()));
            }
            throw exception;
        }
        if (sessionId != null && sessions.get(sessionId) != null) sessions.update(sessionId, session.refreshToken());
        return ResponseEntity.ok().body(session);
    }

    @GetMapping("/auth/session")
    public ResponseEntity<?> session(@CookieValue(name = COOKIE, required = false) String sessionId) {
        if (sessionId == null || sessions.get(sessionId) == null) return ResponseEntity.noContent().build();
        return refresh(new RefreshRequest(null), sessionId);
    }

    @PostMapping("/auth/logout")
    public ResponseEntity<Void> logout(@CookieValue(name = COOKIE, required = false) String sessionId) {
        sessions.remove(sessionId); return ResponseEntity.noContent().headers(cookie(null, true)).build();
    }

    @GetMapping("/api/me")
    public Map<String, String> me(@AuthenticationPrincipal Jwt jwt) {
        if (jwt == null || jwt.getSubject() == null || jwt.getSubject().isBlank()) throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Missing token subject");
        return Map.of("id", jwt.getSubject());
    }

    private ResponseEntity<SessionResult> startSession(SessionResult session, String oldSession) {
        if (oldSession != null) sessions.remove(oldSession);
        String id = session.refreshToken() == null ? null : sessions.create(session.refreshToken());
        return ResponseEntity.ok().headers(cookie(id, false)).body(session);
    }

    private HttpHeaders cookie(String id, boolean clear) {
        HttpHeaders headers = new HttpHeaders();
        if (id == null && !clear) return headers;
        ResponseCookie cookie = ResponseCookie.from(COOKIE, clear ? "" : id).httpOnly(true)
                .secure(settings.cookieSecure()).sameSite("Lax").path("/auth")
                .maxAge(clear ? Duration.ZERO : Duration.ofDays(settings.sessionDurationDays())).build();
        headers.add(HttpHeaders.SET_COOKIE, cookie.toString());
        return headers;
    }
}

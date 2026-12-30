package com.biblesechel.backend.auth;

import java.util.List;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtClaimNames;
import org.springframework.security.oauth2.jwt.JwtClaimValidator;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtException;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.stereotype.Component;

@Component
public class AppleTokenVerifier {
    static final String ISSUER = "https://appleid.apple.com";
    private final JwtDecoder decoder;

    @Autowired
    public AppleTokenVerifier(@Value("${app.apple.audience}") String audience) {
        NimbusJwtDecoder nimbus = NimbusJwtDecoder.withJwkSetUri(ISSUER + "/auth/keys").build();
        OAuth2TokenValidator<Jwt> audienceValidator = new JwtClaimValidator<List<String>>(JwtClaimNames.AUD,
                aud -> aud != null && aud.contains(audience));
        nimbus.setJwtValidator(new DelegatingOAuth2TokenValidator<>(JwtValidators.createDefaultWithIssuer(ISSUER), audienceValidator));
        this.decoder = nimbus;
    }

    AppleTokenVerifier(JwtDecoder decoder) { this.decoder = decoder; }

    public String subject(String identityToken) {
        try {
            String subject = decoder.decode(identityToken).getSubject();
            if (subject == null || subject.isBlank()) throw invalid();
            return subject;
        } catch (JwtException exception) {
            throw invalid();
        }
    }

    private AuthException invalid() {
        return new AuthException(HttpStatus.UNAUTHORIZED, "INVALID_APPLE_TOKEN", "Apple sign-in could not be verified. Please try again.");
    }
}

package com.biblesechel.backend.auth;

import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtException;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class AppleTokenVerifierTest {
    private final JwtDecoder decoder = mock(JwtDecoder.class);
    private final AppleTokenVerifier verifier = new AppleTokenVerifier(decoder);

    @Test
    void returnsTheAppleSubjectForAValidToken() {
        when(decoder.decode("token")).thenReturn(Jwt.withTokenValue("token").header("alg", "RS256").subject("001234.abcd").build());
        assertThat(verifier.subject("token")).isEqualTo("001234.abcd");
    }

    @Test
    void rejectsTokensThatFailSignatureIssuerAudienceOrExpiryChecks() {
        when(decoder.decode("forged")).thenThrow(new JwtException("bad signature"));
        assertThatThrownBy(() -> verifier.subject("forged"))
                .isInstanceOfSatisfying(AuthException.class, e -> assertThat(e.code()).isEqualTo("INVALID_APPLE_TOKEN"));
    }
}

package com.biblesechel.backend.auth;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

@Component
public record CognitoSettings(@Value("${app.cognito.region}") String region,
        @Value("${app.cognito.user-pool-id}") String userPoolId,
        @Value("${app.cognito.client-id}") String clientId,
        @Value("${app.cognito.session-duration-days}") long sessionDurationDays,
        @Value("${app.cognito.cookie-secure}") boolean cookieSecure) {
    public String issuer() { return "https://cognito-idp." + region + ".amazonaws.com/" + userPoolId; }
}

package com.biblesechel.backend.auth;

import com.fasterxml.jackson.annotation.JsonIgnore;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

public final class AuthModels {
    private AuthModels() {}

    public record SignupRequest(@Size(max = 40) String username, @Size(max = 254) String email,
            @Size(max = 32) String phone, @NotBlank @Size(min = 8, max = 256) String password) {}
    public record LoginRequest(@Size(max = 254) String email, @Size(max = 32) String phone,
            @Size(max = 254) String username, @NotBlank @Size(max = 256) String password) {}
    public record VerificationRequest(@NotBlank @Size(max = 254) String username,
            @NotBlank @Pattern(regexp = "[0-9]{6}") String code) {}
    public record UsernameRequest(@NotBlank @Size(max = 254) String username) {}
    public record ResetRequest(@NotBlank @Size(max = 254) String username,
            @NotBlank @Pattern(regexp = "[0-9]{6}") String code,
            @NotBlank @Size(min = 8, max = 256) String password) {}
    public record RefreshRequest(@Size(max = 8192) String refreshToken) {}
    public record AppleLoginRequest(@NotBlank @Size(max = 8192) String identityToken) {}
    public record SignupResult(String username, boolean confirmed, String destination, String deliveryMedium) {}
    public record SessionResult(String accessToken, String idToken, @JsonIgnore String refreshToken, Integer expiresIn) {}
    public record ErrorResult(String code, String message) {}
}

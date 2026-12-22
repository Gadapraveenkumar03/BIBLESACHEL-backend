package com.biblesechel.backend.auth;

import java.util.Map;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import software.amazon.awssdk.core.exception.SdkException;

@RestControllerAdvice
public class AuthExceptionHandler {
    private static final Logger log = LoggerFactory.getLogger(AuthExceptionHandler.class);
    private static final Map<String, String> messages = Map.of("username", "Enter a valid username.",
            "password", "Enter a valid password (at least 8 characters for sign-up).",
            "code", "Enter the 6-digit verification code.");

    @ExceptionHandler(AuthException.class)
    public ResponseEntity<AuthModels.ErrorResult> auth(AuthException exception) {
        return ResponseEntity.status(exception.status()).body(new AuthModels.ErrorResult(exception.code(), exception.getMessage()));
    }

    @ExceptionHandler(MethodArgumentNotValidException.class)
    public ResponseEntity<AuthModels.ErrorResult> validation(MethodArgumentNotValidException exception) {
        String field = exception.getBindingResult().getFieldError() == null ? "" : exception.getBindingResult().getFieldError().getField();
        return ResponseEntity.badRequest().body(new AuthModels.ErrorResult("INVALID_INPUT",
                messages.getOrDefault(field, "Check the information you entered and try again.")));
    }

    @ExceptionHandler(HttpMessageNotReadableException.class)
    public ResponseEntity<AuthModels.ErrorResult> invalidJson() {
        return ResponseEntity.badRequest().body(new AuthModels.ErrorResult("INVALID_INPUT", "Enter valid information and try again."));
    }

    @ExceptionHandler(SdkException.class)
    public ResponseEntity<AuthModels.ErrorResult> awsUnavailable(SdkException exception) {
        log.warn("Could not connect to Cognito: {}", exception.getClass().getSimpleName());
        return ResponseEntity.status(HttpStatus.BAD_GATEWAY).body(new AuthModels.ErrorResult("AUTH_SERVICE_ERROR",
                "Authentication is temporarily unavailable. Please try again."));
    }
}

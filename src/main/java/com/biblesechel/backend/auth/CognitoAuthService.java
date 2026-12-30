package com.biblesechel.backend.auth;

import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.function.Supplier;
import java.util.regex.Pattern;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import software.amazon.awssdk.auth.credentials.AwsCredentialsProvider;
import software.amazon.awssdk.auth.credentials.DefaultCredentialsProvider;
import software.amazon.awssdk.awscore.AwsRequestOverrideConfiguration;
import software.amazon.awssdk.services.cognitoidentityprovider.CognitoIdentityProviderClient;
import software.amazon.awssdk.services.cognitoidentityprovider.model.*;

import static com.biblesechel.backend.auth.AuthModels.*;

@Service
public class CognitoAuthService {
    private static final Logger log = LoggerFactory.getLogger(CognitoAuthService.class);
    private static final Pattern EMAIL = Pattern.compile("^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$");
    private static final Pattern PHONE = Pattern.compile("^\\+[1-9][0-9]{6,14}$");
    private static final Pattern USERNAME = Pattern.compile("[A-Za-z0-9_][A-Za-z0-9_.-]{2,39}");
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final AwsCredentialsProvider ADMIN_CREDENTIALS = DefaultCredentialsProvider.create();
    private final CognitoIdentityProviderClient client;
    private final CognitoSettings settings;
    private final AppleTokenVerifier apple;

    public CognitoAuthService(CognitoIdentityProviderClient client, CognitoSettings settings, AppleTokenVerifier apple) {
        this.client = client;
        this.settings = settings;
        this.apple = apple;
    }

    public SignupResult signup(SignupRequest request) {
        String email = blank(request.email());
        String phone = blank(request.phone());
        if ((email == null) == (phone == null)) throw invalid("Enter either an email address or a phone number, not both.");
        if (email != null && !EMAIL.matcher(email).matches()) throw invalid("Enter a valid email address.");
        if (phone != null && !PHONE.matcher(normalizePhone(phone)).matches()) throw invalid("Enter a valid phone number.");
        String username = blank(request.username());
        if (username == null) username = "bible_" + UUID.randomUUID().toString().replace("-", "").substring(0, 14);
        if (!USERNAME.matcher(username).matches()) throw invalid("Enter a valid username (3–40 letters, numbers, underscores, dots or hyphens).");
        List<AttributeType> attributes = new ArrayList<>();
        if (email != null) attributes.add(AttributeType.builder().name("email").value(email).build());
        if (phone != null) attributes.add(AttributeType.builder().name("phone_number").value(normalizePhone(phone)).build());
        String account = username;
        return call(() -> {
            var response = client.signUp(SignUpRequest.builder().clientId(settings.clientId()).username(account)
                    .password(request.password()).userAttributes(attributes).build());
            return result(account, Boolean.TRUE.equals(response.userConfirmed()), response.codeDeliveryDetails());
        });
    }

    public void confirm(VerificationRequest request) {
        call(() -> { client.confirmSignUp(ConfirmSignUpRequest.builder().clientId(settings.clientId())
                .username(request.username().trim()).confirmationCode(request.code()).build()); return null; });
    }

    public SignupResult resend(UsernameRequest request) {
        return call(() -> {
            var response = client.resendConfirmationCode(ResendConfirmationCodeRequest.builder()
                    .clientId(settings.clientId()).username(request.username().trim()).build());
            return result(request.username(), false, response.codeDeliveryDetails());
        });
    }

    public SessionResult login(LoginRequest request) {
        String email = blank(request.email()), phone = blank(request.phone()), username = blank(request.username());
        if ((email != null ? 1 : 0) + (phone != null ? 1 : 0) + (username != null ? 1 : 0) != 1)
            throw invalid("Enter exactly one email address, phone number, or username.");
        if (email != null && !EMAIL.matcher(email).matches()) throw invalid("Enter a valid email address.");
        if (phone != null && !PHONE.matcher(normalizePhone(phone)).matches()) throw invalid("Enter a valid phone number.");
        if (username != null && !USERNAME.matcher(username).matches()) throw invalid("Enter a valid username.");
        String identifier = email != null ? email : phone != null ? normalizePhone(phone) : username;
        return call(() -> authenticate(identifier, request.password()));
    }

    public SessionResult loginWithApple(String identityToken) {
        String username = "apple_" + apple.subject(identityToken);
        String password = randomPassword();
        call(() -> {
            try {
                client.adminCreateUser(AdminCreateUserRequest.builder().userPoolId(settings.userPoolId()).username(username)
                        .messageAction(MessageActionType.SUPPRESS).overrideConfiguration(adminOverride()).build());
            } catch (UsernameExistsException ignored) {
                // Returning Apple user: the account already exists, so only the password is rotated below.
            }
            client.adminSetUserPassword(AdminSetUserPasswordRequest.builder().userPoolId(settings.userPoolId()).username(username)
                    .password(password).permanent(true).overrideConfiguration(adminOverride()).build());
            return null;
        });
        return call(() -> authenticate(username, password));
    }

    public void deleteAccount(String accessToken) {
        call(() -> { client.deleteUser(DeleteUserRequest.builder().accessToken(accessToken).build()); return null; });
    }

    private SessionResult authenticate(String identifier, String password) {
        var response = client.initiateAuth(InitiateAuthRequest.builder().clientId(settings.clientId()).authFlow(AuthFlowType.USER_AUTH)
                .authParameters(Map.of("USERNAME", identifier, "PREFERRED_CHALLENGE", "PASSWORD", "PASSWORD", password)).build());
        if (response.authenticationResult() != null) return session(response.authenticationResult(), null);
        if (response.challengeName() == ChallengeNameType.SELECT_CHALLENGE && response.availableChallenges() != null
                && response.availableChallenges().contains(ChallengeNameType.PASSWORD)) {
            var challenge = client.respondToAuthChallenge(RespondToAuthChallengeRequest.builder().clientId(settings.clientId())
                    .challengeName(ChallengeNameType.PASSWORD).session(response.session())
                    .challengeResponses(Map.of("USERNAME", identifier, "PASSWORD", password)).build());
            if (challenge.authenticationResult() != null) return session(challenge.authenticationResult(), null);
        }
        throw new AuthException(HttpStatus.CONFLICT, "ADDITIONAL_AUTH_REQUIRED",
                "Additional sign-in verification is required and is not available in this app yet.");
    }

    public SignupResult forgot(UsernameRequest request) {
        return call(() -> {
            var response = client.forgotPassword(ForgotPasswordRequest.builder().clientId(settings.clientId())
                    .username(request.username().trim()).build());
            return result(request.username(), false, response.codeDeliveryDetails());
        });
    }

    public void reset(ResetRequest request) {
        call(() -> { client.confirmForgotPassword(ConfirmForgotPasswordRequest.builder().clientId(settings.clientId())
                .username(request.username().trim()).confirmationCode(request.code()).password(request.password()).build()); return null; });
    }

    public SessionResult refresh(String token) {
        if (token == null || token.isBlank()) throw new AuthException(HttpStatus.UNAUTHORIZED, "SESSION_EXPIRED", "Your session has expired. Please log in again.");
        return call(() -> {
            var response = client.initiateAuth(InitiateAuthRequest.builder().clientId(settings.clientId())
                    .authFlow(AuthFlowType.REFRESH_TOKEN_AUTH).authParameters(Map.of("REFRESH_TOKEN", token)).build());
            if (response.authenticationResult() == null) throw new AuthException(HttpStatus.UNAUTHORIZED, "SESSION_EXPIRED", "Your session has expired. Please log in again.");
            return session(response.authenticationResult(), token);
        });
    }

    private SignupResult result(String username, boolean confirmed, CodeDeliveryDetailsType delivery) {
        return new SignupResult(username.trim(), confirmed, delivery == null ? null : delivery.destination(),
                delivery == null ? null : delivery.deliveryMediumAsString());
    }

    private SessionResult session(AuthenticationResultType result, String previousToken) {
        if (result.accessToken() == null || result.idToken() == null)
            throw new AuthException(HttpStatus.BAD_GATEWAY, "INVALID_AUTH_RESPONSE", "Authentication did not return a session.");
        return new SessionResult(result.accessToken(), result.idToken(),
                result.refreshToken() != null ? result.refreshToken() : previousToken, result.expiresIn());
    }

    private <T> T call(Supplier<T> operation) {
        try { return operation.get(); } catch (CognitoIdentityProviderException exception) { throw translate(exception); }
    }

    private AuthException translate(CognitoIdentityProviderException exception) {
        if (exception instanceof UsernameExistsException) return new AuthException(HttpStatus.CONFLICT, "USERNAME_EXISTS", "That username is already in use.");
        if (exception instanceof AliasExistsException) return new AuthException(HttpStatus.CONFLICT, "CONTACT_EXISTS", "That email address or phone number is already in use.");
        if (exception instanceof UserNotConfirmedException) return new AuthException(HttpStatus.CONFLICT, "USER_NOT_CONFIRMED", "Confirm your account before signing in.");
        if (exception instanceof CodeMismatchException || exception instanceof ExpiredCodeException) return new AuthException(HttpStatus.BAD_REQUEST, "INVALID_CODE", "That code is invalid or expired. Please try again.");
        if (exception instanceof NotAuthorizedException) return new AuthException(HttpStatus.UNAUTHORIZED, "INVALID_CREDENTIALS", "Invalid credentials or expired session. Please try again.");
        if (exception instanceof UserNotFoundException) return new AuthException(HttpStatus.NOT_FOUND, "USER_NOT_FOUND", "No account was found for those details.");
        if (exception instanceof InvalidPasswordException) return new AuthException(HttpStatus.BAD_REQUEST, "INVALID_PASSWORD", "That password does not meet the requirements.");
        if (exception instanceof InvalidParameterException) return invalid("Cognito could not accept these details. Check your username and contact information.");
        if (exception instanceof LimitExceededException || exception instanceof TooManyRequestsException) return new AuthException(HttpStatus.TOO_MANY_REQUESTS, "RATE_LIMITED", "Too many attempts. Please try again later.");
        log.warn("Cognito authentication request failed with {}", exception.awsErrorDetails() == null ? exception.getClass().getSimpleName() : exception.awsErrorDetails().errorCode());
        return new AuthException(HttpStatus.BAD_GATEWAY, "AUTH_SERVICE_ERROR", "Authentication is temporarily unavailable. Please try again.");
    }

    private AwsRequestOverrideConfiguration adminOverride() {
        return AwsRequestOverrideConfiguration.builder().credentialsProvider(ADMIN_CREDENTIALS).build();
    }

    private String randomPassword() {
        byte[] bytes = new byte[24];
        RANDOM.nextBytes(bytes);
        return "Aa1!" + Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private AuthException invalid(String message) { return new AuthException(HttpStatus.BAD_REQUEST, "INVALID_INPUT", message); }
    private String blank(String value) { return value == null || value.isBlank() ? null : value.trim(); }
    private String normalizePhone(String phone) { return phone.trim().replaceAll("[\\s().-]", ""); }
}

package com.biblesechel.backend.auth;

import java.util.Map;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.http.HttpStatus;
import software.amazon.awssdk.services.cognitoidentityprovider.CognitoIdentityProviderClient;
import software.amazon.awssdk.services.cognitoidentityprovider.model.*;

import static com.biblesechel.backend.auth.AuthModels.*;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

class CognitoAuthServiceTest {
    private final CognitoIdentityProviderClient client = mock(CognitoIdentityProviderClient.class);
    private final CognitoSettings settings = new CognitoSettings("us-east-1", "pool", "client", 5, false);
    private final AppleTokenVerifier apple = mock(AppleTokenVerifier.class);
    private final CognitoAuthService service = new CognitoAuthService(client, settings, apple);

    @Test
    void signupSupportsEitherContactAndGeneratesAUsername() {
        when(client.signUp(any(SignUpRequest.class))).thenReturn(SignUpResponse.builder().userConfirmed(false)
                .codeDeliveryDetails(CodeDeliveryDetailsType.builder().destination("masked").deliveryMedium("EMAIL").build()).build());
        SignupResult result = service.signup(new SignupRequest(null, "person@example.com", null, "password"));
        ArgumentCaptor<SignUpRequest> captor = ArgumentCaptor.forClass(SignUpRequest.class);
        verify(client).signUp(captor.capture());
        assertThat(captor.getValue().username()).startsWith("bible_").hasSize(20);
        assertThat(captor.getValue().userAttributes()).containsExactly(
                AttributeType.builder().name("email").value("person@example.com").build());
        assertThat(result.username()).isEqualTo(captor.getValue().username());
        assertThat(result.destination()).isEqualTo("masked");
        service.signup(new SignupRequest("phone_user", null, "+1 (415) 555-2671", "password"));
        verify(client, times(2)).signUp(captor.capture());
        assertThat(captor.getValue().userAttributes()).containsExactly(AttributeType.builder().name("phone_number").value("+14155552671").build());
    }

    @Test
    void phoneLoginUsesNormalizedAliasAndPasswordChallenge() {
        when(client.initiateAuth(any(InitiateAuthRequest.class))).thenReturn(InitiateAuthResponse.builder()
                .challengeName(ChallengeNameType.SELECT_CHALLENGE).session("challenge-session")
                .availableChallenges(ChallengeNameType.PASSWORD).build());
        when(client.respondToAuthChallenge(any(RespondToAuthChallengeRequest.class))).thenReturn(RespondToAuthChallengeResponse.builder()
                .authenticationResult(AuthenticationResultType.builder().accessToken("access").idToken("id").refreshToken("refresh").expiresIn(3600).build()).build());
        assertThat(service.login(new LoginRequest(null, "+1 (415) 555-2671", null, "password")).accessToken()).isEqualTo("access");
        ArgumentCaptor<InitiateAuthRequest> initial = ArgumentCaptor.forClass(InitiateAuthRequest.class);
        verify(client).initiateAuth(initial.capture());
        assertThat(initial.getValue().authParameters()).containsEntry("USERNAME", "+14155552671").containsEntry("PREFERRED_CHALLENGE", "PASSWORD");
        assertThat(initial.getValue().authFlow()).isEqualTo(AuthFlowType.USER_AUTH);
    }

    @Test
    void invalidInputAndUnconfirmedAccountsAreExplicit() {
        assertThatThrownBy(() -> service.signup(new SignupRequest(null, "invalid", null, "password")))
                .isInstanceOfSatisfying(AuthException.class, e -> assertThat(e.status()).isEqualTo(HttpStatus.BAD_REQUEST));
        assertThatThrownBy(() -> service.signup(new SignupRequest(null, "person@example.com", "+14155552671", "password")))
                .isInstanceOfSatisfying(AuthException.class, e -> assertThat(e.getMessage()).contains("not both"));
        assertThatThrownBy(() -> service.signup(new SignupRequest(null, null, null, "password")))
                .isInstanceOfSatisfying(AuthException.class, e -> assertThat(e.status()).isEqualTo(HttpStatus.BAD_REQUEST));
        assertThatThrownBy(() -> service.login(new LoginRequest(null, "12345678", null, "password")))
                .isInstanceOfSatisfying(AuthException.class, e -> assertThat(e.status()).isEqualTo(HttpStatus.BAD_REQUEST));
        when(client.initiateAuth(any(InitiateAuthRequest.class))).thenThrow(UserNotConfirmedException.builder().build());
        assertThatThrownBy(() -> service.login(new LoginRequest(null, null, "person", "password")))
                .isInstanceOfSatisfying(AuthException.class, e -> assertThat(e.code()).isEqualTo("USER_NOT_CONFIRMED"));
    }

    @Test
    void resetAndRefreshUseTheConfiguredClient() {
        when(client.forgotPassword(any(ForgotPasswordRequest.class))).thenReturn(ForgotPasswordResponse.builder().build());
        service.forgot(new UsernameRequest("person@example.com"));
        ArgumentCaptor<ForgotPasswordRequest> forgot = ArgumentCaptor.forClass(ForgotPasswordRequest.class);
        verify(client).forgotPassword(forgot.capture());
        assertThat(forgot.getValue().clientId()).isEqualTo("client");
        service.reset(new ResetRequest("person@example.com", "123456", "password"));
        ArgumentCaptor<ConfirmForgotPasswordRequest> reset = ArgumentCaptor.forClass(ConfirmForgotPasswordRequest.class);
        verify(client).confirmForgotPassword(reset.capture());
        assertThat(reset.getValue().confirmationCode()).isEqualTo("123456");
        when(client.initiateAuth(any(InitiateAuthRequest.class))).thenReturn(InitiateAuthResponse.builder()
                .authenticationResult(AuthenticationResultType.builder().accessToken("access").idToken("id").expiresIn(60).build()).build());
        assertThat(service.refresh("old").refreshToken()).isEqualTo("old");
        ArgumentCaptor<InitiateAuthRequest> refresh = ArgumentCaptor.forClass(InitiateAuthRequest.class);
        verify(client).initiateAuth(refresh.capture());
        assertThat(refresh.getValue().authParameters()).isEqualTo(Map.of("REFRESH_TOKEN", "old"));
    }

    @Test
    void appleLoginCreatesOrReusesTheUserWithAFreshPasswordThenSignsIn() {
        when(apple.subject("identity-token")).thenReturn("001234.abcd");
        when(client.adminCreateUser(any(AdminCreateUserRequest.class))).thenThrow(UsernameExistsException.builder().build());
        when(client.initiateAuth(any(InitiateAuthRequest.class))).thenReturn(InitiateAuthResponse.builder()
                .authenticationResult(AuthenticationResultType.builder().accessToken("access").idToken("id").refreshToken("refresh").expiresIn(60).build()).build());
        SessionResult session = service.loginWithApple("identity-token");
        assertThat(session.refreshToken()).isEqualTo("refresh");
        ArgumentCaptor<AdminSetUserPasswordRequest> password = ArgumentCaptor.forClass(AdminSetUserPasswordRequest.class);
        verify(client).adminSetUserPassword(password.capture());
        assertThat(password.getValue().username()).isEqualTo("apple_001234.abcd");
        assertThat(password.getValue().permanent()).isTrue();
        ArgumentCaptor<InitiateAuthRequest> login = ArgumentCaptor.forClass(InitiateAuthRequest.class);
        verify(client).initiateAuth(login.capture());
        assertThat(login.getValue().authParameters()).containsEntry("PASSWORD", password.getValue().password());
    }

    @Test
    void appleLoginRejectsUnverifiedTokensBeforeTouchingCognito() {
        when(apple.subject("bad-token")).thenThrow(new AuthException(HttpStatus.UNAUTHORIZED, "INVALID_APPLE_TOKEN", "nope"));
        assertThatThrownBy(() -> service.loginWithApple("bad-token"))
                .isInstanceOfSatisfying(AuthException.class, e -> assertThat(e.code()).isEqualTo("INVALID_APPLE_TOKEN"));
        verifyNoInteractions(client);
    }

    @Test
    void deleteAccountUsesTheSessionAccessToken() {
        service.deleteAccount("access");
        ArgumentCaptor<DeleteUserRequest> delete = ArgumentCaptor.forClass(DeleteUserRequest.class);
        verify(client).deleteUser(delete.capture());
        assertThat(delete.getValue().accessToken()).isEqualTo("access");
    }
}

package com.biblesechel.backend.auth;

import com.jayway.jsonpath.JsonPath;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.DispatcherType;
import jakarta.servlet.RequestDispatcher;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import com.biblesechel.backend.bible.BibleApiClient;

import static com.biblesechel.backend.auth.AuthModels.*;
import static java.util.Objects.requireNonNull;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.jwt;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest
@AutoConfigureMockMvc
class AuthControllerTest {
    @Autowired private MockMvc mvc;
    @MockitoBean private CognitoAuthService auth;
    @MockitoBean private BibleApiClient bible;

    @Test
    void bibleProxyIsPublicWithoutCognitoAuthentication() throws Exception {
        when(bible.get("/bibles")).thenReturn("{\"data\":[]}");
        mvc.perform(get("/api/bible/bibles")).andExpect(status().isOk())
                .andExpect(jsonPath("$.data").isArray());
    }

    @Test
    void healthIsPublicAndMeRequiresAuthentication() throws Exception {
        mvc.perform(get("/health")).andExpect(status().isOk()).andExpect(jsonPath("$.status").value("UP"));
        mvc.perform(get("/api/me")).andExpect(status().isUnauthorized());
        mvc.perform(get("/api/me").with(jwt().jwt(jwt -> jwt.subject("person")))).andExpect(status().isOk()).andExpect(jsonPath("$.id").value("person"));
    }

    @Test
    void errorDispatchPreservesStatusWithoutMakingErrorEndpointPublic() throws Exception {
        mvc.perform(get("/error")).andExpect(status().isUnauthorized());
        mvc.perform(get("/error").with(request -> {
            request.setDispatcherType(DispatcherType.ERROR);
            request.setAttribute(RequestDispatcher.ERROR_STATUS_CODE, 502);
            return request;
        })).andExpect(status().isBadGateway());
    }

    @Test
    void csrfAndHttpOnlySessionProtectAuthentication() throws Exception {
        when(auth.login(any(LoginRequest.class))).thenReturn(new SessionResult("access", "id", "refresh", 3600));
        when(auth.refresh("refresh")).thenReturn(new SessionResult("new", "new-id", "refresh", 3600));
        mvc.perform(post("/auth/login").contentType(MediaType.APPLICATION_JSON).content("{\"username\":\"person\",\"password\":\"password\"}"))
                .andExpect(status().isForbidden());
        MvcResult csrf = mvc.perform(get("/auth/csrf")).andExpect(status().isOk()).andReturn();
        String token = JsonPath.read(csrf.getResponse().getContentAsString(), "$.token");
        MockHttpSession session = (MockHttpSession) requireNonNull(csrf.getRequest().getSession(false));
        MvcResult login = mvc.perform(post("/auth/login").session(session).header("X-CSRF-TOKEN", token)
                .contentType(MediaType.APPLICATION_JSON).content("{\"username\":\"person\",\"password\":\"password\"}"))
                .andExpect(status().isOk()).andExpect(jsonPath("$.refreshToken").doesNotExist())
                .andExpect(cookie().httpOnly("biblesechel_session", true)).andReturn();
        Cookie cookie = requireNonNull(login.getResponse().getCookie("biblesechel_session"));
        mvc.perform(get("/auth/session").cookie(cookie)).andExpect(status().isOk()).andExpect(jsonPath("$.accessToken").value("new"));
        mvc.perform(post("/auth/logout").with(csrf()).cookie(cookie)).andExpect(status().isNoContent());
        mvc.perform(get("/auth/session").cookie(cookie)).andExpect(status().isNoContent());
    }

    @Test
    void verificationIsValidatedAndMissingSessionIsExplicit() throws Exception {
        mvc.perform(post("/auth/confirm-signup").with(csrf()).contentType(MediaType.APPLICATION_JSON)
                .content("{\"username\":\"person\",\"code\":\"12\"}")).andExpect(status().isBadRequest()).andExpect(jsonPath("$.code").value("INVALID_INPUT"));
        mvc.perform(get("/auth/session")).andExpect(status().isNoContent());
        mvc.perform(post("/auth/refresh").with(csrf()).contentType(MediaType.APPLICATION_JSON).content("{}"))
                .andExpect(status().isUnauthorized()).andExpect(jsonPath("$.code").value("SESSION_EXPIRED"));
    }

    @Test
    void appleLoginStartsASessionAndAccountDeletionClearsIt() throws Exception {
        when(auth.loginWithApple("identity")).thenReturn(new SessionResult("access", "id", "refresh", 3600));
        MvcResult login = mvc.perform(post("/auth/apple").with(csrf()).contentType(MediaType.APPLICATION_JSON)
                .content("{\"identityToken\":\"identity\"}")).andExpect(status().isOk())
                .andExpect(jsonPath("$.refreshToken").doesNotExist()).andReturn();
        Cookie cookie = requireNonNull(login.getResponse().getCookie("biblesechel_session"));
        when(auth.refresh("refresh")).thenReturn(new SessionResult("access", "id", "refresh", 3600));
        mvc.perform(delete("/auth/account").with(csrf()).cookie(cookie)).andExpect(status().isNoContent());
        verify(auth).deleteAccount("access");
        mvc.perform(get("/auth/session").cookie(cookie)).andExpect(status().isNoContent());
    }

    @Test
    void accountDeletionRequiresAnActiveSession() throws Exception {
        mvc.perform(delete("/auth/account").with(csrf())).andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value("SESSION_EXPIRED"));
    }
}

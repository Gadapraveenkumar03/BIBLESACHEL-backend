package com.biblesechel.backend.bible;

import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;

import static org.assertj.core.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

class BibleApiClientTest {
    @Test
    @SuppressWarnings("unchecked")
    void forwardsOnlyAllowedBibleRoutesWithTheServerKey() throws Exception {
        HttpClient client = mock(HttpClient.class);
        HttpResponse<String> response = mock(HttpResponse.class);
        when(response.statusCode()).thenReturn(200);
        when(response.body()).thenReturn("{\"data\":[]}");
        when(client.send(any(HttpRequest.class), any(HttpResponse.BodyHandler.class))).thenReturn(response);
        BibleApiClient api = new BibleApiClient("https://rest.api.bible/v1", "test-key", client);
        assertThat(api.get("/bibles")).isEqualTo("{\"data\":[]}");
        assertThat(api.get("/bibles")).isEqualTo("{\"data\":[]}");
        var request = org.mockito.ArgumentCaptor.forClass(HttpRequest.class);
        verify(client, times(1)).send(request.capture(), any(HttpResponse.BodyHandler.class));
        assertThat(request.getValue().headers().firstValue("api-key")).contains("test-key");
        assertThatThrownBy(() -> api.get("/auth/session")).isInstanceOfSatisfying(ResponseStatusException.class, e -> assertThat(e.getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST));
    }

    @Test
    void missingKeyIsExplicit() {
        var api = new BibleApiClient("https://rest.api.bible/v1", "", mock(HttpClient.class));
        assertThatThrownBy(() -> api.get("/bibles")).isInstanceOfSatisfying(ResponseStatusException.class, e -> assertThat(e.getStatusCode()).isEqualTo(HttpStatus.SERVICE_UNAVAILABLE));
    }
}

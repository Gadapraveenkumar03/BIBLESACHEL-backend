package com.biblesechel.backend.bible;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ResponseStatusException;

@Component
public class BibleApiClient {
    private static final Duration CACHE_TIME = Duration.ofHours(1);
    private final String base, key;
    private final HttpClient client;
    private final Map<String, Entry> cache = new ConcurrentHashMap<>();

    @Autowired
    public BibleApiClient(@Value("${app.bible.api-url}") String base, @Value("${app.bible.api-key}") String key) {
        this(base, key, HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10)).build());
    }

    BibleApiClient(String base, String key, HttpClient client) {
        this.base = base; this.key = key; this.client = client;
    }

    public String get(String path) {
        if (key == null || key.isBlank()) throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE, "API.Bible is not configured on the server.");
        if (!path.matches("/bibles(?:/[A-Za-z0-9.-]+(?:/(?:books|chapters|verses|passages)(?:/[A-Za-z0-9.-]+)?(?:/chapters|/verses)?)?)?(?:\\?(?:[A-Za-z0-9_.%,-]+=[A-Za-z0-9_.%,-]+)(?:&[A-Za-z0-9_.%,-]+=[A-Za-z0-9_.%,-]+)*)?")) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid Bible endpoint.");
        }
        Entry entry = cache.get(path);
        if (entry != null && entry.expires() > System.currentTimeMillis()) return entry.body();
        try {
            HttpResponse<String> response = client.send(HttpRequest.newBuilder(URI.create(base + path))
                    .header("api-key", key).header("Accept", "application/json").timeout(Duration.ofSeconds(20)).GET().build(),
                    HttpResponse.BodyHandlers.ofString());
            if (response.statusCode() >= 200 && response.statusCode() < 300) {
                cache.put(path, new Entry(response.body(), System.currentTimeMillis() + CACHE_TIME.toMillis()));
                return response.body();
            }
            if (entry != null) return entry.body();
            if (response.statusCode() == 401 || response.statusCode() == 403)
                throw new ResponseStatusException(HttpStatus.BAD_GATEWAY, "API.Bible rejected the configured key or translation access. Replace the key in application-local.properties and restart Spring.");
            throw new ResponseStatusException(HttpStatus.valueOf(response.statusCode()), "API.Bible request failed.");
        } catch (ResponseStatusException exception) {
            throw exception;
        } catch (InterruptedException exception) {
            Thread.currentThread().interrupt();
            throw new ResponseStatusException(HttpStatus.BAD_GATEWAY, "The Bible request was interrupted.");
        } catch (Exception exception) {
            if (entry != null) return entry.body();
            throw new ResponseStatusException(HttpStatus.BAD_GATEWAY, "Unable to reach API.Bible.");
        }
    }

    private record Entry(String body, long expires) {}
}

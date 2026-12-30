package com.biblesechel.backend.bible;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class BibleController {
    private final BibleApiClient client;
    public BibleController(BibleApiClient client) { this.client = client; }

    @GetMapping("/api/bible/**")
    public ResponseEntity<String> bible(HttpServletRequest request) {
        String path = request.getRequestURI().substring("/api/bible".length());
        if (request.getQueryString() != null) path += "?" + request.getQueryString();
        return ResponseEntity.ok().contentType(MediaType.APPLICATION_JSON).body(client.get(path));
    }
}

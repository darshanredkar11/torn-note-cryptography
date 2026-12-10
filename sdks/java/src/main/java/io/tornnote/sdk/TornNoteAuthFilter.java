package io.tornnote.sdk;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.web.client.RestClient;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.Map;

/**
 * Spring Boot OncePerRequestFilter authenticating incoming < 300 B opaque Bearer tokens
 * via torn-note-server's RFC 7662 POST /v1/oauth/introspect endpoint (165k+ req/s).
 */
public class TornNoteAuthFilter extends OncePerRequestFilter {
    private final RestClient restClient;
    private final String rpSecret;
    private final String defaultTenant;

    public TornNoteAuthFilter(String serverBaseUrl, String rpSecret, String defaultTenant) {
        this.restClient = RestClient.builder().baseUrl(serverBaseUrl).build();
        this.rpSecret = rpSecret;
        this.defaultTenant = defaultTenant;
    }

    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain filterChain
    ) throws ServletException, IOException {
        String auth = request.getHeader("Authorization");
        if (auth == null || !auth.startsWith("Bearer ")) {
            response.sendError(HttpServletResponse.SC_UNAUTHORIZED, "missing opaque Bearer token");
            return;
        }
        String token = auth.substring("Bearer ".length()).trim();
        String tenant = request.getHeader("X-Tenant-Id");
        if (tenant == null || tenant.isBlank()) tenant = defaultTenant;

        @SuppressWarnings("unchecked")
        Map<String, Object> body = restClient.post()
                .uri("/v1/oauth/introspect")
                .header("Content-Type", "application/json")
                .header("X-Tenant-Id", tenant)
                .header("X-TornNote-RP-Auth", rpSecret)
                .body(Map.of("token", token))
                .retrieve()
                .body(Map.class);

        if (body == null || !Boolean.TRUE.equals(body.get("active"))) {
            response.sendError(HttpServletResponse.SC_UNAUTHORIZED, "inactive or shadow token");
            return;
        }
        request.setAttribute("tornNoteSubject", body.get("sub"));
        request.setAttribute("tornNoteScope", body.get("scope"));
        filterChain.doFilter(request, response);
    }
}

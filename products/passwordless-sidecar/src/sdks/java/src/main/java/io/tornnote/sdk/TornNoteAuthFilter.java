package io.tornnote.sdk;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;
import org.springframework.web.client.RestClientResponseException;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * Spring Boot OncePerRequestFilter authenticating incoming 271 B opaque Bearer tokens
 * via torn-note-server's RFC 7662 POST /v1/oauth/introspect endpoint.
 */
public class TornNoteAuthFilter extends OncePerRequestFilter {
    private static final Pattern TENANT_ID_PATTERN = Pattern.compile("^[a-zA-Z0-9_-]{1,64}$");
    private static final Pattern BEARER_TOKEN_PATTERN = Pattern.compile("^[A-Za-z0-9_-]{1,2048}$");

    private final RestClient restClient;
    private final String rpSecret;
    private final String defaultTenant;
    private final boolean allowClientTenantHeader;

    public TornNoteAuthFilter(String serverBaseUrl, String rpSecret, String defaultTenant) {
        this(serverBaseUrl, rpSecret, defaultTenant, false);
    }

    public TornNoteAuthFilter(
            String serverBaseUrl,
            String rpSecret,
            String defaultTenant,
            boolean allowClientTenantHeader
    ) {
        if (defaultTenant == null || !TENANT_ID_PATTERN.matcher(defaultTenant).matches()) {
            throw new IllegalArgumentException("defaultTenant must match " + TENANT_ID_PATTERN.pattern());
        }
        this.restClient = RestClient.builder().baseUrl(serverBaseUrl).build();
        this.rpSecret = rpSecret;
        this.defaultTenant = defaultTenant;
        this.allowClientTenantHeader = allowClientTenantHeader;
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
        if (!BEARER_TOKEN_PATTERN.matcher(token).matches()) {
            response.sendError(HttpServletResponse.SC_UNAUTHORIZED, "malformed Bearer token");
            return;
        }

        String tenant = defaultTenant;
        if (allowClientTenantHeader) {
            String headerTenant = request.getHeader("X-Tenant-Id");
            if (headerTenant != null && !headerTenant.isBlank()) {
                if (!TENANT_ID_PATTERN.matcher(headerTenant).matches()) {
                    response.sendError(HttpServletResponse.SC_BAD_REQUEST, "invalid X-Tenant-Id header");
                    return;
                }
                tenant = headerTenant;
            }
        }

        final Map<?, ?> body;
        try {
            body = restClient.post()
                    .uri("/v1/oauth/introspect")
                    .header("Content-Type", "application/json")
                    .header("X-Tenant-Id", tenant)
                    .header("X-TornNote-RP-Auth", rpSecret)
                    .body(Map.of("token", token))
                    .retrieve()
                    .body(Map.class);
        } catch (RestClientResponseException ex) {
            if (ex.getStatusCode().is5xxServerError()) {
                response.sendError(HttpServletResponse.SC_SERVICE_UNAVAILABLE, "authentication service unavailable");
            } else {
                response.sendError(HttpServletResponse.SC_UNAUTHORIZED, "token introspection failed");
            }
            return;
        } catch (RestClientException ex) {
            response.sendError(HttpServletResponse.SC_SERVICE_UNAVAILABLE, "authentication service unreachable");
            return;
        }

        if (body == null || !Boolean.TRUE.equals(body.get("active"))) {
            response.sendError(HttpServletResponse.SC_UNAUTHORIZED, "inactive or shadow token");
            return;
        }
        request.setAttribute("tornNoteSubject", body.get("sub"));
        request.setAttribute("tornNoteScope", body.get("scope"));
        filterChain.doFilter(request, response);
    }
}

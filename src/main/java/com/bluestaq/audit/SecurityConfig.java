package com.bluestaq.audit;

import java.time.Duration;
import java.util.Base64;
import java.util.Collection;
import javax.crypto.spec.SecretKeySpec;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jose.jws.MacAlgorithm;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtTimestampValidator;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.web.SecurityFilterChain;

@Configuration
class SecurityConfig {
    @Bean
    SecurityFilterChain auditSecurity(HttpSecurity http) throws Exception {
        return http
                .csrf(AbstractHttpConfigurer::disable)
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .authorizeHttpRequests(authorize -> authorize
                        .requestMatchers(HttpMethod.POST, "/v1/audit/events").hasAuthority("SCOPE_audit:write")
                        .requestMatchers(HttpMethod.GET, "/v1/audit/access", "/v1/audit/ingest-counts")
                        .hasAuthority("SCOPE_audit:read")
                        .anyRequest().denyAll())
                .oauth2ResourceServer(resourceServer -> resourceServer.jwt(Customizer.withDefaults()))
                .build();
    }

    @Bean
    JwtDecoder jwtDecoder(@Value("${audit.jwt-key}") String encodedKey) {
        byte[] key = Base64.getDecoder().decode(encodedKey);
        if (key.length < 32) {
            throw new IllegalArgumentException("AUDIT_JWT_KEY must decode to at least 32 bytes");
        }

        NimbusJwtDecoder decoder = NimbusJwtDecoder
                .withSecretKey(new SecretKeySpec(key, "HmacSHA256"))
                .macAlgorithm(MacAlgorithm.HS256)
                .build();
        decoder.setJwtValidator(new DelegatingOAuth2TokenValidator<>(
                new JwtTimestampValidator(Duration.ZERO),
                jwt -> {
                    var claims = jwt.getClaims();
                    if (jwt.getExpiresAt() == null || !nonBlank(claims.get("tenantId"))
                            || !nonBlank(claims.get("sub"))
                            || !validScopes(claims.get("scope")) || !validScopes(claims.get("scp"))) {
                        return OAuth2TokenValidatorResult.failure(new OAuth2Error(
                                "invalid_token", "Invalid or missing audit token claims", null));
                    }
                    return OAuth2TokenValidatorResult.success();
                }));
        return decoder;
    }

    private static boolean nonBlank(Object claim) {
        return claim instanceof String value && !value.isBlank() && value.indexOf(0) < 0;
    }

    private static boolean validScopes(Object claim) {
        return claim == null || claim instanceof String
                || claim instanceof Collection<?> values && values.stream().allMatch(String.class::isInstance);
    }
}

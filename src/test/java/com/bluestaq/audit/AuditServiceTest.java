package com.bluestaq.audit;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import javax.sql.DataSource;

import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.web.server.servlet.context.ServletWebServerApplicationContext;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

import static org.assertj.core.api.Assertions.assertThat;

@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class AuditServiceTest {
    private static final String WINDOW = "from=2026-10-22T13:00:00Z&to=2026-10-22T15:00:00Z";
    private static final String ACCESS = "/v1/audit/access?datasetId=dataset&" + WINDOW;
    private static final String INGEST = "/v1/audit/ingest-counts?" + WINDOW;
    private static final byte[] KEY = "audit-test-key-only-for-this-suite".getBytes(StandardCharsets.UTF_8);
    private static final byte[] OTHER_KEY = "another-key-for-invalid-signatures".getBytes(StandardCharsets.UTF_8);

    private final HttpClient client = HttpClient.newHttpClient();
    private final JsonMapper json = JsonMapper.builder().build();
    private ServletWebServerApplicationContext app;

    @BeforeAll
    void start() {
        app = (ServletWebServerApplicationContext) SpringApplication.run(AuditApplication.class,
                "--server.port=0", "--audit.jwt-key=" + Base64.getEncoder().encodeToString(KEY),
                "--spring.datasource.hikari.connection-init-sql=SET lock_timeout = '1s'");
    }

    @AfterAll
    void stop() {
        if (app != null) {
            app.close();
        }
    }

    @Test
    void checksAuthenticationScopesAndTenantIsolation() throws Exception {
        String tenant = UUID.randomUUID().toString();
        String otherTenant = UUID.randomUUID().toString();
        String read = token(tenant, "auditor", "audit:read");
        String write = token(tenant, "reporter", "audit:write");
        String otherRead = token(otherTenant, "auditor", "audit:read");
        String otherWrite = token(otherTenant, "reporter", "audit:write");
        String access = event("event", "ACCESS", "2026-10-22T14:00:00Z", "25");
        String ingest = ingestEvent("ingest", "2026-10-22T14:00:00Z", "30", "provider");

        assertThat(get(ACCESS, null).statusCode()).isEqualTo(401);
        assertThat(get(INGEST, null).statusCode()).isEqualTo(401);
        assertThat(post(null, access).statusCode()).isEqualTo(401);
        assertThat(get(ACCESS, "not-a-token").statusCode()).isEqualTo(401);
        assertThat(get(ACCESS, token(tenant, "auditor", "audit:read", Instant.now().minusSeconds(2), KEY))
                .statusCode()).isEqualTo(401);
        assertThat(get(ACCESS, token(tenant, "auditor", "audit:read", null, KEY)).statusCode()).isEqualTo(401);
        assertThat(get(ACCESS, token(tenant, "auditor", "audit:read", Instant.now().plusSeconds(60), OTHER_KEY))
                .statusCode()).isEqualTo(401);
        assertThat(get(ACCESS, token(null, "auditor", "audit:read")).statusCode()).isEqualTo(401);
        assertThat(post(token(tenant, null, "audit:write"), access).statusCode()).isEqualTo(401);
        assertThat(get(ACCESS, write).statusCode()).isEqualTo(403);
        assertThat(get(INGEST, write).statusCode()).isEqualTo(403);
        assertThat(post(read, access).statusCode()).isEqualTo(403);

        var spoofedPost = request("/v1/audit/events", write).header("X-Tenant-Id", otherTenant)
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(((ObjectNode) json.readTree(access))
                        .put("tenantId", otherTenant).put("sub", "spoofed-reporter").toString()));
        assertThat(send(spoofedPost.build()).statusCode()).isEqualTo(201);
        assertThat(post(write, access).statusCode()).isEqualTo(204);
        var spoofedGet = request(ACCESS + "&tenantId=" + tenant, otherRead)
                .header("X-Tenant-Id", tenant).GET();
        var spoofedResponse = send(spoofedGet.build());
        assertThat(spoofedResponse.statusCode()).isEqualTo(200);
        assertThat(json.readTree(spoofedResponse.body()).path("totalRecordCount").intValue()).isZero();
        assertThat(post(otherWrite, access).statusCode()).isEqualTo(201);
        assertThat(total(ACCESS, read)).isEqualTo(25);
        assertThat(total(ACCESS, otherRead)).isEqualTo(25);

        assertThat(post(write, ingest).statusCode()).isEqualTo(201);
        assertThat(query(INGEST + "&tenantId=" + tenant, otherRead).size()).isZero();
        assertThat(query(INGEST, read).get(0).path("recordCount").intValue()).isEqualTo(30);
    }

    @Test
    void keepsConcurrentReplaysAtomicAndSurvivesApplicationRestart() throws Exception {
        String tenant = UUID.randomUUID().toString();
        String write = token(tenant, "reporter", "audit:write");
        String read = token(tenant, "auditor", "audit:read");
        String payload = event("event", "ACCESS", "2026-10-22T14:00:00.123456789Z", "25");
        var requests = new ArrayList<CompletableFuture<HttpResponse<String>>>();
        for (int i = 0; i < 10; i++) {
            requests.add(client.sendAsync(postRequest(write, payload), HttpResponse.BodyHandlers.ofString()));
        }
        var codes = requests.stream().map(CompletableFuture::join).map(HttpResponse::statusCode).toList();
        assertThat(codes).containsOnly(201, 204).filteredOn(status -> status == 201).hasSize(1);
        assertThat(post(write, payload.replace("25", "26")).statusCode()).isEqualTo(409);
        assertThat(post(write, payload.replace("456789Z", "456788Z")).statusCode()).isEqualTo(409);
        assertThat(post(write, payload.replace("14:00:00.123456789Z", "15:00:00.123456789+01:00"))
                .statusCode()).isEqualTo(204);
        assertThat(post(token(tenant, "second-reporter", "audit:write"), payload).statusCode()).isEqualTo(201);
        assertThat(total(ACCESS, read)).isEqualTo(50);
        assertThat(total(ACCESS.replace("15:00:00Z", "14:00:00.123456789Z"), read)).isZero();
        assertThat(total(ACCESS.replace("15:00:00Z", "14:00:00.123456790Z"), read)).isEqualTo(50);
        assertThat(post(write, payload.replace("\"event\"", "\"second-access\"")).statusCode()).isEqualTo(201);

        stop();
        start();
        assertThat(total(ACCESS, read)).isEqualTo(75);
        assertThat(post(write, payload).statusCode()).isEqualTo(204);
    }

    @Test
    void rejectsInvalidEventsAndQueryParameters() throws Exception {
        String tenant = UUID.randomUUID().toString();
        String write = token(tenant, "reporter", "audit:write");
        String read = token(tenant, "auditor", "audit:read");
        String access = event("event", "ACCESS", "2026-10-22T14:00:00Z", "2");

        for (String field : List.of("eventId", "kind", "serviceName", "userId", "datasetId", "occurredAt", "recordCount")) {
            var withoutField = (ObjectNode) json.readTree(access);
            withoutField.remove(field);
            assertThat(post(write, withoutField.toString()).statusCode()).as("missing %s", field).isEqualTo(400);
        }
        assertThat(post(write, event("bad", "INGEST", "2026-10-22T14:00:00Z", "2")).statusCode()).isEqualTo(400);
        assertThat(post(write, ingestEvent("bad", "2026-10-22T14:00:00Z", "2", " ")).statusCode()).isEqualTo(400);
        assertThat(post(write, event("bad", "DELETE", "2026-10-22T14:00:00Z", "2")).statusCode()).isEqualTo(400);
        assertThat(post(write, event("bad", "ACCESS", "2026-10-22T14:00:00Z", "2.0")).statusCode()).isEqualTo(400);
        assertThat(post(write, event("bad", "ACCESS", "2026-10-22T14:00:00Z", "\"2\"")).statusCode()).isEqualTo(400);
        assertThat(post(write, event("bad", "ACCESS", "2026-10-22T14:00:00Z", "-2")).statusCode()).isEqualTo(400);
        assertThat(post(write, access.replace("\"user\"", "42")).statusCode()).isEqualTo(400);
        assertThat(post(write, access.replace("\"user\"", "\" \"")).statusCode()).isEqualTo(400);
        assertThat(post(write, access.replace("14:00:00Z", "14:00:00")).statusCode()).isEqualTo(400);
        assertThat(post(write, "[]").statusCode()).isEqualTo(400);
        assertThat(post(write, access + access).statusCode()).isEqualTo(400);
        assertThat(total(ACCESS, read)).isZero();
        assertThat(query(INGEST, read).size()).isZero();

        assertThat(get("/v1/audit/access?" + WINDOW, read).statusCode()).isEqualTo(400);
        assertThat(get(ACCESS.replace("13:00:00Z", "15:00:00Z"), read).statusCode()).isEqualTo(400);
        assertThat(get(ACCESS.replace("13:00:00Z", "13:00:00"), read).statusCode()).isEqualTo(400);
        assertThat(get(ACCESS + "&serviceName=", read).statusCode()).isEqualTo(400);
        assertThat(get("/v1/audit/ingest-counts?from=2026-10-22T13:00:00Z", read).statusCode()).isEqualTo(400);
        assertThat(get(INGEST.replace("13:00:00Z", "16:00:00Z"), read).statusCode()).isEqualTo(400);
        assertThat(get(INGEST.replace("15:00:00Z", "15:00:00"), read).statusCode()).isEqualTo(400);
    }

    @Test
    void queriesOccurrenceTimeAndGroupsIngestByDatasetAndProvider() throws Exception {
        String tenant = UUID.randomUUID().toString();
        String write = token(tenant, "reporter", "audit:write");
        String read = token(tenant, "auditor", "audit:read");

        assertThat(post(write, event("end", "ACCESS", "2026-10-22T15:00:00Z", "99")).statusCode()).isEqualTo(201);
        assertThat(post(write, event("zero", "ACCESS", "2026-10-22T13:30:00Z", "0")).statusCode()).isEqualTo(201);
        assertThat(post(write, event("late", "ACCESS", "2026-10-22T08:00:00-05:00", "3")).statusCode()).isEqualTo(201);
        assertThat(post(write, ingestEvent("ingest", "2026-10-22T14:00:00Z", "30", "provider"))
                .statusCode()).isEqualTo(201);
        assertThat(post(write, ingestEvent("second-ingest", "2026-10-22T14:05:00Z", "12", "provider"))
                .statusCode()).isEqualTo(201);
        assertThat(post(write, ingestEvent("third-ingest", "2026-10-22T13:00:00Z", "7", "provider-b"))
                .statusCode()).isEqualTo(201);
        assertThat(post(write, ingestEvent("other-dataset", "2026-10-22T14:00:00Z", "5", "provider")
                .replace("\"datasetId\":\"dataset\"", "\"datasetId\":\"dataset-b\"")).statusCode()).isEqualTo(201);
        assertThat(post(write, ingestEvent("outside-ingest", "2026-10-22T15:00:00Z", "100", "provider"))
                .statusCode()).isEqualTo(201);

        var entries = query(ACCESS + "&serviceName=reports&userId=user", read).path("events");
        assertThat(entries.size()).isEqualTo(2);
        assertThat(entries.get(0)).isEqualTo(json.readTree("""
                {"userId":"user","serviceName":"reports","recordCount":3,"occurredAt":"2026-10-22T13:00:00Z"}
                """));
        assertThat(entries.get(1).path("recordCount").intValue()).isZero();
        assertThat(total(ACCESS, read)).isEqualTo(3);
        assertThat(total(ACCESS.replace("13:00:00Z", "14:00:00%2B01:00"), read)).isEqualTo(3);
        assertThat(total(ACCESS + "&userId=another-user", read)).isZero();
        assertThat(total(ACCESS + "&serviceName=other-service", read)).isZero();

        assertThat(query(INGEST, read)).isEqualTo(json.readTree("""
                [
                  {"datasetId":"dataset","providerId":"provider","recordCount":42},
                  {"datasetId":"dataset","providerId":"provider-b","recordCount":7},
                  {"datasetId":"dataset-b","providerId":"provider","recordCount":5}
                ]
                """));
        var filtered = query(INGEST + "&datasetId=dataset&providerId=provider&userId=user&serviceName=reports", read);
        assertThat(filtered.size()).isEqualTo(1);
        assertThat(filtered.get(0).path("recordCount").intValue()).isEqualTo(42);
        for (String filter : List.of("datasetId", "providerId", "userId", "serviceName")) {
            assertThat(query(INGEST + "&" + filter + "=unknown", read).size()).as(filter).isZero();
        }
    }

    @Test
    void returns503OnTransientWriteFailureAndAcceptsRetryExactlyOnce() throws Exception {
        String tenant = UUID.randomUUID().toString();
        String write = token(tenant, "reporter", "audit:write");
        String read = token(tenant, "auditor", "audit:read");
        String retry = ingestEvent("retry", "2026-10-22T14:00:00Z", "11", "provider");
        assertThat(post(write, ingestEvent("baseline", "2026-10-22T14:00:00Z", "7", "provider"))
                .statusCode()).isEqualTo(201);

        // Hold only the test event's key. PostgreSQL times out the competing INSERT without committing it.
        try (var connection = app.getBean(DataSource.class).getConnection();
             var insert = connection.prepareStatement("""
                    INSERT INTO audit_event (tenant_id, reporting_sub, event_id, kind, service_name, user_id,
                                             dataset_id, provider_id, occurred_at, record_count)
                    VALUES (?, 'reporter', 'retry', 'INGEST', 'reports', 'user',
                            'dataset', 'provider', EXTRACT(EPOCH FROM TIMESTAMPTZ '2026-10-22 14:00:00Z'), 11)
                    """)) {
            connection.setAutoCommit(false);
            try {
                insert.setString(1, tenant);
                assertThat(insert.executeUpdate()).isEqualTo(1);
                assertThat(post(write, retry).statusCode()).isEqualTo(503);
                assertThat(query(INGEST, read).get(0).path("recordCount").intValue()).isEqualTo(7);
            } finally {
                connection.rollback();
            }
        }

        assertThat(post(write, retry).statusCode()).isEqualTo(201);
        assertThat(post(write, retry).statusCode()).isEqualTo(204);
        assertThat(post(write, retry.replace("\"recordCount\":11", "\"recordCount\":12")).statusCode()).isEqualTo(409);
        assertThat(query(INGEST, read).get(0).path("recordCount").intValue()).isEqualTo(18);
    }

    private JsonNode query(String path, String token) throws Exception {
        var result = get(path, token);
        assertThat(result.statusCode()).isEqualTo(200);
        return json.readTree(result.body());
    }

    private int total(String path, String token) throws Exception {
        return query(path, token).path("totalRecordCount").intValue();
    }

    private HttpResponse<String> get(String path, String token) throws Exception {
        return send(request(path, token).GET().build());
    }

    private HttpResponse<String> post(String token, String body) throws Exception {
        return send(postRequest(token, body));
    }

    private HttpRequest postRequest(String token, String body) {
        return request("/v1/audit/events", token)
                .header("Content-Type", "application/json").POST(HttpRequest.BodyPublishers.ofString(body)).build();
    }

    private HttpRequest.Builder request(String path, String token) {
        var builder = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + app.getWebServer().getPort() + path))
                .timeout(Duration.ofSeconds(10));
        if (token != null) {
            builder.header("Authorization", "Bearer " + token);
        }
        return builder;
    }

    private HttpResponse<String> send(HttpRequest request) throws Exception {
        return client.send(request, HttpResponse.BodyHandlers.ofString());
    }

    private static String event(String id, String kind, String time, String count) {
        return """
                {"eventId":"%s","kind":"%s","serviceName":"reports","userId":"user",
                 "datasetId":"dataset","occurredAt":"%s","recordCount":%s}
                """.formatted(id, kind, time, count);
    }

    private static String ingestEvent(String id, String time, String count, String provider) {
        return event(id, "INGEST", time, count).replaceFirst("\\{", "{\"providerId\":\"" + provider + "\",");
    }

    private static String token(String tenant, String subject, String scope) throws Exception {
        return token(tenant, subject, scope, Instant.now().plusSeconds(300), KEY);
    }

    private static String token(String tenant, String subject, String scope, Instant expiry, byte[] key) throws Exception {
        var claims = new JWTClaimsSet.Builder().subject(subject).claim("tenantId", tenant).claim("scope", scope);
        if (expiry != null) {
            claims.expirationTime(Date.from(expiry));
        }
        var jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.HS256).type(JOSEObjectType.JWT).build(), claims.build());
        jwt.sign(new MACSigner(key));
        return jwt.serialize();
    }
}

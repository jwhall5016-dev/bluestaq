package com.bluestaq.audit;

import java.math.BigDecimal;
import java.math.BigInteger;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Types;
import java.time.Instant;
import java.util.List;

import org.springframework.jdbc.core.namedparam.MapSqlParameterSource;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.stereotype.Repository;

@Repository
class AuditEventRepository {
    private static final String MATCHING_EVENTS = """
            FROM audit_event
            WHERE tenant_id = :tenantId AND kind = :kind
              AND occurred_at >= :from AND occurred_at < :to
              AND (:datasetId IS NULL OR dataset_id = :datasetId)
              AND (:providerId IS NULL OR provider_id = :providerId)
              AND (:userId IS NULL OR user_id = :userId)
              AND (:serviceName IS NULL OR service_name = :serviceName)
            """;

    private final NamedParameterJdbcTemplate jdbc;

    AuditEventRepository(NamedParameterJdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    Acceptance accept(String tenantId, String reportingSub, AuditEvent event) {
        var params = new MapSqlParameterSource()
                .addValue("tenantId", tenantId)
                .addValue("reportingSub", reportingSub)
                .addValue("eventId", event.eventId())
                .addValue("kind", event.kind().name())
                .addValue("serviceName", event.serviceName())
                .addValue("userId", event.userId())
                .addValue("datasetId", event.datasetId())
                .addValue("providerId", event.providerId(), Types.VARCHAR)
                .addValue("occurredAt", OccurrenceTime.toEpochSeconds(event.occurredAt()))
                .addValue("recordCount", new BigDecimal(event.recordCount()));

        int inserted = jdbc.update("""
                INSERT INTO audit_event (tenant_id, reporting_sub, event_id, kind, service_name,
                                         user_id, dataset_id, provider_id, occurred_at, record_count)
                VALUES (:tenantId, :reportingSub, :eventId, :kind, :serviceName,
                        :userId, :datasetId, :providerId, :occurredAt, :recordCount)
                ON CONFLICT (tenant_id, reporting_sub, event_id) DO NOTHING
                """, params);
        if (inserted == 1) {
            return Acceptance.CREATED;
        }

        // A separate statement sees the committed winner after a concurrent insert.
        AuditEvent existing = jdbc.queryForObject("""
                SELECT event_id, kind, service_name, user_id, dataset_id, provider_id, occurred_at, record_count
                FROM audit_event
                WHERE tenant_id = :tenantId AND reporting_sub = :reportingSub AND event_id = :eventId
                """, params, (rs, row) -> readEvent(rs));
        return event.equals(existing) ? Acceptance.REPLAY : Acceptance.CONFLICT;
    }

    List<AccessEntry> access(String tenantId, Filters filters) {
        return jdbc.query("""
                SELECT user_id, service_name, occurred_at, record_count
                """ + MATCHING_EVENTS + "ORDER BY occurred_at, reporting_sub, event_id",
                filters.parameters(tenantId, AuditEvent.Kind.ACCESS), (rs, row) -> new AccessEntry(
                        rs.getString("user_id"), rs.getString("service_name"), count(rs), occurredAt(rs)));
    }

    List<IngestTotal> ingestCounts(String tenantId, Filters filters) {
        return jdbc.query("""
                SELECT dataset_id, provider_id, SUM(record_count) AS record_count
                """ + MATCHING_EVENTS + "GROUP BY dataset_id, provider_id ORDER BY dataset_id, provider_id",
                filters.parameters(tenantId, AuditEvent.Kind.INGEST), (rs, row) -> new IngestTotal(
                        rs.getString("dataset_id"), rs.getString("provider_id"), count(rs)));
    }

    private static AuditEvent readEvent(ResultSet rs) throws SQLException {
        return new AuditEvent(rs.getString("event_id"), AuditEvent.Kind.valueOf(rs.getString("kind")),
                rs.getString("service_name"), rs.getString("user_id"), rs.getString("dataset_id"),
                rs.getString("provider_id"), occurredAt(rs), count(rs));
    }

    private static Instant occurredAt(ResultSet rs) throws SQLException {
        return OccurrenceTime.fromEpochSeconds(rs.getBigDecimal("occurred_at"));
    }

    private static BigInteger count(ResultSet rs) throws SQLException {
        return rs.getBigDecimal("record_count").toBigIntegerExact();
    }

    enum Acceptance { CREATED, REPLAY, CONFLICT }

    record AccessEntry(String userId, String serviceName, BigInteger recordCount, Instant occurredAt) {
    }

    record IngestTotal(String datasetId, String providerId, BigInteger recordCount) {
    }

    record Filters(Instant from, Instant to, String datasetId, String providerId, String userId, String serviceName) {
        MapSqlParameterSource parameters(String tenantId, AuditEvent.Kind kind) {
            return new MapSqlParameterSource()
                    .addValue("tenantId", tenantId)
                    .addValue("kind", kind.name())
                    .addValue("from", OccurrenceTime.toEpochSeconds(from))
                    .addValue("to", OccurrenceTime.toEpochSeconds(to))
                    .addValue("datasetId", datasetId, Types.VARCHAR)
                    .addValue("providerId", providerId, Types.VARCHAR)
                    .addValue("userId", userId, Types.VARCHAR)
                    .addValue("serviceName", serviceName, Types.VARCHAR);
        }
    }
}
